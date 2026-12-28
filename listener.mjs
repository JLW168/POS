/**
 * ABA PayWay Telegram Listener — v9 (secured, saves B2C orders) - Phase 21 - 28 Dec 2026
 *
 * SECURITY
 *  - Only messages sent by the ABA PayWay bot count as payments. Text typed or forwarded by people is ignored.
 *  - Requests carry a Firebase login token. Staff see full data; B2C customers get a masked, short, unclaimed feed
 *    for one branch. REQUIRE_LOGIN=true refuses everyone else.
 *  - One payment, one order: the first claim wins, is saved in Firestore, and survives restarts.
 *  - Online orders are priced, checked against the bank and saved here, never by the customer's browser.
 *  - Deleting is Admin-only and a deleted payment never comes back.
 *
 * ENVIRONMENT (besides TG_API_ID, TG_API_HASH, TG_SESSION, FIREBASE_SERVICE_ACCOUNT)
 *  REQUIRE_LOGIN        "true" once POS, B2C and Inventory all send logins. Default: false (transition mode).
 *  PAYWAY_BOT_USERNAME  Default: PayWayByABA_bot
 *  PAYWAY_SENDER_IDS    Optional extra trusted numeric Telegram sender IDs, comma separated.
 *  ALLOWED_ORIGINS      Optional website list, e.g. https://jlw168.github.io (default: any).
 */
import http from "node:http";
import https from "node:https";
import { randomUUID } from "node:crypto";
import { TelegramClient } from "telegram";
import { StringSession } from "telegram/sessions/index.js";
import { NewMessage } from "telegram/events/index.js";
import { initializeApp, applicationDefault, cert } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";
import { getFirestore, FieldValue } from "firebase-admin/firestore";

// Fixed Cambodia Timezone Offset (Asia/Phnom_Penh = UTC+7, no DST)
const CAMBODIA_UTC_OFFSET_MS = 7 * 60 * 60 * 1000;

// 1. Initialize Firebase Admin SDK
const serviceAccountEnv =
  process.env.FIREBASE_SERVICE_ACCOUNT || process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
if (serviceAccountEnv) {
  try {
    const parsedCreds =
      typeof serviceAccountEnv === "string"
        ? JSON.parse(serviceAccountEnv)
        : serviceAccountEnv;
    initializeApp({ credential: cert(parsedCreds) });
  } catch (e) {
    console.error("Failed to parse Firebase service account JSON:", e.message);
    initializeApp({ credential: applicationDefault() });
  }
} else {
  initializeApp({ credential: applicationDefault() });
}

const db = getFirestore();
db.settings({ ignoreUndefinedProperties: true, preferRest: false });

// Quota Circuit Breaker for Firestore Writes
let firestoreQuotaExhaustedUntil = 0;

// 2. Strict Whitelist of Configured & Enabled Shop PayWay Chat IDs + Per-Chat Bypass DB Flag + Dynamic Render Endpoint
const normalizeChatId = (rawId) =>
  String(rawId || "")
    .trim()
    .replace(/^-100/, "")
    .replace(/^-/, "")
    .trim();

const normalizeEndpointUrl = (rawUrl) => {
  const clean = String(rawUrl || "").trim().replace(/\/+$/, "");
  if (!/^https?:\/\/[^/\s]+/i.test(clean)) return "";
  return clean;
};

const rawTargetChats = String(process.env.PAYWAY_CHAT_ID || "").trim();
const envAllowedChatIds = rawTargetChats
  .split(/[\s,|;]+/)
  .map((id) => normalizeChatId(id))
  .filter(Boolean);

// Default to ON (true) unless env explicitly sets BYPASS_FIREBASE_DB=false
const envBypassDefault =
  String(process.env.BYPASS_FIREBASE_DB || "true").toLowerCase() !== "false";

const fallbackExternalUrl = normalizeEndpointUrl(process.env.RENDER_EXTERNAL_URL);
let dynamicRenderListenerUrl = fallbackExternalUrl;
let dynamicRenderUrlSource = fallbackExternalUrl ? "env" : "unconfigured";
const renderUrlByShopIdMap = new Map();

let dynamicFirestoreChatIds = new Set();
// Map of normalizedChatId -> raw configured chatId string
const configuredRawChatIdMap = new Map();
// Map of normalizedChatId -> boolean (true = Bypass Firebase DB, false = Save to Firebase DB)
const bypassDbByChatIdMap = new Map();

function getEffectiveRenderListenerUrl() {
  return dynamicRenderListenerUrl || fallbackExternalUrl || "";
}

async function refreshConfiguredShopChatIds() {
  try {
    const [shopsSnap, secretsSnap] = await Promise.all([
      db.collection("shops").get().catch(() => null),
      db.collection("payway_secrets").get().catch(() => null),
    ]);

    // A failed read is not "no shops": keep the last good config instead of dropping live payments
    if (!shopsSnap || !secretsSnap) {
      throw new Error("Firestore config read failed; keeping previous whitelist");
    }

    const activeIds = new Set();

    const registerRawChatIds = (rawStr, bypassDbFlag = true) => {
      String(rawStr || "")
        .split(/[\s,|;]+/)
        .map((s) => s.trim())
        .filter(Boolean)
        .forEach((raw) => {
          const norm = normalizeChatId(raw);
          if (norm) {
            activeIds.add(norm);
            if (!configuredRawChatIdMap.has(norm) || raw.startsWith("-")) {
              configuredRawChatIdMap.set(norm, raw);
            }
            // If any shop sharing this Chat ID explicitly sets bypassFirebaseDb === false, allow DB writes
            if (bypassDbByChatIdMap.has(norm)) {
              const prev = bypassDbByChatIdMap.get(norm);
              bypassDbByChatIdMap.set(norm, prev && bypassDbFlag);
            } else {
              bypassDbByChatIdMap.set(norm, bypassDbFlag);
            }
          }
        });
    };

    bypassDbByChatIdMap.clear();
    renderUrlByShopIdMap.clear();

    let resolvedSecretRenderUrl = "";
    let resolvedSecretUpdatedAt = -1;

    if (shopsSnap) {
      shopsSnap.forEach((doc) => {
        const data = doc.data() || {};
        const cfg = data.khqrConfig;
        if (cfg && cfg.paywayVerifyEnabled !== false && cfg.paywayChatId) {
          const bypassDb = cfg.bypassFirebaseDb !== false;
          registerRawChatIds(cfg.paywayChatId, bypassDb);
        }
      });
    }

    if (secretsSnap) {
      secretsSnap.forEach((doc) => {
        const sec = doc.data() || {};
        const backupCfg = sec.khqrConfigBackup || {};

        const candidateUrl = normalizeEndpointUrl(
          sec.renderListenerUrl || backupCfg.renderListenerUrl || ""
        );
        if (candidateUrl) {
          renderUrlByShopIdMap.set(doc.id, candidateUrl);
          const docUpdatedAt = Number(sec.updatedAt || backupCfg.updatedAt || 0);
          if (!resolvedSecretRenderUrl || docUpdatedAt >= resolvedSecretUpdatedAt) {
            resolvedSecretRenderUrl = candidateUrl;
            resolvedSecretUpdatedAt = docUpdatedAt;
          }
        }

        if (backupCfg.paywayVerifyEnabled !== false) {
          const bypassDb =
            sec.bypassFirebaseDb !== undefined
              ? sec.bypassFirebaseDb !== false
              : backupCfg.bypassFirebaseDb !== false;
          registerRawChatIds(sec.paywayChatId || backupCfg.paywayChatId, bypassDb);
        }
      });
    }

    if (resolvedSecretRenderUrl) {
      dynamicRenderListenerUrl = resolvedSecretRenderUrl;
      dynamicRenderUrlSource = "payway_secrets";
    } else if (fallbackExternalUrl) {
      dynamicRenderListenerUrl = fallbackExternalUrl;
      dynamicRenderUrlSource = "env";
    } else {
      dynamicRenderListenerUrl = "";
      dynamicRenderUrlSource = "unconfigured";
    }

    envAllowedChatIds.forEach((id) => {
      activeIds.add(id);
      if (!bypassDbByChatIdMap.has(id)) {
        bypassDbByChatIdMap.set(id, envBypassDefault);
      }
    });

    dynamicFirestoreChatIds = activeIds;

    console.log(
      `🔒 Active Shop PayWay Chat ID Whitelist Synced:`,
      Array.from(getEffectiveAllowedChatIds()),
      `| Render Endpoint (${dynamicRenderUrlSource}):`,
      getEffectiveRenderListenerUrl() || "(unconfigured)",
      `| Bypass Firebase DB Map:`,
      Object.fromEntries(bypassDbByChatIdMap)
    );
  } catch (err) {
    console.warn(
      "Could not refresh shop Chat IDs / Render endpoint from Firestore (using fallback):",
      err.message
    );
  }
}

function getEffectiveAllowedChatIds() {
  if (dynamicFirestoreChatIds.size > 0) {
    return dynamicFirestoreChatIds;
  }
  return new Set(envAllowedChatIds);
}

const parseFilterChatSet = (explicitFilterChatId = "") => {
  if (!explicitFilterChatId) return null;
  const list = String(explicitFilterChatId)
    .split(/[\s,|;]+/)
    .map((id) => normalizeChatId(id))
    .filter(Boolean);
  return list.length > 0 ? new Set(list) : null;
};

const isChatAllowed = (chatIdStr, explicitFilterChatId = "") => {
  const stripped = normalizeChatId(chatIdStr);
  if (!stripped) return false;

  if (explicitFilterChatId) {
    const explicitSet =
      explicitFilterChatId instanceof Set
        ? explicitFilterChatId
        : parseFilterChatSet(explicitFilterChatId);
    if (explicitSet && explicitSet.size > 0 && !explicitSet.has(stripped)) {
      return false;
    }
  }

  const allowedSet = getEffectiveAllowedChatIds();
  if (allowedSet.size === 0) return false;
  return allowedSet.has(stripped);
};

const shouldBypassFirestoreForChat = (chatIdStr) => {
  const stripped = normalizeChatId(chatIdStr);
  if (!stripped) return true;
  if (bypassDbByChatIdMap.has(stripped)) {
    return bypassDbByChatIdMap.get(stripped);
  }
  return envBypassDefault;
};

await refreshConfiguredShopChatIds();
// Refresh config every 10 minutes (or immediately via /sync-config) to minimize Firestore reads
setInterval(refreshConfiguredShopChatIds, 10 * 60 * 1000);

// 3. O(1) In-Memory Ring Buffer (Up to 2,000 items) & Scoped SSE Clients
const MAX_BUFFER_SIZE = 2000;
const recentPaymentsBuffer = []; // Always maintained in descending `receivedAt` order
const recentPaymentsMap = new Map(); // trxId -> paymentObj
const savedTrxMemory = new Set();
const sseClients = new Set(); // Set<{ res, filterSet, access, expiresAtMs }>
const claimsByTrx = new Map(); // trxId -> { orderId, invoiceNo }: source of truth for used payments
const deletedTrxIds = new Set(); // Admin-deleted IDs stay out even though the message is still in Telegram

function insertDescendingIntoBuffer(item) {
  const itemTs = Number(item.receivedAt) || 0;
  // Fast O(1) path for live payments (99.9% of inserts are newest)
  if (
    recentPaymentsBuffer.length === 0 ||
    itemTs >= (Number(recentPaymentsBuffer[0].receivedAt) || 0)
  ) {
    recentPaymentsBuffer.unshift(item);
    return;
  }
  // Fast O(1) append for oldest historical backfill items
  const lastTs =
    Number(recentPaymentsBuffer[recentPaymentsBuffer.length - 1].receivedAt) || 0;
  if (itemTs <= lastTs) {
    recentPaymentsBuffer.push(item);
    return;
  }
  // O(log n) binary search insertion for out-of-order items
  let lo = 0;
  let hi = recentPaymentsBuffer.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if ((Number(recentPaymentsBuffer[mid].receivedAt) || 0) < itemTs) {
      hi = mid;
    } else {
      lo = mid + 1;
    }
  }
  recentPaymentsBuffer.splice(lo, 0, item);
}

function upsertMemoryBuffer(docPayload) {
  if (!docPayload || !docPayload.trxId) return docPayload;
  const trxId = String(docPayload.trxId).trim();
  const existing = recentPaymentsMap.get(trxId);

  if (existing) {
    const prevTs = Number(existing.receivedAt) || 0;
    const merged = {
      ...existing,
      ...docPayload,
      claimedByOrderId: existing.claimedByOrderId || docPayload.claimedByOrderId || null,
      claimedByInvoiceNo: existing.claimedByInvoiceNo || docPayload.claimedByInvoiceNo || null,
    };
    recentPaymentsMap.set(trxId, merged);

    const idx = recentPaymentsBuffer.findIndex((p) => String(p.trxId) === trxId);
    if (idx !== -1) {
      const nextTs = Number(merged.receivedAt) || 0;
      if (nextTs === prevTs) {
        recentPaymentsBuffer[idx] = merged;
      } else {
        recentPaymentsBuffer.splice(idx, 1);
        insertDescendingIntoBuffer(merged);
      }
    } else {
      insertDescendingIntoBuffer(merged);
    }
    return merged;
  }

  const merged = {
    ...docPayload,
    claimedByOrderId: docPayload.claimedByOrderId || null,
    claimedByInvoiceNo: docPayload.claimedByInvoiceNo || null,
  };
  recentPaymentsMap.set(trxId, merged);
  insertDescendingIntoBuffer(merged);

  if (recentPaymentsBuffer.length > MAX_BUFFER_SIZE) {
    const removed = recentPaymentsBuffer.splice(MAX_BUFFER_SIZE);
    for (let i = 0; i < removed.length; i++) {
      const oldTrx = String(removed[i]?.trxId || "").trim();
      if (oldTrx) {
        recentPaymentsMap.delete(oldTrx);
        savedTrxMemory.delete(oldTrx);
      }
    }
  }
  return merged;
}

function writeSse(clientEntry, chunk) {
  try {
    clientEntry.res.write(chunk);
  } catch (e) {
    sseClients.delete(clientEntry);
  }
}

function broadcastToSseClients(paymentObj, { staffOnly = false } = {}) {
  if (!paymentObj || sseClients.size === 0) return;
  const normChat = normalizeChatId(paymentObj.chatId || "");
  const fullPayload = `data: ${JSON.stringify(paymentObj)}\n\n`;
  let customerPayload = "";

  for (const clientEntry of sseClients) {
    if (clientEntry.filterSet && normChat && !clientEntry.filterSet.has(normChat)) continue;
    if (clientEntry.access.level !== "customer") {
      writeSse(clientEntry, fullPayload);
    } else if (!staffOnly && isVisibleToCustomer(paymentObj, clientEntry.access.key)) {
      customerPayload ||= `data: ${JSON.stringify(toCustomerView(paymentObj))}\n\n`;
      writeSse(clientEntry, customerPayload);
    }
  }
}

// 15s SSE heartbeat keeps proxies & mobile NAT tunnels warm; streams end when their login token expires
setInterval(() => {
  if (sseClients.size === 0) return;
  const now = Date.now();
  const beat = `: heartbeat ${now}\n\n`;
  for (const clientEntry of sseClients) {
    if (clientEntry.expiresAtMs && now > clientEntry.expiresAtMs) {
      sseClients.delete(clientEntry);
      clientEntry.res.end(); // the app reconnects with a fresh token
      continue;
    }
    writeSse(clientEntry, beat);
  }
}, 15000);

// 3B. Who is asking? (Firebase login -> staff / customer)
const REQUIRE_LOGIN = String(process.env.REQUIRE_LOGIN || "false").toLowerCase() === "true";
const CUSTOMER_WINDOW_MS = 30 * 60 * 1000;
const accessByToken = new Map(); // token -> { access, checkedAt }

function readToken(req, urlObj) {
  const header = String(req.headers.authorization || "");
  return header.startsWith("Bearer ") ? header.slice(7).trim() : String(urlObj.searchParams.get("token") || "").trim();
}

// level: "admin" | "staff" | "customer" | "legacy" (no login, transition mode only) | "none"
async function resolveAccess(token) {
  if (!token) return { level: REQUIRE_LOGIN ? "none" : "legacy", key: "" };
  const cached = accessByToken.get(token);
  const now = Date.now();
  if (cached && now - cached.checkedAt < 5 * 60 * 1000 && now < cached.access.expiresAtMs) return cached.access;

  let decoded;
  try {
    decoded = await getAuth().verifyIdToken(token);
  } catch (e) {
    return { level: "none", key: "" };
  }
  let level = "customer";
  if (decoded.firebase?.sign_in_provider !== "anonymous") {
    try {
      const snap = await db.collection("users").doc(decoded.uid).get();
      const profile = snap.exists ? snap.data() || {} : null;
      if (profile && !["Disactive", "Inactive"].includes(profile.status)) {
        level = profile.role === "Admin" ? "admin" : "staff";
      }
    } catch (e) {
      // Firestore unavailable: keep what we last knew about this login rather than stopping a cashier mid-sale
      if (cached) return cached.access;
      console.warn("Staff profile lookup failed:", e.message);
      return { level: "unavailable", key: decoded.uid };
    }
  }
  const access = { level, key: decoded.uid, expiresAtMs: decoded.exp * 1000 };
  if (accessByToken.size > 1000) accessByToken.clear();
  accessByToken.set(token, { access, checkedAt: now });
  return access;
}

const maskName = (name) =>
  String(name || "")
    .split(/\s+/)
    .filter(Boolean)
    .map((w) => `${w[0]}***`)
    .join(" ");

// What a B2C customer's browser needs to match its own payment, and nothing more
function toCustomerView(p) {
  const { rawText, ...rest } = p;
  return { ...rest, payerName: maskName(p.payerName), maskedAccount: "***" };
}

const isVisibleToCustomer = (p, uid) =>
  !p.claimedByOrderId && Date.now() - (Number(p.receivedAt) || 0) <= CUSTOMER_WINDOW_MS && isOwnPayment(uid, p);

// Simple per-minute limiter
const rateHits = new Map();
setInterval(() => rateHits.clear(), 60 * 1000);
function isRateLimited(key, maxPerMinute) {
  const hits = (rateHits.get(key) || 0) + 1;
  rateHits.set(key, hits);
  return hits > maxPerMinute;
}

// 3C. Claims: first one wins, saved to Firestore so a restart cannot free a used payment
async function loadSavedClaims() {
  const sinceMs = Date.now() - 7 * 24 * 60 * 60 * 1000;
  const load = async (collection, toClaim) => {
    try {
      const snap = await db.collection(collection).where("claimedAtMs", ">=", sinceMs).limit(5000).get();
      snap.forEach((doc) => {
        const d = doc.data() || {};
        if (d.deleted) deletedTrxIds.add(doc.id);
        else if (!claimsByTrx.has(doc.id)) claimsByTrx.set(doc.id, toClaim(d));
      });
    } catch (e) {
      console.warn(`Could not load saved claims from ${collection}:`, e.message);
    }
  };
  await load("listener_claims", (d) => ({ orderId: d.orderId, invoiceNo: d.invoiceNo || null, bank: d.bank || null }));
  await load("aba_claimed_trx", (d) => ({ orderId: d.saleId || d.orderNo || "CLAIMED", invoiceNo: d.orderNo || null }));
  console.log(`🔐 Restored ${claimsByTrx.size} used payment(s) and ${deletedTrxIds.size} deleted ID(s).`);
}

function claimPayment(trxId, orderId, invoiceNo, access) {
  const current = claimsByTrx.get(trxId);
  if (current) {
    // Only the sale ID says that it is the same sale. Two terminals of a shop expect the same next invoice number, so an
    // equal number proves nothing: it let one payment verify two receipts. POS finishing an online order has its own
    // sale ID and names the order in the invoice field.
    const isOnlineOrder = /^b2c/i.test(String(current.orderId)) || /^b2c/i.test(orderId);
    const same =
      current.orderId === orderId ||
      (Boolean(invoiceNo) && current.orderId === invoiceNo) ||
      (isOnlineOrder && Boolean(current.invoiceNo) && (current.invoiceNo === invoiceNo || current.invoiceNo === orderId));
    if (same && !isOnlineOrder && current.orderId === orderId && invoiceNo && current.invoiceNo !== invoiceNo) {
      // The sale is saved now and has its final receipt number
      current.invoiceNo = invoiceNo;
      const live = recentPaymentsMap.get(trxId);
      if (live) {
        live.claimedByInvoiceNo = invoiceNo;
        broadcastToSseClients(live, { staffOnly: true });
      }
      db.collection("listener_claims").doc(trxId).set({ invoiceNo }, { merge: true })
        .catch((e) => console.warn(`Receipt number of ${trxId} is held in memory only:`, e.message));
    }
    return { ok: same, alreadyClaimed: true, claim: current };
  }
  const payment = recentPaymentsMap.get(trxId);
  // The bank's own details are kept with the claim, so the payment can still be checked days later
  const bank = payment
    ? { amount: payment.amount, currency: payment.currency, apv: payment.apv, chatId: payment.chatId, receivedAt: payment.receivedAt }
    : null;
  const claim = { orderId, invoiceNo: invoiceNo || null, bank };
  claimsByTrx.set(trxId, claim); // synchronous, so two simultaneous requests can never both win
  if (payment) {
    payment.claimedByOrderId = claim.orderId;
    payment.claimedByInvoiceNo = claim.invoiceNo;
    broadcastToSseClients(payment, { staffOnly: true });
  }
  db.collection("listener_claims")
    .doc(trxId)
    .set({ trxId, orderId: claim.orderId, invoiceNo: claim.invoiceNo, bank, claimedBy: access.key || access.level, claimedAtMs: Date.now() })
    .catch((e) => console.warn(`Claim ${trxId} is held in memory only:`, e.message));
  return { ok: true, alreadyClaimed: false, claim };
}

// Bank record for a transaction: the live feed first, then the copy saved with its claim
function findBankPayment(trxId) {
  const live = recentPaymentsMap.get(trxId);
  if (live) return live;
  const claim = claimsByTrx.get(trxId);
  return claim?.bank ? { trxId, ...claim.bank, claimedByOrderId: claim.orderId, claimedByInvoiceNo: claim.invoiceNo } : null;
}

// Bills that wait for a payment at this moment. In memory only: POS repeats them every 40 seconds, so a restart loses nothing
const WAITING_BILL_MS = 90 * 1000;
const waitingBills = new Map(); // terminal -> { chatIds, expectKhr, rate, name, untilMs }

function openBills() {
  const nowMs = Date.now();
  for (const [id, bill] of waitingBills) if (bill.untilMs < nowMs) waitingBills.delete(id);
  return waitingBills;
}

// Who else waits for a payment of this amount on the same bank account?
function otherWaiters(payment, terminal) {
  const names = [];
  for (const [id, bill] of openBills()) {
    if (id !== terminal && isChatAllowed(payment.chatId, bill.chatIds) && isExpectedAmount(payment, bill.expectKhr, bill.rate)) names.push(bill.name);
  }
  for (const q of quotes.values()) {
    const { chatIds, rate } = q.priced.shop;
    if (q.reservedUntilMs > Date.now() && !q.orderId && chatIds.has(normalizeChatId(payment.chatId)) && isExpectedAmount(payment, q.payKhr, rate)) {
      names.push("An online customer");
    }
  }
  return [...new Set(names)].slice(0, 3);
}

function isExpectedAmount(payment, expectKhr, rate) {
  const paid = Number(payment.amount) || 0;
  if (paid <= 0 || !(expectKhr > 0)) return false;
  if (String(payment.currency).toUpperCase() !== "USD") return Math.abs(Math.round(paid) - Math.round(expectKhr)) <= 1;
  const safeRate = Math.max(100, rate || 4000);
  return Math.abs(paid - expectKhr / safeRate) <= 0.03 || Math.abs(Math.round(paid * safeRate) - expectKhr) <= 100;
}

// ============================================================================
// 3D. B2C ORDERS
// The customer's browser sends only what it wants to buy. This service reads the real prices, checks the real bank
// message, and saves the order, receipt, payment and stock change together. Firestore rules refuse them from browsers.
//   POST /b2c/quote   { shopId, items, fulfilmentType, coords, totalKhr, expiresAtMs } -> the exact amount to pay
//   POST /b2c/order   { orderId, quoteId, trxId, shopId, items, ... }                  -> the saved order
//   POST /b2c/review  { productId, rating, comment }                                  -> the new product rating
// ============================================================================
const QUOTE_TTL_MS = 60 * 60 * 1000;
const PAYMENT_CLOCK_SLACK_MS = 2 * 60 * 1000; // bank messages carry minutes, not seconds
const quotes = new Map(); // quoteId -> { uid, signature, priced, offsetKhr, payKhr, reservedUntilMs, createdAtMs }
const shopCache = new Map(); // shopId -> { shop, loadedAtMs }

class OrderError extends Error {
  constructor(status, reason, extra = {}) {
    super(reason);
    this.status = status;
    this.body = { ok: false, reason, ...extra };
  }
}

// ---------------------------------------------------------------- same rules as the B2C app (copied from b2c.html)
const computeHaversineKm = (lat1, lon1, lat2, lon2) => {
    const toRad = (deg) => (deg * Math.PI) / 180;
    const R = 6371;
    const dLat = toRad(lat2 - lat1);
    const dLon = toRad(lon2 - lon1);
    const a = Math.sin(dLat / 2) ** 2 + Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
    return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
};

const getShopCoords = (shop) => {
    if (!shop) return null;
    const pickValidPair = (rawLat, rawLng) => {
        const lat = Number(rawLat);
        const lng = Number(rawLng);
        if (!isFinite(lat) || !isFinite(lng) || (lat === 0 && lng === 0)) return null;
        if (Math.abs(lat) > 90 || Math.abs(lng) > 180) return null;
        return { lat, lng };
    };

    // 1. Direct numeric fields, nested objects, or Firestore GeoPoint (_lat / _long)
    const direct = pickValidPair(
        shop.latitude ?? shop.lat ?? shop.coords?.lat ?? shop.coords?.latitude ??
        shop.location?.latitude ?? shop.location?.lat ?? shop.location?._lat ??
        shop.geo?.lat ?? shop.geo?.latitude ?? shop.geo?._lat ??
        shop.geoPoint?.latitude ?? shop.geoPoint?._lat ?? shop.gps?.lat ?? shop.gps?.latitude,
        shop.longitude ?? shop.lng ?? shop.lon ?? shop.coords?.lng ?? shop.coords?.longitude ??
        shop.location?.longitude ?? shop.location?.lng ?? shop.location?._long ??
        shop.geo?.lng ?? shop.geo?.longitude ?? shop.geo?._long ??
        shop.geoPoint?.longitude ?? shop.geoPoint?._long ?? shop.gps?.lng ?? shop.gps?.longitude
    );
    if (direct) return direct;

    // 2. Comma-separated string coordinates (e.g. "11.5517, 104.9255")
    const coordStrings = [shop.coordinates, shop.latLng, shop.gpsString, typeof shop.location === 'string' ? shop.location : ''];
    for (let i = 0; i < coordStrings.length; i++) {
        const raw = String(coordStrings[i] || '').trim();
        if (!raw) continue;
        const m = raw.match(/(-?\d{1,2}\.\d+)\s*,\s*(-?\d{1,3}\.\d+)/);
        if (m) {
            const pair = pickValidPair(m[1], m[2]);
            if (pair) return pair;
        }
    }

    // 3. Google Maps URL extraction (@lat,lng | ?q=lat,lng | !3dlat!4dlng)
    const mapUrls = [shop.googleMapsUrl, shop.googleMapUrl, shop.mapsUrl, shop.mapUrl, shop.locationUrl];
    for (let i = 0; i < mapUrls.length; i++) {
        const url = String(mapUrls[i] || '').trim();
        if (!url) continue;
        const m =
            url.match(/@(-?\d{1,2}\.\d+),(-?\d{1,3}\.\d+)/) ||
            url.match(/[?&](?:q|ll|destination)=(-?\d{1,2}\.\d+),(-?\d{1,3}\.\d+)/) ||
            url.match(/!3d(-?\d{1,2}\.\d+)!4d(-?\d{1,3}\.\d+)/);
        if (m) {
            const pair = pickValidPair(m[1], m[2]);
            if (pair) return pair;
        }
    }

    return null;
};

const hasConfiguredDeliveryCharge = (shop) => {
    const cfg = shop?.deliveryChargeConfig;
    if (!cfg || typeof cfg !== 'object') return false;
    return Boolean(
        cfg.pricingMethod ||
        cfg.freeDeliveryPromo ||
        (Array.isArray(cfg.tiers) && cfg.tiers.length > 0) ||
        Number(cfg.baseFee) > 0 ||
        Number(cfg.ratePerKm) > 0 ||
        Number(cfg.maxDeliveryDistanceMeters) > 0 ||
        cfg.enabled === false
    );
};

const evaluateDeliveryDistanceCharge = (shop, distanceMeters, itemsSubTotal = 0, distanceMeta = null) => {
    const deliveryOn = Boolean(shop && shop.b2cDeliveryEnabled !== false && shop.deliveryEnabled !== false);
    if (!shop || !deliveryOn) {
        return {
            isDeliveryEnabled: false,
            isOutOfRange: false,
            fee: 0,
            distanceMeters: distanceMeters ?? null,
            straightLineMeters: distanceMeta?.straightLineMeters ?? distanceMeters ?? null,
            roadDistanceMeters: distanceMeta?.roadDistanceMeters ?? null,
            distanceMethodology: distanceMeta?.methodology || 'HAVERSINE_GPS',
            maxRangeMeters: 0,
            matchedTier: null,
            pricingMethod: 'DISABLED',
            isFreeByMinOrder: false,
            isFreeByPromo: false,
            feeBreakdown: null,
            reason: 'DISABLED'
        };
    }

    const cfg = shop.deliveryChargeConfig || {};
    const pricingMethod = cfg.pricingMethod || 'TIER_BRACKET'; // 'TIER_BRACKET' | 'BASE_PLUS_KM' | 'FIXED'
    const roundingStep = Math.max(1, Number(cfg.roundingStepKhr) || 100);
    const roundKhr = (val) => {
        const num = Math.max(0, Number(val) || 0);
        return roundingStep > 1 ? Math.round(num / roundingStep) * roundingStep : Math.round(num);
    };

    const tiers = Array.isArray(cfg.tiers)
        ? [...cfg.tiers]
            .map(t => ({
                ...t,
                maxDistanceMeters: Number(t.maxDistanceMeters ?? t.distanceLessEqual ?? 0),
                chargeAmount: Number(t.chargeAmount ?? t.costCharge ?? 0)
            }))
            .filter(t => t.maxDistanceMeters > 0)
            .sort((a, b) => a.maxDistanceMeters - b.maxDistanceMeters)
        : [];

    const highestTierDistance = tiers.length > 0 ? tiers[tiers.length - 1].maxDistanceMeters : 0;
    const explicitMaxRange = Number(cfg.maxDeliveryDistanceMeters) || 0;
    const maxRangeMeters = pricingMethod === 'TIER_BRACKET'
        ? (highestTierDistance > 0 ? highestTierDistance : explicitMaxRange)
        : (explicitMaxRange > 0 ? explicitMaxRange : highestTierDistance);

    const freeMinOrder = Number(cfg.freeDeliveryMinOrder) || 0;
    const freeDeliveryPromo = Boolean(cfg.freeDeliveryPromo);
    const defaultFee = Number(cfg.defaultFee) || 0;
    const baseFee = Number(cfg.baseFee ?? defaultFee) || 0;
    const baseIncludedMeters = Math.max(0, Number(cfg.baseIncludedMeters) || 0);
    const ratePerKm = Math.max(0, Number(cfg.ratePerKm) || 0);
    const specialSurcharge = Math.max(0, Number(cfg.specialSurcharge) || 0);
    const minFee = Math.max(0, Number(cfg.minFee) || 0);
    const maxFee = Math.max(0, Number(cfg.maxFee) || 0);

    if (cfg.enabled === false) {
        return {
            isDeliveryEnabled: true,
            isOutOfRange: false,
            fee: 0,
            distanceMeters: distanceMeters ?? null,
            straightLineMeters: distanceMeta?.straightLineMeters ?? distanceMeters ?? null,
            roadDistanceMeters: distanceMeta?.roadDistanceMeters ?? null,
            distanceMethodology: distanceMeta?.methodology || 'HAVERSINE_GPS',
            maxRangeMeters,
            matchedTier: null,
            pricingMethod,
            isFreeByMinOrder: false,
            isFreeByPromo: false,
            feeBreakdown: null,
            reason: 'NO_FEE_CONFIG'
        };
    }

    const effectiveDistance = (distanceMeta?.roadDistanceMeters !== undefined && distanceMeta?.roadDistanceMeters !== null)
        ? Number(distanceMeta.roadDistanceMeters)
        : (distanceMeters !== null && distanceMeters !== undefined && !isNaN(distanceMeters) ? Number(distanceMeters) : null);

    if (effectiveDistance !== null && !isNaN(effectiveDistance)) {
        const dist = Math.max(0, effectiveDistance);

        if (maxRangeMeters > 0 && dist > maxRangeMeters) {
            return {
                isDeliveryEnabled: true,
                isOutOfRange: true,
                fee: 0,
                distanceMeters: dist,
                straightLineMeters: distanceMeta?.straightLineMeters ?? distanceMeters ?? dist,
                roadDistanceMeters: distanceMeta?.roadDistanceMeters ?? null,
                distanceMethodology: distanceMeta?.methodology || 'HAVERSINE_GPS',
                maxRangeMeters,
                matchedTier: null,
                pricingMethod,
                isFreeByMinOrder: false,
                isFreeByPromo: false,
                feeBreakdown: null,
                reason: 'OUT_OF_RANGE'
            };
        }

        if (freeDeliveryPromo) {
            return {
                isDeliveryEnabled: true,
                isOutOfRange: false,
                fee: 0,
                distanceMeters: dist,
                straightLineMeters: distanceMeta?.straightLineMeters ?? distanceMeters ?? dist,
                roadDistanceMeters: distanceMeta?.roadDistanceMeters ?? null,
                distanceMethodology: distanceMeta?.methodology || 'HAVERSINE_GPS',
                maxRangeMeters,
                matchedTier: null,
                pricingMethod,
                isFreeByMinOrder: false,
                isFreeByPromo: true,
                feeBreakdown: { baseFeeApplied: 0, distanceChargeApplied: 0, specialSurchargeApplied: 0, discountApplied: baseFee },
                reason: 'FREE_PROMO'
            };
        }

        if (freeMinOrder > 0 && Number(itemsSubTotal) >= freeMinOrder) {
            return {
                isDeliveryEnabled: true,
                isOutOfRange: false,
                fee: 0,
                distanceMeters: dist,
                straightLineMeters: distanceMeta?.straightLineMeters ?? distanceMeters ?? dist,
                roadDistanceMeters: distanceMeta?.roadDistanceMeters ?? null,
                distanceMethodology: distanceMeta?.methodology || 'HAVERSINE_GPS',
                maxRangeMeters,
                matchedTier: null,
                pricingMethod,
                isFreeByMinOrder: true,
                isFreeByPromo: false,
                feeBreakdown: { baseFeeApplied: 0, distanceChargeApplied: 0, specialSurchargeApplied: 0, discountApplied: baseFee },
                reason: 'FREE_MIN_ORDER'
            };
        }

        // METHOD 1: Formula Mode -> Base Fee + (Chargeable KM * Rate per KM) + Surcharge
        if (pricingMethod === 'BASE_PLUS_KM') {
            const chargeableMeters = Math.max(0, dist - baseIncludedMeters);
            const chargeableKm = chargeableMeters / 1000;
            const distanceChargeApplied = chargeableKm * ratePerKm;
            let rawFee = baseFee + distanceChargeApplied + specialSurcharge;
            if (minFee > 0 && rawFee < minFee) rawFee = minFee;
            if (maxFee > 0 && rawFee > maxFee) rawFee = maxFee;
            const finalFee = roundKhr(rawFee);

            return {
                isDeliveryEnabled: true,
                isOutOfRange: false,
                fee: finalFee,
                distanceMeters: dist,
                straightLineMeters: distanceMeta?.straightLineMeters ?? distanceMeters ?? dist,
                roadDistanceMeters: distanceMeta?.roadDistanceMeters ?? null,
                distanceMethodology: distanceMeta?.methodology || 'HAVERSINE_GPS',
                maxRangeMeters,
                matchedTier: {
                    label: `${(dist / 1000).toFixed(2)} km`,
                    maxDistanceMeters: maxRangeMeters || Math.ceil(dist),
                    chargeAmount: finalFee
                },
                pricingMethod,
                isFreeByMinOrder: false,
                isFreeByPromo: false,
                feeBreakdown: {
                    baseFeeApplied: baseFee,
                    chargeableKm: Number(chargeableKm.toFixed(2)),
                    ratePerKm,
                    distanceChargeApplied: Math.round(distanceChargeApplied),
                    specialSurchargeApplied: specialSurcharge
                },
                reason: 'FORMULA_CALC'
            };
        }

        // METHOD 2: Fixed Delivery Fee
        if (pricingMethod === 'FIXED') {
            let rawFixed = baseFee + specialSurcharge;
            if (minFee > 0 && rawFixed < minFee) rawFixed = minFee;
            if (maxFee > 0 && rawFixed > maxFee) rawFixed = maxFee;
            const finalFixed = roundKhr(rawFixed);
            return {
                isDeliveryEnabled: true,
                isOutOfRange: false,
                fee: finalFixed,
                distanceMeters: dist,
                straightLineMeters: distanceMeta?.straightLineMeters ?? distanceMeters ?? dist,
                roadDistanceMeters: distanceMeta?.roadDistanceMeters ?? null,
                distanceMethodology: distanceMeta?.methodology || 'HAVERSINE_GPS',
                maxRangeMeters,
                matchedTier: { label: 'Fixed Fee', maxDistanceMeters: maxRangeMeters || 0, chargeAmount: finalFixed },
                pricingMethod,
                isFreeByMinOrder: false,
                isFreeByPromo: false,
                feeBreakdown: { baseFeeApplied: baseFee, distanceChargeApplied: 0, specialSurchargeApplied: specialSurcharge },
                reason: 'FIXED_FEE'
            };
        }

        // METHOD 3 (Default): Distance Bracket Tiers (<= m)
        const matched = tiers.find(tier => dist <= tier.maxDistanceMeters);
        if (matched) {
            let rawTierFee = Math.max(0, Number(matched.chargeAmount) || 0) + specialSurcharge;
            if (minFee > 0 && rawTierFee < minFee) rawTierFee = minFee;
            if (maxFee > 0 && rawTierFee > maxFee) rawTierFee = maxFee;
            const finalTierFee = roundKhr(rawTierFee);

            return {
                isDeliveryEnabled: true,
                isOutOfRange: false,
                fee: finalTierFee,
                distanceMeters: dist,
                straightLineMeters: distanceMeta?.straightLineMeters ?? distanceMeters ?? dist,
                roadDistanceMeters: distanceMeta?.roadDistanceMeters ?? null,
                distanceMethodology: distanceMeta?.methodology || 'HAVERSINE_GPS',
                maxRangeMeters,
                matchedTier: matched,
                pricingMethod,
                isFreeByMinOrder: false,
                isFreeByPromo: false,
                feeBreakdown: {
                    baseFeeApplied: Number(matched.chargeAmount) || 0,
                    distanceChargeApplied: 0,
                    specialSurchargeApplied: specialSurcharge
                },
                reason: 'TIER_MATCH'
            };
        }

        return {
            isDeliveryEnabled: true,
            isOutOfRange: false,
            fee: roundKhr(Math.max(0, defaultFee + specialSurcharge)),
            distanceMeters: dist,
            straightLineMeters: distanceMeta?.straightLineMeters ?? distanceMeters ?? dist,
            roadDistanceMeters: distanceMeta?.roadDistanceMeters ?? null,
            distanceMethodology: distanceMeta?.methodology || 'HAVERSINE_GPS',
            maxRangeMeters,
            matchedTier: null,
            pricingMethod,
            isFreeByMinOrder: false,
            isFreeByPromo: false,
            feeBreakdown: null,
            reason: 'DEFAULT_FEE'
        };
    }

    // Fallback when GPS distance is not yet available
    const fallbackRaw = (pricingMethod === 'BASE_PLUS_KM' || pricingMethod === 'FIXED')
        ? (baseFee + specialSurcharge)
        : (tiers.length > 0 ? Number(tiers[0].chargeAmount || 0) + specialSurcharge : Math.max(0, defaultFee + specialSurcharge));
    const fallbackFee = roundKhr(fallbackRaw);

    return {
        isDeliveryEnabled: true,
        isOutOfRange: false,
        fee: fallbackFee,
        distanceMeters: null,
        straightLineMeters: null,
        roadDistanceMeters: null,
        distanceMethodology: 'PENDING_PIN',
        maxRangeMeters,
        matchedTier: tiers[0] || null,
        pricingMethod,
        isFreeByMinOrder: false,
        isFreeByPromo: false,
        feeBreakdown: null,
        reason: 'NO_GPS_DEFAULT'
    };
};
// ----------------------------------------------------------------

async function loadShop(shopId, isFresh) {
  const cached = shopCache.get(shopId);
  if (!isFresh && cached && Date.now() - cached.loadedAtMs < 60 * 1000) return cached.shop;
  const [shopDoc, secretDoc] = await db.getAll(
    db.collection("shops").doc(shopId),
    db.collection("payway_secrets").doc(shopId)
  );
  if (!shopDoc.exists) throw new OrderError(404, "shop_not_found");
  const data = shopDoc.data() || {};
  const secret = (secretDoc.exists && secretDoc.data()) || {};
  const chatIds = [data.khqrConfig?.paywayChatId, secret.paywayChatId, secret.khqrConfigBackup?.paywayChatId];
  const shop = {
    ...data,
    id: shopId,
    name: String(data.name || data.brandingName || data.shopName || "Shop").replace(/\s+/g, " ").trim() || "Shop",
    chatIds: parseFilterChatSet(chatIds.filter(Boolean).join(",")) || new Set(),
    rate: Math.max(100, Number(secret.khqrConfigBackup?.exchangeRate || data.khqrConfig?.exchangeRate) || 4000),
  };
  shopCache.set(shopId, { shop, loadedAtMs: Date.now() });
  return shop;
}

// The customer who proved their PIN in this browser (see `customer_sessions` in the Firestore rules)
async function getSignedInCustomer(uid) {
  const session = (await db.collection("customer_sessions").doc(uid).get()).data();
  if (!session?.customerId || !session.pinHash) return null;
  const doc = await db.collection("customers").doc(String(session.customerId)).get();
  const data = doc.exists ? doc.data() || {} : null;
  if (!data || data.pinHash !== session.pinHash) return null;
  return {
    id: doc.id,
    name: String(data.name || "Customer").trim(),
    phone: String(data.phone || "").trim(),
    reviewerId: String(data.reviewerId || ""),
  };
}

function readCart(body) {
  const shopId = String(body.shopId || "").trim();
  const fulfilmentType = body.fulfilmentType === "delivery" ? "delivery" : "pickup";
  const quantities = new Map();
  for (const item of Array.isArray(body.items) ? body.items : []) {
    const productId = String(item?.productId || "").trim();
    const quantity = Number(item?.quantity);
    if (!/^[^/]{1,200}$/.test(productId) || !Number.isInteger(quantity) || quantity < 1 || quantity > 9999) {
      throw new OrderError(400, "bad_cart");
    }
    quantities.set(productId, (quantities.get(productId) || 0) + quantity);
  }
  if (!/^[^/]{1,200}$/.test(shopId) || quantities.size === 0 || quantities.size > 100) throw new OrderError(400, "bad_cart");
  const lat = Number(body.coords?.lat);
  const lng = Number(body.coords?.lng);
  const coords = body.coords && Number.isFinite(lat) && Number.isFinite(lng) ? { lat, lng } : null;
  const items = Array.from(quantities, ([productId, quantity]) => ({ productId, quantity }));
  const signature = JSON.stringify([shopId, fulfilmentType, items.map((i) => [i.productId, i.quantity]).sort()]);
  return { shopId, fulfilmentType, items, coords, signature };
}

const isSoldOnline = (p) =>
  Boolean(p) &&
  p.b2c === true &&
  p.b2cPublished !== false &&
  p.isDeleted !== true &&
  p.deleted !== true &&
  !["deleted", "inactive", "archived"].includes(String(p.status || "").trim().toLowerCase());

// Prices and delivery fee from the database, never from the browser
async function priceCart(cart, isFresh = false) {
  const shop = await loadShop(cart.shopId, isFresh);
  const isDelivery = cart.fulfilmentType === "delivery";
  if (shop.b2cPlatform !== true || (isDelivery ? shop.b2cDeliveryEnabled : shop.b2cPickupEnabled) === false) {
    throw new OrderError(409, "shop_closed");
  }
  const docs = await db.getAll(...cart.items.map((i) => db.collection("products").doc(i.productId)));
  const problems = [];
  const lines = cart.items.map(({ productId, quantity }, i) => {
    const p = docs[i].exists ? docs[i].data() || {} : null;
    const name = String(p?.name || "Product").trim();
    const available = Math.max(0, Math.floor(Number(p?.stockByShop?.[shop.id]) || 0));
    if (!isSoldOnline(p)) problems.push({ productId, name, reason: "not_available" });
    else if (available < quantity) problems.push({ productId, name, reason: "stock", available });
    const branchPrice = Number(p?.priceByShop?.[shop.id]);
    const unitPrice = branchPrice > 0 ? branchPrice : Math.max(0, Number(p?.price) || 0);
    const photo = String(p?.imageUrl || p?.image || p?.photoUrl || "").trim();
    return {
      productId,
      name,
      code: String(p?.code || "").trim(),
      imageUrl: photo.startsWith("data:") ? "" : photo, // large photos stay in the product, or a long order would not fit
      unitPrice,
      price: unitPrice,
      quantity,
      lineTotal: unitPrice * quantity,
    };
  });
  const subtotalKhr = lines.reduce((sum, l) => sum + l.lineTotal, 0);

  let deliveryFeeKhr = 0;
  let delivery = null;
  if (isDelivery) {
    const at = getShopCoords(shop);
    const km = cart.coords && at ? computeHaversineKm(cart.coords.lat, cart.coords.lng, at.lat, at.lng) : null;
    const meters = km === null ? null : Math.round(km * 1000);
    if (hasConfiguredDeliveryCharge(shop)) {
      delivery = evaluateDeliveryDistanceCharge(shop, meters, subtotalKhr);
      if (delivery.isOutOfRange) throw new OrderError(409, "out_of_range");
      deliveryFeeKhr = Number(delivery.fee) || 0;
    } else {
      const snap = await db.collection("b2c_delivery_zones").get();
      const zones = snap.docs
        .map((d) => d.data())
        .filter((z) => z.active !== false)
        .sort((a, b) => Number(a.maxRadiusKm) - Number(b.maxRadiusKm));
      const zone = km === null ? zones[0] : zones.find((z) => km <= Number(z.maxRadiusKm));
      if (km !== null && zones.length > 0 && !zone) throw new OrderError(409, "out_of_range");
      deliveryFeeKhr = Number(zone?.feeKHR) || 0;
      delivery = {
        distanceMeters: meters,
        pricingMethod: zone ? "LEGACY_ZONE" : "TIER_BRACKET",
        reason: zone ? "ZONE_MATCH" : "DEFAULT_FEE",
        matchedTier: { label: String(zone?.name || "") },
      };
    }
  }
  return { shop, lines, problems, subtotalKhr, deliveryFeeKhr, delivery, totalKhr: subtotalKhr + deliveryFeeKhr };
}

const offsetStep = (rate) => Math.max(10, Math.round(rate * 0.01));

// Two customers paying the same price at the same time get amounts a few riel apart, so payments cannot be mixed up
function reserveOffset(uid, priced, nowMs) {
  const { shop, totalKhr } = priced;
  const step = offsetStep(shop.rate);
  const taken = [];
  for (const q of quotes.values()) {
    const sharesBank = [...q.priced.shop.chatIds].some((id) => shop.chatIds.has(id));
    if (q.uid !== uid && q.reservedUntilMs > nowMs && !q.orderId && sharesBank) taken.push(q.payKhr);
  }
  for (const bill of openBills().values()) {
    if ([...bill.chatIds].some((id) => shop.chatIds.has(id))) taken.push(bill.expectKhr);
  }
  const usd = (khr) => (khr / shop.rate).toFixed(2);
  for (let slot = 0; slot <= 25 && totalKhr - slot * step >= 100; slot++) {
    const pay = totalKhr - slot * step;
    if (!taken.some((khr) => khr === pay || usd(khr) === usd(pay))) return slot * step;
  }
  return 0;
}

function pruneQuotes(nowMs) {
  for (const [id, q] of quotes) if (nowMs - q.lastUsedAtMs > QUOTE_TTL_MS) quotes.delete(id);
}

async function createQuote(uid, body) {
  const cart = readCart(body);
  const customer = await getSignedInCustomer(uid);
  if (!customer) throw new OrderError(403, "sign_in");

  const shownKhr = Math.round(Number(body.totalKhr) || 0);
  let priced = await priceCart(cart);
  if (priced.totalKhr !== shownKhr) priced = await priceCart(cart, true); // the shop settings may be a minute old
  if (priced.problems.length > 0) throw new OrderError(409, "cart_changed", { problems: priced.problems });
  if (priced.totalKhr !== shownKhr) throw new OrderError(409, "price_changed", { totalKhr: priced.totalKhr });
  if (priced.shop.chatIds.size === 0) throw new OrderError(409, "payment_not_configured");

  const nowMs = Date.now();
  pruneQuotes(nowMs);
  const reservedUntilMs = Math.min(nowMs + 10 * 60 * 1000, Math.max(nowMs + 60 * 1000, Number(body.expiresAtMs) || 0) + 60 * 1000);
  // A new QR for the same cart keeps its amount, so paying the previous QR still works
  let quoteId = "";
  for (const [id, q] of quotes) {
    if (q.uid !== uid || q.orderId) continue;
    if (q.signature === cart.signature && q.priced.totalKhr === priced.totalKhr) quoteId = id;
    else q.reservedUntilMs = 0;
  }
  if (quoteId) {
    Object.assign(quotes.get(quoteId), { reservedUntilMs, lastUsedAtMs: nowMs });
  } else {
    quoteId = `q_${randomUUID()}`;
    const offsetKhr = reserveOffset(uid, priced, nowMs);
    quotes.set(quoteId, {
      uid, signature: cart.signature, priced, customer, offsetKhr,
      payKhr: priced.totalKhr - offsetKhr, reservedUntilMs, createdAtMs: nowMs, lastUsedAtMs: nowMs, orderId: "",
    });
  }
  const { offsetKhr, payKhr } = quotes.get(quoteId);
  return { ok: true, quoteId, totalKhr: priced.totalKhr, offsetKhr, payKhr, rate: priced.shop.rate, serverNowMs: nowMs };
}

const paidInKhr = (p, rate) =>
  String(p.currency).toUpperCase() === "USD" ? Math.round((Number(p.amount) || 0) * rate) : Math.round(Number(p.amount) || 0);

// B2C pages with an open quote see only their own payment. Pages from before this version have no quote; they keep the
// old masked feed for two weeks, until every customer has loaded the new page.
const OLD_PAGES_UNTIL_MS = Date.parse("2027-01-10T00:00:00+07:00");
function isOwnPayment(uid, p) {
  let hasQuote = false;
  for (const q of quotes.values()) {
    if (q.uid !== uid) continue;
    hasQuote = true;
    const isRecent = (Number(p.receivedAt) || 0) >= q.createdAtMs - PAYMENT_CLOCK_SLACK_MS;
    if (isRecent && isChatAllowed(p.chatId, q.priced.shop.chatIds) && isExpectedAmount(p, q.payKhr, q.priced.shop.rate)) return true;
  }
  return !hasQuote && Date.now() < OLD_PAGES_UNTIL_MS;
}

async function createOrder(uid, body, access) {
  const orderId = String(body.orderId || "");
  const trxId = String(body.trxId || "").trim();
  if (!/^b2c_\d{10,16}_[a-z0-9]{3,10}$/.test(orderId)) throw new OrderError(400, "bad_order_id");
  if (trxId && !/^[0-9A-Za-z-]{4,64}$/.test(trxId)) throw new OrderError(400, "bad_trx");

  const orderRef = db.collection("b2c_orders").doc(orderId);
  const saved = await orderRef.get();
  if (saved.exists) {
    if (saved.data().createdByUid !== uid) throw new OrderError(409, "order_exists");
    return { ok: true, order: toPlainOrder(saved.data()) }; // sent again because the first answer was lost
  }

  const cart = readCart(body);
  const quote = quotes.get(String(body.quoteId || ""));
  const isQuoted = quote?.uid === uid && quote.signature === cart.signature;
  const customer = (await getSignedInCustomer(uid)) || (isQuoted ? quote.customer : null);
  if (!customer) throw new OrderError(403, "sign_in");
  // Without a quote (this service restarted meanwhile) today's prices are used
  const priced = isQuoted ? quote.priced : await priceCart(cart, true);
  const { shop, totalKhr } = priced;

  let bank = null;
  let offsetKhr = isQuoted ? quote.offsetKhr : 0;
  let isPaid = totalKhr === 0;
  if (totalKhr > 0) {
    if (!trxId) throw new OrderError(402, "payment_required");
    bank = recentPaymentsMap.get(trxId);
    if (!bank) {
      await syncRecentGroupHistory(false, "").catch(() => {});
      bank = recentPaymentsMap.get(trxId);
    }
    if (!bank) throw new OrderError(404, "unknown_payment");
    if (!isChatAllowed(bank.chatId, shop.chatIds)) throw new OrderError(409, "wrong_branch");
    const earliestMs = (isQuoted ? quote.createdAtMs : Date.now() - QUOTE_TTL_MS) - PAYMENT_CLOCK_SLACK_MS;
    if ((Number(bank.receivedAt) || 0) < earliestMs) throw new OrderError(409, "payment_too_old");
    if (!isQuoted) {
      // The small unique discount of the lost quote is unknown; accept the first few steps only
      const step = offsetStep(shop.rate);
      offsetKhr = [0, 1, 2, 3, 4, 5].map((n) => n * step).find((o) => isExpectedAmount(bank, totalKhr - o, shop.rate)) || 0;
    }
    const payKhr = totalKhr - offsetKhr;
    isPaid = isExpectedAmount(bank, payKhr, shop.rate) || paidInKhr(bank, shop.rate) >= payKhr;
    if (!claimPayment(trxId, orderId, null, access).ok) throw new OrderError(409, "already_used");
  }

  const order = await saveOrder({ orderId, orderRef, uid, body, cart, customer, priced, offsetKhr, bank, isPaid });
  if (isQuoted) quote.orderId = orderId;
  if (bank) {
    claimsByTrx.get(trxId).invoiceNo = order.orderNo;
    bank.claimedByInvoiceNo = order.orderNo;
  }
  return { ok: true, order };
}

const cleanText = (value, max) => String(value || "").replace(/[\u0000-\u0009\u000b-\u001f]/g, " ").trim().slice(0, max);

// One transaction: invoice number, order, stock, reservations, payment and receipt are all saved, or none of them
async function saveOrder({ orderId, orderRef, uid, body, cart, customer, priced, offsetKhr, bank, isPaid }) {
  const { shop, lines, subtotalKhr, deliveryFeeKhr, delivery, totalKhr } = priced;
  const isDelivery = cart.fulfilmentType === "delivery";
  const nowMs = Date.now();
  const serverNow = FieldValue.serverTimestamp();
  const payKhr = totalKhr - offsetKhr;
  const receivedKhr = bank ? paidInKhr(bank, shop.rate) : 0;
  const pickupMinutes = Math.min(360, Math.max(15, Math.round(Number(body.pickupMinutes) || 20)));
  const readyInMs = (isDelivery ? 35 : pickupMinutes) * 60 * 1000;
  const askedReadyMs = Number(body.expectedReadyAtMs) || 0;
  const posSaleId = `b2c_sale_${orderId}`;
  const counterRef = db.collection("invoice_counters").doc(shop.id);
  const productRefs = lines.map((l) => db.collection("products").doc(l.productId));
  const customerNote = cleanText(body.notes, 500);
  const reviewNote = isPaid
    ? ""
    : `CHECK PAYMENT: bank received ៛${receivedKhr.toLocaleString("en-US")} but this order costs ៛${payKhr.toLocaleString("en-US")} (Trx ${bank.trxId}).`;

  const order = await db.runTransaction(async (tx) => {
    const [existing, counter, ...products] = await tx.getAll(orderRef, counterRef, ...productRefs);
    if (existing.exists) return existing.data();
    const last = counter.exists ? counter.data() : {};
    const seq = Math.max(0, Math.floor(Number(last.lastNumber ?? last.seq ?? last.counter) || 0)) + 1;
    const receiptNo = `B2C•${shop.name}-${String(seq).padStart(9, "0")}`;
    const deliveryFields = {
      deliveryDistanceMeters: isDelivery ? delivery?.distanceMeters ?? null : null,
      deliveryMaxRangeMeters: isDelivery ? Number(delivery?.maxRangeMeters) || 0 : 0,
      deliveryPricingMethod: isDelivery ? delivery?.pricingMethod || null : null,
      deliveryChargeReason: isDelivery ? delivery?.reason || null : null,
      deliveryMatchedTierLabel: isDelivery ? String(delivery?.matchedTier?.label || "") : "",
      deliveryFeeBreakdown: isDelivery ? delivery?.feeBreakdown || null : null,
      deliveryFreeByPromo: isDelivery && Boolean(delivery?.isFreeByPromo),
      deliveryFreeByMinOrder: isDelivery && Boolean(delivery?.isFreeByMinOrder),
    };
    const data = {
      id: orderId,
      orderNo: receiptNo,
      posSaleId,
      posReceiptNo: receiptNo,
      invoiceSeq: seq,
      shopId: shop.id,
      shopName: shop.name,
      createdByUid: uid,
      customerAccountId: customer.id,
      customerName: customer.name,
      customerPhone: customer.phone,
      fulfilmentType: cart.fulfilmentType,
      pickupMinutes: isDelivery ? null : pickupMinutes,
      deliveryZoneEta: isDelivery ? cleanText(body.deliveryZoneEta, 60) : "",
      expectedReadyAtMs: askedReadyMs > nowMs && askedReadyMs < nowMs + 24 * 60 * 60 * 1000 ? Math.round(askedReadyMs) : nowMs + readyInMs,
      deliveryAddress: isDelivery ? cleanText(body.deliveryAddress, 500) : "",
      notes: [reviewNote, customerNote].filter(Boolean).join(" | "),
      items: lines,
      subtotalKHR: subtotalKhr,
      deliveryFeeKHR: deliveryFeeKhr,
      ...deliveryFields,
      discountKHR: offsetKhr,
      khqrUniqueOffsetKHR: offsetKhr,
      pointsRedeemed: 0,
      voidCreditKHR: 0,
      linkedVoidReceiptNo: null,
      totalKHR: payKhr,
      exchangeRate: shop.rate,
      paymentMethod: "KHQR",
      isSplitPayment: false,
      splitCashAmount: 0,
      splitKhqrAmount: payKhr,
      paymentStatus: isPaid ? "paid" : "unpaid",
      paymentCheckedBy: "listener",
      orderStatus: "submitted",
      fulfilmentStatus: "pending",
      posSyncStatus: "pending",
      stockDeductedAtPayment: isPaid,
      stockRestocked: false,
      apvRef: String(bank?.apv || ""),
      verifiedAba: isPaid && bank ? toOrderPayment(bank) : null,
      verifiedTrxId: String(bank?.trxId || ""),
      autoVerified: isPaid,
      createdAtMs: nowMs,
      updatedAtMs: nowMs,
      ...(isPaid ? { paidAtMs: nowMs, stockDeductedAtMs: nowMs, stockDeductionSource: "listener" } : { paymentReview: { receivedKhr, expectedKhr: payKhr } }),
    };

    tx.set(orderRef, { ...data, createdAt: serverNow, updatedAt: serverNow });
    tx.set(counterRef, { shopId: shop.id, shopName: shop.name, lastNumber: seq, lastReceiptNo: receiptNo, updatedAt: serverNow, updatedAtMs: nowMs }, { merge: true });
    tx.set(db.collection("b2c_payments").doc(`pay_${orderId}`), {
      id: `pay_${orderId}`,
      orderId,
      orderNo: receiptNo,
      receiptNo,
      shopId: shop.id,
      amountKHR: payKhr,
      receivedKHR: receivedKhr,
      khqrUniqueOffsetKHR: offsetKhr,
      method: "KHQR",
      status: isPaid ? "paid" : "review",
      apvRef: bank?.apv || null,
      trxId: bank?.trxId || null,
      payerName: bank?.payerName || null, // this collection is staff-only
      maskedAccount: bank?.maskedAccount || null,
      createdByUid: uid,
      createdAtMs: nowMs,
      ...(isPaid ? { paidAtMs: nowMs } : {}),
    });
    if (bank) {
      tx.set(db.collection("aba_claimed_trx").doc(String(bank.trxId)), {
        trxId: String(bank.trxId), orderId, orderNo: receiptNo, shopId: shop.id, amount: Number(bank.amount) || 0,
        currency: String(bank.currency || "KHR"), apv: bank.apv || null, payerName: bank.payerName || null,
        claimedAtMs: nowMs, claimedAt: serverNow,
      }, { merge: true });
      tx.set(db.collection("listener_claims").doc(String(bank.trxId)), { invoiceNo: receiptNo }, { merge: true });
    }
    if (!isPaid) return data;

    tx.set(db.collection("sales").doc(posSaleId), {
      id: posSaleId,
      receiptNo,
      origin: "B2C_ONLINE",
      b2cOrderId: orderId,
      b2cOrderNo: receiptNo,
      shopId: shop.id,
      shopName: shop.name,
      createdByUid: uid,
      customerAccountId: customer.id,
      customerName: customer.name,
      customerPhone: customer.phone,
      fulfilmentType: cart.fulfilmentType,
      paymentMethod: "KHQR",
      paymentStatus: "paid",
      apvRef: bank?.apv || null,
      verifiedTrxId: bank?.trxId || null,
      items: lines,
      subtotal: subtotalKhr,
      deliveryFee: deliveryFeeKhr,
      ...deliveryFields,
      discount: offsetKhr,
      khqrUniqueOffsetKHR: offsetKhr,
      total: payKhr,
      exchangeRate: shop.rate,
      status: "paid",
      createdAt: serverNow,
      createdAtMs: nowMs,
      updatedAtMs: nowMs,
    });
    lines.forEach((line, i) => {
      if (products[i].exists) {
        tx.update(productRefs[i], {
          [`stockByShop.${shop.id}`]: FieldValue.increment(-line.quantity),
          updatedAtMs: nowMs,
          updatedAt: serverNow,
        });
      }
      const movementId = `mov_paid_${orderId}_${i}`;
      tx.set(db.collection("productMovement").doc(movementId), {
        id: movementId,
        productId: line.productId,
        productName: line.name,
        shopId: shop.id,
        type: "b2c_paid_deduct",
        quantityChange: -line.quantity,
        referenceId: posSaleId,
        orderNo: receiptNo,
        performedBy: customer.name || "B2C KHQR Auto-Verify",
        performedByUid: customer.id,
        timestamp: serverNow,
        createdAtMs: nowMs,
      });
      const holdId = `res_${orderId}_${i}`;
      tx.set(db.collection("b2c_stock_reservations").doc(holdId), {
        id: holdId,
        orderId,
        orderNo: receiptNo,
        shopId: shop.id,
        productId: line.productId,
        quantity: line.quantity,
        state: "deducted",
        paidHold: true,
        stockDeducted: true,
        deductedAtMs: nowMs,
        expiresAtMs: null,
        createdAtMs: nowMs,
      });
    });
    return data;
  });
  return toPlainOrder(order);
}

// Payment details kept on the order, which the customer can read
function toOrderPayment(bank) {
  const view = toCustomerView(bank);
  return {
    trxId: String(bank.trxId), apv: bank.apv || "", amount: Number(bank.amount) || 0, currency: bank.currency || "KHR",
    payerName: view.payerName, maskedAccount: view.maskedAccount, paymentChannel: bank.paymentChannel || null,
    sourceBank: bank.sourceBank || null, receivedAt: Number(bank.receivedAt) || 0, isValid: true,
  };
}

const toPlainOrder = ({ createdAt, updatedAt, ...order }) => order;

async function saveReview(uid, body) {
  const productId = String(body.productId || "").trim();
  const rating = Math.round(Number(body.rating));
  if (!/^[^/]{1,200}$/.test(productId) || !(rating >= 1 && rating <= 5)) throw new OrderError(400, "bad_review");
  const customer = await getSignedInCustomer(uid);
  if (!customer) throw new OrderError(403, "sign_in");
  let { reviewerId } = customer;
  if (!reviewerId) {
    reviewerId = `rv_${randomUUID()}`; // public ID: the customer ID contains the phone number
    await db.collection("customers").doc(customer.id).update({ reviewerId });
  }
  const reviews = db.collection("b2c_product_reviews");
  const productRef = db.collection("products").doc(productId);
  const reviewRef = reviews.doc(`${productId}__${reviewerId}`);
  const oldReviewRef = reviews.doc(`${productId}__${customer.id}`);
  return db.runTransaction(async (tx) => {
    const [product, current, old] = await tx.getAll(productRef, reviewRef, oldReviewRef);
    if (!product.exists) throw new OrderError(404, "product_not_found");
    const p = product.data() || {};
    const previous = current.exists ? current.data() : old.exists ? old.data() : null;
    const nowMs = Date.now();
    const reviewCount = Math.max(1, (Math.round(Number(p.reviewCount)) || 0) + (previous ? 0 : 1));
    const oldSum = Number(p.ratingSum) || (Number(p.reviewCount) || 0) * (Number(p.ratingAvg) || 0);
    const ratingSum = Math.min(reviewCount * 5, Math.max(1, oldSum - (Number(previous?.rating) || 0) + rating));
    const ratingAvg = Math.round((ratingSum / reviewCount) * 10) / 10;
    const review = {
      id: reviewRef.id,
      productId,
      productName: String(p.name || ""),
      customerId: reviewerId,
      customerName: customer.name,
      rating,
      comment: cleanText(body.comment, 240),
      updatedAtMs: nowMs,
      createdAtMs: Number(previous?.createdAtMs) || nowMs,
    };
    tx.set(reviewRef, { ...review, updatedAt: FieldValue.serverTimestamp() });
    if (old.exists) tx.delete(oldReviewRef);
    tx.update(productRef, { ratingSum, reviewCount, ratingAvg, updatedAtMs: nowMs, updatedAt: FieldValue.serverTimestamp() });
    return { ok: true, review, ratingSum, reviewCount, ratingAvg };
  });
}

async function readJsonBody(req) {
  let text = "";
  for await (const chunk of req) {
    text += chunk;
    if (text.length > 64 * 1024) throw new OrderError(413, "too_large");
  }
  try {
    return JSON.parse(text) || {};
  } catch (e) {
    throw new OrderError(400, "bad_json");
  }
}

async function handleB2cRequest(pathname, req, res, access) {
  if (!access.key) return sendJson(res, 401, { ok: false, reason: "sign_in" });
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, reason: "post_only" });
  if (isRateLimited(`b2c:${access.key}`, 40)) return sendJson(res, 429, { ok: false, reason: "busy" });
  try {
    const body = await readJsonBody(req);
    if (pathname === "/b2c/quote") return sendJson(res, 200, await createQuote(access.key, body));
    if (pathname === "/b2c/order") return sendJson(res, 200, await createOrder(access.key, body, access));
    if (pathname === "/b2c/review") return sendJson(res, 200, await saveReview(access.key, body));
    return sendJson(res, 404, { ok: false, reason: "not_found" });
  } catch (e) {
    if (e instanceof OrderError) return sendJson(res, e.status, e.body);
    throw e;
  }
}

// 4. Cambodia (UTC+7) Minute-Granularity Timestamp Alignment Helper
function fromCambodiaWallClockToUtcMs(year, monthIndex, day, hours, mins, secs = 0) {
  return Date.UTC(year, monthIndex, day, hours, mins, secs, 0) - CAMBODIA_UTC_OFFSET_MS;
}

function parseAbaPaidAtToMs(paidAtStr, referenceMs = Date.now()) {
  if (!paidAtStr || typeof paidAtStr !== "string") return referenceMs;
  const clean = paidAtStr.trim();
  const refCambodia = new Date(referenceMs + CAMBODIA_UTC_OFFSET_MS);
  const refYear = refCambodia.getUTCFullYear();
  const months = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];

  // Format A: "Dec 15, 04:06 PM" or "Dec 15, 2026 04:06:12 PM" (Cambodia UTC+7)
  const match = clean.match(
    /^([A-Za-z]{3,9})\s+(\d{1,2})(?:,\s*(\d{4}))?,?\s+(\d{1,2}):(\d{2})(?::(\d{2}))?\s*(AM|PM)?$/i
  );
  if (match) {
    const mIdx = months.indexOf(match[1].slice(0, 3).toLowerCase());
    if (mIdx !== -1) {
      const day = parseInt(match[2], 10);
      const year = match[3] ? parseInt(match[3], 10) : refYear;
      let hours = parseInt(match[4], 10);
      const mins = parseInt(match[5], 10);
      const hasSecs = !!match[6];
      const secs = hasSecs ? parseInt(match[6], 10) : 0;
      const ampm = (match[7] || "").toUpperCase();

      if (ampm === "PM" && hours < 12) hours += 12;
      if (ampm === "AM" && hours === 12) hours = 0;

      let utcMs = fromCambodiaWallClockToUtcMs(year, mIdx, day, hours, mins, secs);
      if (isFinite(utcMs)) {
        if (!match[3] && utcMs - referenceMs > 60 * 24 * 60 * 60 * 1000) {
          utcMs = fromCambodiaWallClockToUtcMs(year - 1, mIdx, day, hours, mins, secs);
        }
        if (!hasSecs) {
          const diffMs = referenceMs - utcMs;
          if (diffMs >= 0 && diffMs < 60000) return referenceMs;
          return utcMs + 59000;
        }
        return utcMs;
      }
    }
  }

  // Format B: Time-only "04:06 PM" or "16:06:12" (anchored to Cambodia UTC+7 day)
  const timeOnly = clean.match(/^(\d{1,2}):(\d{2})(?::(\d{2}))?\s*(AM|PM)?$/i);
  if (timeOnly) {
    let hours = parseInt(timeOnly[1], 10);
    const mins = parseInt(timeOnly[2], 10);
    const hasSecs = !!timeOnly[3];
    const secs = hasSecs ? parseInt(timeOnly[3], 10) : 0;
    const ampm = (timeOnly[4] || "").toUpperCase();
    if (ampm === "PM" && hours < 12) hours += 12;
    if (ampm === "AM" && hours === 12) hours = 0;

    let utcMs = fromCambodiaWallClockToUtcMs(
      refCambodia.getUTCFullYear(),
      refCambodia.getUTCMonth(),
      refCambodia.getUTCDate(),
      hours,
      mins,
      secs
    );
    if (utcMs - referenceMs > 6 * 60 * 60 * 1000) {
      utcMs -= 24 * 60 * 60 * 1000;
    }
    if (!hasSecs) {
      const diffMs = referenceMs - utcMs;
      if (diffMs >= 0 && diffMs < 60000) return referenceMs;
      return utcMs + 59000;
    }
    return utcMs;
  }

  return referenceMs;
}

// 5. Unified Indoor ABA PAY + Outdoor Bank KHQR Parser
function parseABAPayWay(raw, msgDateMs = Date.now()) {
  if (!raw || typeof raw !== "string") return null;
  const t = raw.replace(/[\r\n\t]+/g, " ").replace(/\s+/g, " ").trim();

  const strictRegex =
    /(?:(៛|\$|KHR|USD)\s*([0-9,]+(?:\.[0-9]{1,2})?))\s+paid by\s+(.+?)(?:\s*\(\s*\*\s*([0-9A-Za-z]+)\s*\))?\s+on\s+([A-Za-z]{3,9}\s+\d{1,2}(?:,\s*\d{4})?,?\s+\d{1,2}:\d{2}(?::\d{2})?\s*(?:AM|PM)?|\d{1,2}:\d{2}(?::\d{2})?\s*(?:AM|PM)?)\s+via\s+(.+?)\s+at\s+(.+?)(?:\.\s*|\s+)Trx\.?\s*ID\s*[:#]?\s*([0-9A-Za-z]+)[,\s]+APV\s*[:#]?\s*([0-9A-Za-z]+)/i;

  const m = t.match(strictRegex);
  if (m) {
    const cur = m[1] === "៛" || /^khr$/i.test(m[1]) ? "KHR" : "USD";
    const amount = parseFloat(m[2].replace(/,/g, ""));
    if (isNaN(amount) || amount <= 0) return null;

    const payerName = m[3].replace(/\(\s*\*\s*[0-9A-Za-z]+\s*\)\s*$/, "").trim();
    const maskedAccount = m[4] ? `*${m[4].trim()}` : "*ABA";
    const paidAtStr = m[5].trim();
    const paymentChannel = m[6].trim();
    const bankParenMatch = paymentChannel.match(/ABA\s*KHQR\s*\(\s*([^)]+)\s*\)/i);
    const isOutdoor = /ABA\s*KHQR/i.test(paymentChannel) || !!bankParenMatch;
    const sourceBank = bankParenMatch
      ? bankParenMatch[1].trim()
      : isOutdoor
      ? paymentChannel.replace(/^ABA\s*KHQR\s*/i, "").replace(/[()]/g, "").trim() || "External Bank"
      : "ABA Bank";

    const merchantName = m[7].replace(/\.$/, "").trim();
    const trxId = m[8].trim();
    const apv = m[9].replace(/\.$/, "").trim();

    return {
      currency: cur,
      amount,
      payerName,
      maskedAccount,
      paidAtStr,
      paidTimestamp: parseAbaPaidAtToMs(paidAtStr, msgDateMs),
      paymentChannel,
      paymentCategory: isOutdoor ? "OUTDOOR_KHQR" : "INDOOR_ABA",
      sourceBank,
      merchantName,
      trxId,
      apv,
      rawText: t,
    };
  }

  const amtMatch = t.match(/(?:(៛|\$|KHR|USD)\s*([0-9,]+(?:\.[0-9]{1,2})?))\s*(?:paid by|received from)/i);
  const trxMatch = t.match(/Trx\.?\s*ID\s*[:#]?\s*([0-9A-Za-z]+)/i);
  const apvMatch = t.match(/APV\s*[:#]?\s*([0-9A-Za-z]+)/i);
  if (amtMatch && (trxMatch || apvMatch)) {
    const cur = amtMatch[1] === "៛" || /^khr$/i.test(amtMatch[1]) ? "KHR" : "USD";
    const amount = parseFloat(amtMatch[2].replace(/,/g, ""));
    if (isNaN(amount) || amount <= 0) return null;
    const payerMatch = t.match(/(?:paid by|received from)\s+([^(]+?)(?:\s*\(\s*\*\s*([0-9A-Za-z]+)\s*\)|\s+on\s+|\s+via\s+)/i);
    const onMatch = t.match(/\bon\s+(.+?)\s+via\s+/i);
    const viaMatch = t.match(/\bvia\s+(.+?)\s+at\s+/i);
    const atMatch = t.match(/\bat\s+(.+?)(?:\.\s*Trx|\s+Trx)/i);
    const trxId = trxMatch ? trxMatch[1].trim() : `APV-${apvMatch[1].trim()}`;
    const apv = apvMatch ? apvMatch[1].trim().replace(/\.$/, "") : trxId.slice(-6);
    const paidAtStr = onMatch ? onMatch[1].trim() : "";
    const paymentChannel = viaMatch ? viaMatch[1].trim() : "ABA PAY";
    const isOutdoor = /ABA\s*KHQR/i.test(paymentChannel);
    return {
      currency: cur,
      amount,
      payerName: payerMatch ? payerMatch[1].trim() : "ABA Customer",
      maskedAccount: payerMatch && payerMatch[2] ? `*${payerMatch[2].trim()}` : "*ABA",
      paidAtStr,
      paidTimestamp: parseAbaPaidAtToMs(paidAtStr, msgDateMs),
      paymentChannel,
      paymentCategory: isOutdoor ? "OUTDOOR_KHQR" : "INDOOR_ABA",
      sourceBank: isOutdoor ? paymentChannel : "ABA Bank",
      merchantName: atMatch ? atMatch[1].replace(/\.$/, "").trim() : "",
      trxId,
      apv,
      rawText: t,
    };
  }

  return null;
}

const apiId = Number(process.env.TG_API_ID);
const apiHash = String(process.env.TG_API_HASH || "").trim();
const sessionStr = String(process.env.TG_SESSION || "").trim();

if (!apiId || !apiHash || !sessionStr) {
  console.error("Missing TG_API_ID, TG_API_HASH, or TG_SESSION in environment variables.");
  process.exit(1);
}

// 6. 0ms Broadcast-First Smart Payment Processor
async function saveParsedPaymentToFirestore(
  parsed,
  chatIdStr,
  messageTimestampMs = null,
  broadcastLive = true
) {
  if (!parsed || !parsed.trxId) return null;

  const cleanChatId = String(chatIdStr || "").trim();
  if (!isChatAllowed(cleanChatId)) {
    return null;
  }

  const trxId = String(parsed.trxId).trim();
  // Must be a safe Firestore document ID, and must not be one an Admin removed
  if (!/^[0-9A-Za-z-]{4,64}$/.test(trxId) || deletedTrxIds.has(trxId)) return null;

  // O(1) Duplicate Fast-Path: avoids double-work when both NewMessage & Raw MTProto fire
  if (savedTrxMemory.has(trxId)) {
    return recentPaymentsMap.get(trxId) || null;
  }
  savedTrxMemory.add(trxId);

  const effectiveReceivedAt =
    Number(messageTimestampMs) > 0 ? Number(messageTimestampMs) : Date.now();

  const claim = claimsByTrx.get(trxId);
  const docPayload = {
    ...parsed,
    chatId: cleanChatId,
    receivedAt: effectiveReceivedAt,
    claimedByOrderId: claim?.orderId || null,
    claimedByInvoiceNo: claim?.invoiceNo || null,
  };

  // CRITICAL 0ms PATH: Push to connected POS terminals via SSE IMMEDIATELY before buffer/DB work!
  if (broadcastLive) {
    broadcastToSseClients(docPayload);
  }

  const mergedInMemory = upsertMemoryBuffer(docPayload);

  // SMART BYPASS CHECK: When Bypass Firebase DB is ON (default), skip Firestore completely (0 Writes)
  if (shouldBypassFirestoreForChat(cleanChatId)) {
    if (broadcastLive) {
      console.log(
        `⚡ [ABA 0ms PUSH -> SSE (0 Firebase Writes)] Chat: ${cleanChatId} | Trx: ${trxId} | ${parsed.currency} ${parsed.amount} | ${parsed.payerName} | APV: ${parsed.apv}`
      );
    }
    return mergedInMemory;
  }

  if (Date.now() < firestoreQuotaExhaustedUntil) {
    return mergedInMemory;
  }

  // Non-blocking background Firestore persistence when Bypass DB is OFF
  const writeStartMs = performance.now();
  const cloudDoc = { ...docPayload };
  if (!claim) {
    // Never write empty claim fields: with merge they would erase a claim already saved in the cloud
    delete cloudDoc.claimedByOrderId;
    delete cloudDoc.claimedByInvoiceNo;
  }
  db.collection("aba_payments")
    .doc(trxId)
    .set(cloudDoc, { merge: true })
    .then(() => {
      if (broadcastLive) {
        const elapsedMs = Math.round(performance.now() - writeStartMs);
        console.log(
          `⚡ [ABA VERIFIED -> SSE+CLOUD (${elapsedMs}ms)] Chat: ${cleanChatId} | Trx: ${trxId} | ${parsed.currency} ${parsed.amount} | ${parsed.payerName} (${parsed.maskedAccount}) | APV: ${parsed.apv}`
        );
      }
    })
    .catch((e) => {
      const errMsg = String(e?.message || e || "");
      if (e?.code === 8 || /RESOURCE_EXHAUSTED|Quota exceeded/i.test(errMsg)) {
        firestoreQuotaExhaustedUntil = Date.now() + 10 * 60 * 1000;
        console.warn(
          "⚠️ Firestore Daily Quota Exhausted — Serving payments directly via Render SSE (/events) & HTTP (/recent, /history)!"
        );
      }
    });

  return mergedInMemory;
}

// 7. Native TCP Transport in Node.js
const client = new TelegramClient(new StringSession(sessionStr), apiId, apiHash, {
  connectionRetries: 10,
  retryDelay: 1000,
  autoReconnect: true,
  useWSS: false,
});

client.setLogLevel("error");

await loadSavedClaims();
await client.connect();
const telegramAuthorized = await client.checkAuthorization().catch(() => false);
if (!telegramAuthorized) {
  console.error("❌ TG_SESSION is not logged in. Create a new session and update TG_SESSION. No payment can be read.");
}

// 7B. Trusted sender: only the ABA PayWay bot can announce a payment
const PAYWAY_BOT_USERNAME = String(process.env.PAYWAY_BOT_USERNAME || "PayWayByABA_bot").trim().replace(/^@/, "");
const trustedSenderIds = new Set(
  String(process.env.PAYWAY_SENDER_IDS || "").split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean)
);
const rejectedSenders = new Map(); // senderId -> count, shown to Admins on /health

async function resolveTrustedBot() {
  try {
    const bot = await client.getEntity(PAYWAY_BOT_USERNAME);
    if (!bot?.bot) throw new Error(`@${PAYWAY_BOT_USERNAME} is not a bot`);
    trustedSenderIds.add(String(bot.id));
    console.log(`✅ Trusted PayWay sender: @${PAYWAY_BOT_USERNAME} (${bot.id})`);
    return true;
  } catch (e) {
    console.error(`❌ Could not confirm @${PAYWAY_BOT_USERNAME}: ${e.message}. Retrying every minute.`);
    return false;
  }
}
if (!(await resolveTrustedBot())) {
  const retry = setInterval(async () => {
    if (await resolveTrustedBot()) clearInterval(retry);
  }, 60 * 1000);
}

function isFromPayWay(msg) {
  const from = msg?.fromId;
  const senderId = String(msg?.senderId || from?.userId || from?.channelId || from?.chatId || "");
  if (senderId && trustedSenderIds.has(senderId)) return true;
  const key = senderId || "unknown";
  if (!rejectedSenders.has(key)) {
    console.warn(
      `🚫 Ignored a payment-style message from sender ${key} (not the PayWay bot). ` +
        `If this IS your PayWay sender, add it to PAYWAY_SENDER_IDS.`
    );
  }
  if (rejectedSenders.size > 200) rejectedSenders.clear();
  rejectedSenders.set(key, (rejectedSenders.get(key) || 0) + 1);
  return false;
}
console.log("==================================================================");
console.log("⚡ Connected to Telegram MTProto (Phase 1: 0ms SSE Push + UTC+7)!");
console.log("   Allowed Shop Chat IDs:", Array.from(getEffectiveAllowedChatIds()));
console.log("   Render Endpoint (payway_secrets):", getEffectiveRenderListenerUrl());
console.log("==================================================================");

// 8. Target Dialog & Direct Peer Resolver Cache
let cachedTargetDialogs = [];
const resolvedPeerByNormId = new Map();
let lastDialogRefreshMs = 0;
let isSweeping = false;
let activeSweepPromise = null;
let sweepPausedUntilMs = 0;

async function resolveWhitelistedPeers(forceRefresh = false, targetChatIdFilter = "") {
  const now = Date.now();
  if (!forceRefresh && cachedTargetDialogs.length > 0 && now - lastDialogRefreshMs < 300000) {
    if (!targetChatIdFilter) return cachedTargetDialogs;
    const filterNorms = parseFilterChatSet(targetChatIdFilter);
    if (!filterNorms) return cachedTargetDialogs;
    const filtered = cachedTargetDialogs.filter((d) => filterNorms.has(d.normId));
    if (filtered.length > 0) return filtered;
  }

  try {
    const dialogs = await client.getDialogs({ limit: 100 });
    const matched = [];
    for (const d of dialogs) {
      const dialogIdStr = String(d.id || "");
      const norm = normalizeChatId(dialogIdStr);
      if ((d.isGroup || d.isChannel) && isChatAllowed(dialogIdStr)) {
        const entry = { chatId: dialogIdStr, normId: norm, entity: d.entity, title: d.title || "" };
        matched.push(entry);
        resolvedPeerByNormId.set(norm, entry);
      }
    }

    for (const normId of getEffectiveAllowedChatIds()) {
      const known = resolvedPeerByNormId.get(normId);
      if (known) {
        // Resolved earlier but outside the latest 100 dialogs: keep sweeping it
        if (!matched.some((m) => m.normId === normId)) matched.push(known);
      } else {
        const rawHint = configuredRawChatIdMap.get(normId) || `-${normId}`;
        const candidates = [rawHint, `-100${normId}`, `-${normId}`];
        for (const cand of candidates) {
          try {
            const ent = await client.getInputEntity(cand);
            if (ent) {
              const entry = { chatId: cand, normId, entity: ent, title: `Chat ${cand}` };
              matched.push(entry);
              resolvedPeerByNormId.set(normId, entry);
              break;
            }
          } catch (e) {}
        }
      }
    }

    cachedTargetDialogs = matched;
    lastDialogRefreshMs = now;
  } catch (err) {
    console.warn("Dialog discovery warning:", err.message || err);
  }

  if (!targetChatIdFilter) return cachedTargetDialogs;
  const filterNorms = parseFilterChatSet(targetChatIdFilter);
  if (!filterNorms) return cachedTargetDialogs;
  return cachedTargetDialogs.filter((d) => filterNorms.has(d.normId));
}

// 9. DEEP HISTORICAL TELEGRAM BACKFILL ENGINE (`/history`)
async function fetchHistoricalGroupMessages({
  chatId = "",
  startMs = 0,
  endMs = Date.now(),
  maxMessagesPerChat = 800,
} = {}) {
  const peers = await resolveWhitelistedPeers(false, chatId);
  if (!peers || peers.length === 0) {
    await refreshConfiguredShopChatIds();
    await resolveWhitelistedPeers(true, chatId);
  }
  const activePeers = await resolveWhitelistedPeers(false, chatId);
  const extractedResults = [];
  const safeEndSec = Math.floor((Number(endMs) || Date.now()) / 1000) + 120;
  const safeStartMs = Number(startMs) > 0 ? Number(startMs) - 120000 : 0;
  const cap = Math.min(2000, Math.max(50, Number(maxMessagesPerChat) || 800));

  for (const peerObj of activePeers) {
    if (!isChatAllowed(peerObj.chatId, chatId)) continue;

    let offsetId = 0;
    let fetchedCount = 0;
    let reachedBeforeStart = false;

    while (fetchedCount < cap && !reachedBeforeStart) {
      const batchLimit = Math.min(100, cap - fetchedCount);
      const queryOpts = { limit: batchLimit };
      if (offsetId > 0) {
        queryOpts.offsetId = offsetId;
      } else if (endMs && Number(endMs) < Date.now() - 60000) {
        queryOpts.offsetDate = safeEndSec;
      }

      let messages = [];
      try {
        messages = await client.getMessages(peerObj.entity, queryOpts);
      } catch (err) {
        console.warn(`Historical getMessages warning for ${peerObj.chatId}:`, err.message);
        break;
      }

      if (!messages || messages.length === 0) break;

      for (const msg of messages) {
        fetchedCount++;
        if (msg.id && (offsetId === 0 || msg.id < offsetId)) {
          offsetId = msg.id;
        }

        const msgServerMs = msg.date ? Number(msg.date) * 1000 : Date.now();
        if (safeStartMs > 0 && msgServerMs < safeStartMs) {
          reachedBeforeStart = true;
          break;
        }
        if (endMs && msgServerMs > Number(endMs) + 120000) {
          continue;
        }

        const text = msg?.message || msg?.text || "";
        if (!text) continue;

        const parsed = parseABAPayWay(text, msgServerMs);
        if (parsed && parsed.trxId && isFromPayWay(msg)) {
          const saved = await saveParsedPaymentToFirestore(
            parsed,
            peerObj.chatId,
            msgServerMs,
            false
          );
          if (saved) {
            extractedResults.push(saved);
          }
        }
      }

      if (messages.length < batchLimit) break;
    }
  }

  extractedResults.sort((a, b) => (Number(b.receivedAt) || 0) - (Number(a.receivedAt) || 0));
  return extractedResults;
}

// 10. HTTP Server (`/health`, `/recent`, `/history`, `/events`, `/waiting`, `/claim`, `/payment`, `/delete`, `/sync-config`, `/b2c/*`)
const port = Number(process.env.PORT || 10000);
const allowedOrigins = String(process.env.ALLOWED_ORIGINS || "").split(/[\s,;]+/).map((s) => s.trim().replace(/\/+$/, "")).filter(Boolean);
const historyInFlight = new Map(); // identical /history requests share one Telegram scan
let lastConfigSyncMs = 0;

function sendJson(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  res.end(JSON.stringify(body));
}

async function handleRequest(req, res) {
  const origin = String(req.headers.origin || "");
  if (allowedOrigins.length === 0) {
    res.setHeader("Access-Control-Allow-Origin", "*");
  } else if (allowedOrigins.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
  }
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  if (req.method === "OPTIONS") {
    res.writeHead(204);
    return res.end();
  }

  let urlObj;
  try {
    urlObj = new URL(`http://localhost${String(req.url || "/").replace(/^\/+/, "/")}`);
  } catch (e) {
    return sendJson(res, 400, { ok: false, error: "Bad request" });
  }
  const pathname = urlObj.pathname;
  const query = (name) => String(urlObj.searchParams.get(name) || "").trim();

  // Public status for keep-alive pings. Contains no payment or shop data.
  if (pathname === "/" || pathname === "/health") {
    const access = readToken(req, urlObj) ? await resolveAccess(readToken(req, urlObj)) : { level: "none" };
    return sendJson(res, 200, {
      ok: true,
      service: "solaris-aba-listener-v9",
      ts: Date.now(),
      uptimeSeconds: Math.round(process.uptime()),
      telegramReady: telegramAuthorized && client.connected !== false,
      payWaySenderReady: trustedSenderIds.size > 0,
      loginRequired: REQUIRE_LOGIN,
      savesB2cOrders: true,
      ...(access.level === "admin" ? { rejectedSenders: Object.fromEntries(rejectedSenders), streams: sseClients.size } : {}),
    });
  }

  const ip = String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "").split(",")[0].trim();
  // Checked before the login so junk tokens cannot be used to flood the login check
  if (isRateLimited(`ip:${ip}`, 1200)) return sendJson(res, 429, { ok: false, error: "Too many requests" });

  const access = await resolveAccess(readToken(req, urlObj));
  if (access.level === "unavailable") return sendJson(res, 503, { ok: false, error: "Login check unavailable, retry" });
  if (access.level === "none") return sendJson(res, 401, { ok: false, error: "Login required" });

  if (pathname.startsWith("/b2c/")) return handleB2cRequest(pathname, req, res, access);

  const isCustomer = access.level === "customer";
  const filterChatParam = query("chatId");
  const filterSet = parseFilterChatSet(filterChatParam);
  if (isCustomer) {
    if (isRateLimited(`c:${access.key}`, 240)) return sendJson(res, 429, { ok: false, error: "Too many requests" });
    if (["/history", "/delete", "/sync-config", "/claim", "/waiting"].includes(pathname)) return sendJson(res, 403, { ok: false, error: "Staff only" });
    if (!filterSet) return sendJson(res, 400, { ok: false, error: "chatId is required" });
  }

  // Config reload
  if (pathname === "/sync-config") {
    if (Date.now() - lastConfigSyncMs > 5000) {
      lastConfigSyncMs = Date.now();
      await refreshConfiguredShopChatIds();
      await resolveWhitelistedPeers(true);
    }
    return sendJson(res, 200, {
      ok: true,
      renderListenerSource: dynamicRenderUrlSource,
      ...(access.level === "admin" || access.level === "staff"
        ? { allowedChatIds: Array.from(getEffectiveAllowedChatIds()), bypassFirebaseDbMap: Object.fromEntries(bypassDbByChatIdMap) }
        : {}),
    });
  }

  // Historical backfill
  if (pathname === "/history") {
    const startMs = Number(query("startMs")) || 0;
    const endMs = Number(query("endMs")) || Date.now();
    const limit = Number(query("limit")) || 800;
    // Apps send endMs = "now", so round it for the shared key
    const key = `${filterChatParam}|${startMs}|${Math.floor(endMs / 10000)}|${limit}`;
    let job = historyInFlight.get(key);
    if (!job) {
      if (historyInFlight.size >= 6) return sendJson(res, 429, { ok: false, error: "Busy, retry shortly" });
      job = fetchHistoricalGroupMessages({ chatId: filterChatParam, startMs, endMs, maxMessagesPerChat: limit });
      historyInFlight.set(key, job);
      job.catch(() => {}).finally(() => historyInFlight.delete(key));
    }
    const payments = await job;
    return sendJson(res, 200, { ok: true, count: payments.length, chatId: filterChatParam, startMs, endMs, payments });
  }

  // Live stream
  if (pathname === "/events" || pathname === "/stream" || pathname === "/sse") {
    if (sseClients.size >= 1000) return sendJson(res, 503, { ok: false, error: "Too many streams" });
    // No Nagle delay: a payment leaves in its own packet immediately
    req.socket?.setNoDelay?.(true);
    req.socket?.setKeepAlive?.(true, 15000);

    const rawSnapshot = urlObj.searchParams.get("snapshotLimit");
    const snapshotLimit = Math.min(isCustomer ? 10 : 120, Math.max(0, rawSnapshot === null ? 30 : Number(rawSnapshot) || 0));
    const initialPayments = collectPayments({ filterSet, limit: snapshotLimit, isCustomer, customerUid: access.key });

    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    });
    res.flushHeaders?.();
    res.write(`retry: 1000\ndata: ${JSON.stringify({ type: "CONNECTED", ts: Date.now(), payments: initialPayments })}\n\n`);

    const clientEntry = { res, filterSet, access, expiresAtMs: access.expiresAtMs || 0 };
    sseClients.add(clientEntry);
    req.on("close", () => sseClients.delete(clientEntry));
    return;
  }

  // A POS bill starts (open=1) or stops (open=0) waiting for a payment
  if (pathname === "/waiting") {
    const terminal = query("terminal").slice(0, 60);
    const expectKhr = Math.round(Number(query("expectKhr"))) || 0;
    if (!terminal || !(expectKhr > 0)) return sendJson(res, 400, { ok: false, error: "terminal and expectKhr are required" });
    if (query("open") === "1") {
      if (openBills().size >= 500) return sendJson(res, 429, { ok: false, error: "Too many bills" });
      waitingBills.set(terminal, {
        chatIds: filterSet || new Set(), expectKhr, rate: Number(query("rate")) || 4000,
        name: query("name").slice(0, 60) || "Another cashier", untilMs: Date.now() + WAITING_BILL_MS,
      });
    } else if (waitingBills.get(terminal)?.expectKhr === expectKhr) {
      waitingBills.delete(terminal); // a changed amount was announced again, and that newer one stays
    }
    return sendJson(res, 200, { ok: true });
  }

  // Mark a payment as used
  if (pathname === "/claim") {
    const trxId = query("trxId");
    const orderId = query("orderId").slice(0, 120);
    const invoiceNo = query("invoiceNo").slice(0, 120);
    if (!/^[0-9A-Za-z-]{4,64}$/.test(trxId) || !orderId) return sendJson(res, 400, { ok: false, error: "trxId and orderId are required" });
    const payment = recentPaymentsMap.get(trxId);
    if (!payment && !["admin", "staff"].includes(access.level)) return sendJson(res, 404, { ok: false, error: "Unknown payment" });
    // verify=1 (POS): the bank record must exist here and fit the bill, checked before anything is claimed
    if (query("verify") === "1") {
      const bankPayment = findBankPayment(trxId);
      if (!bankPayment) return sendJson(res, 404, { ok: false, trxId, reason: "unknown_payment" });
      if (!isChatAllowed(bankPayment.chatId, filterSet)) return sendJson(res, 409, { ok: false, trxId, reason: "wrong_branch" });
      if (!isExpectedAmount(bankPayment, Number(query("expectKhr")), Number(query("rate")))) {
        return sendJson(res, 409, { ok: false, trxId, reason: "wrong_amount" });
      }
      // auto=1: no person has looked at it yet. When two bills wait for this amount, the cashiers decide
      if (query("auto") === "1" && !claimsByTrx.has(trxId)) {
        const others = otherWaiters(bankPayment, query("terminal"));
        if (others.length > 0) return sendJson(res, 409, { ok: false, trxId, reason: "same_amount", others });
      }
    }
    const result = claimPayment(trxId, orderId, invoiceNo, access);
    return sendJson(res, result.ok ? 200 : 409, {
      ok: result.ok,
      trxId,
      ...(result.ok && query("verify") === "1" ? { payment: findBankPayment(trxId) } : {}),
      ...(result.ok ? {} : { reason: "already_claimed", claimedByOrderId: result.claim.orderId }),
    });
  }

  // Look up one bank transaction (used by POS before handing over an online order)
  if (pathname === "/payment") {
    if (isCustomer) return sendJson(res, 403, { ok: false, error: "Staff only" });
    const payment = findBankPayment(query("trxId"));
    return sendJson(res, payment ? 200 : 404, payment ? { ok: true, payment } : { ok: false, reason: "unknown_payment" });
  }

  // Remove from the feed
  if (pathname === "/delete") {
    if (access.level !== "admin") return sendJson(res, 403, { ok: false, error: "Admin only" });
    const ids = (query("trxIds") || query("trxId")).split(/[\s,]+/).filter((id) => /^[0-9A-Za-z-]{4,64}$/.test(id)).slice(0, 400);
    const batch = db.batch();
    let removed = 0;
    for (const id of ids) {
      deletedTrxIds.add(id);
      const idx = recentPaymentsBuffer.findIndex((p) => String(p.trxId) === id);
      if (idx !== -1) {
        recentPaymentsBuffer.splice(idx, 1);
        removed++;
      }
      recentPaymentsMap.delete(id);
      batch.set(db.collection("listener_claims").doc(id), { trxId: id, deleted: true, claimedBy: access.key, claimedAtMs: Date.now() }, { merge: true });
    }
    if (ids.length > 0) await batch.commit();
    return sendJson(res, 200, { ok: true, removed });
  }

  // Payment feed
  if (pathname === "/recent" || pathname === "/payments") {
    if (query("scan") === "1") {
      await Promise.race([
        syncRecentGroupHistory(false, filterChatParam).catch(() => {}),
        new Promise((r) => setTimeout(r, 1200)),
      ]);
    }
    const rawLimit = Number(query("limit"));
    const limit = Math.min(isCustomer ? 60 : 2000, Math.max(1, rawLimit > 0 ? rawLimit : 300));
    const payments = collectPayments({
      filterSet,
      limit,
      isCustomer,
      customerUid: access.key,
      minMs: Math.max(Number(query("startMs")) || 0, Number(query("sinceMs")) || 0),
      maxMs: Number(query("endMs")) || 0,
    });
    const bypassMap = Object.fromEntries(
      Array.from(bypassDbByChatIdMap).filter(([id]) => !isCustomer || filterSet.has(id))
    );
    return sendJson(res, 200, {
      ok: true,
      status: "ok",
      service: "solaris-aba-listener-v9",
      ts: Date.now(),
      bypassFirebaseDbMap: bypassMap,
      cachedPayments: payments.length,
      firestoreQuotaPaused: Date.now() < firestoreQuotaExhaustedUntil,
      ...(isCustomer ? {} : { allowedChatIds: Array.from(getEffectiveAllowedChatIds()), uptimeSeconds: Math.round(process.uptime()) }),
      payments,
    });
  }

  return sendJson(res, 404, { ok: false, error: "Not found" });
}

function collectPayments({ filterSet, limit, customerUid = "", isCustomer = false, minMs = 0, maxMs = 0 }) {
  const out = [];
  for (let i = 0; i < recentPaymentsBuffer.length && out.length < limit; i++) {
    const p = recentPaymentsBuffer[i];
    const rec = Number(p.receivedAt) || 0;
    if (minMs > 0 && rec > 0 && rec < minMs) break; // sorted newest first
    if (maxMs > 0 && rec > maxMs) continue;
    if (!isChatAllowed(p.chatId, filterSet)) continue;
    if (isCustomer && !isVisibleToCustomer(p, customerUid)) continue;
    out.push(isCustomer ? toCustomerView(p) : p);
  }
  return out;
}

http
  .createServer((req, res) => {
    // One failed request must never stop the listener
    handleRequest(req, res).catch((err) => {
      console.error(`Request error on ${String(req.url || "").split("?")[0]}:`, err.message);
      if (!res.headersSent) sendJson(res, 500, { ok: false, error: "Server error" });
      else res.end();
    });
  })
  .listen(port, () => {
    console.log(`🌐 Listener active on port ${port} | login required: ${REQUIRE_LOGIN}`);
    if (!REQUIRE_LOGIN) console.warn("⚠️ Transition mode: requests without a login still see payment data. Set REQUIRE_LOGIN=true once all apps are updated.");
  });

// Dynamic Self-Keep-Alive Ping every 4 minutes using endpoint from Firestore `payway_secrets/`
setInterval(() => {
  try {
    const targetBase = getEffectiveRenderListenerUrl();
    if (!targetBase) return;
    const pingUrl = `${targetBase}/health?keepalive=${Date.now()}`;
    const transport = targetBase.startsWith("http://") ? http : https;
    transport
      .get(pingUrl, (res) => {
        res.resume();
      })
      .on("error", () => {});
  } catch (e) {}
}, 4 * 60 * 1000);

// 11A. REAL-TIME EVENT LISTENER
client.addEventHandler(async (ev) => {
  try {
    const rawMessage = ev.message?.message || ev.message?.text || "";
    if (!rawMessage) return;

    const peer = ev.message?.peerId;
    const incomingChatId = String(
      ev.chatId ||
        ev.message?.chatId ||
        (peer?.channelId ? `-100${peer.channelId}` : peer?.chatId ? `-${peer.chatId}` : "")
    );
    if (!isChatAllowed(incomingChatId)) return;

    const msgServerMs = ev.message?.date ? Number(ev.message.date) * 1000 : Date.now();
    const effectiveMs = Math.abs(Date.now() - msgServerMs) < 90000 ? Date.now() : msgServerMs;
    const parsed = parseABAPayWay(rawMessage, effectiveMs);
    if (!parsed || !isFromPayWay(ev.message)) return;

    await saveParsedPaymentToFirestore(parsed, incomingChatId, effectiveMs, true);
  } catch (err) {
    console.error("Live message error:", err.message);
  }
}, new NewMessage({}));

// 11B. RAW MTPROTO UPDATE FALLBACK
client.addEventHandler(async (update) => {
  try {
    const msgObj = update?.message || update?.newMessage?.message;
    const rawText = typeof msgObj === "string" ? msgObj : msgObj?.message || msgObj?.text || "";
    if (!rawText) return;

    const peer = msgObj?.peerId || update?.peerId;
    const rawPeerId = peer?.channelId
      ? `-100${peer.channelId}`
      : peer?.chatId
      ? `-${peer.chatId}`
      : "";

    if (!isChatAllowed(rawPeerId)) return;

    const msgServerMs = msgObj?.date ? Number(msgObj.date) * 1000 : Date.now();
    const effectiveMs = Math.abs(Date.now() - msgServerMs) < 90000 ? Date.now() : msgServerMs;
    const parsed = parseABAPayWay(rawText, effectiveMs);
    if (!parsed || !isFromPayWay(msgObj)) return;

    await saveParsedPaymentToFirestore(parsed, rawPeerId, effectiveMs, true);
  } catch (err) {
    console.error("Raw update error:", err.message);
  }
});

// 12. INITIAL BOOT & FAST LIVE TARGET-GROUP SWEEP (1.5s fallback cadence)
async function syncRecentGroupHistory(isInitialBoot = false, targetChatIdFilter = "") {
  if (Date.now() < sweepPausedUntilMs) return;
  if (isSweeping && activeSweepPromise) return activeSweepPromise;
  if (getEffectiveAllowedChatIds().size === 0) return;

  isSweeping = true;
  activeSweepPromise = (async () => {
    try {
      const peers = await resolveWhitelistedPeers(isInitialBoot, targetChatIdFilter);
      await Promise.all(
        peers.map(async (d) => {
          try {
            if (!isChatAllowed(d.chatId, targetChatIdFilter)) return;
            const messages = await client.getMessages(d.entity, {
              limit: isInitialBoot ? 120 : 5,
            });
            for (const msg of messages) {
              const text = msg?.message || msg?.text || "";
              if (!text) continue;
              const msgServerMs = msg.date ? Number(msg.date) * 1000 : Date.now();
              const effectiveMs =
                !isInitialBoot && Math.abs(Date.now() - msgServerMs) < 90000
                  ? Date.now()
                  : msgServerMs;
              const parsed = parseABAPayWay(text, effectiveMs);
              if (parsed && isFromPayWay(msg)) {
                await saveParsedPaymentToFirestore(
                  parsed,
                  d.chatId,
                  effectiveMs,
                  !isInitialBoot
                );
              }
            }
          } catch (innerErr) {
            // Telegram said to slow down: wait exactly as long as it asks instead of hitting it again
            if (Number(innerErr?.seconds) > 0) {
              sweepPausedUntilMs = Date.now() + (Number(innerErr.seconds) + 1) * 1000;
              console.warn(`Telegram asked the sweep to pause for ${innerErr.seconds}s. Live push is unaffected.`);
            }
          }
        })
      );
    } catch (err) {
      if (!/RPCError|INTERNAL|FLOOD/i.test(err.message || "")) {
        console.warn("History sweep warning:", err.message || err);
      }
    } finally {
      isSweeping = false;
      activeSweepPromise = null;
    }
  })();

  return activeSweepPromise;
}

await syncRecentGroupHistory(true);
if (rejectedSenders.size > 0 && recentPaymentsBuffer.length === 0) {
  console.error(
    "❌ Payment messages were found, but NONE came from the trusted PayWay bot. Real sender IDs:",
    Object.fromEntries(rejectedSenders),
    "— check PAYWAY_BOT_USERNAME, or put the correct ID in PAYWAY_SENDER_IDS."
  );
}

// Safety-net sweep: every 1.5s while a terminal is watching, every 15s when nobody is
let lastSweepMs = 0;
setInterval(() => {
  if (sseClients.size === 0 && Date.now() - lastSweepMs < 15000) return;
  lastSweepMs = Date.now();
  syncRecentGroupHistory(false);
}, 1500);

// On redeploy, release the Telegram session before the new instance uses it
const shutdown = async () => {
  await Promise.race([client.disconnect().catch(() => {}), new Promise((r) => setTimeout(r, 3000))]);
  process.exit(0);
};
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
