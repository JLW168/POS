/**
 * ABA PayWay Telegram Group Listener Bridge — Phase 1 Ultra-Fast Push Edition (listener.mjs)
 *
 * PHASE 1 SPEED & LATENCY UPGRADES:
 * 1. 0ms BROADCAST-FIRST SSE PIPELINE:
 *    - Enables TCP_NODELAY (`setNoDelay(true)`) + `res.flushHeaders()` on `/events`, `/stream`, `/sse`
 *      to eliminate Nagle buffering delays (saves 40ms–200ms per payment push).
 *    - Broadcasts new live payments to matching SSE clients IMMEDIATELY before ring-buffer
 *      maintenance or Firestore writes.
 *    - Supports `?chatId=` scoped SSE subscriptions & lean initial snapshots (`?snapshotLimit=30`)
 *      so terminals only receive their own branch's payments with minimal parse overhead.
 * 2. O(1) IN-MEMORY RING BUFFER (NO 2,000-ITEM SORT PER MESSAGE):
 *    - Prepends in-order live payments in O(1) time instead of running `Array.sort()` on 2,000 items.
 *    - Uses binary insertion only for out-of-order historical backfill items.
 * 3. EXACT CAMBODIA (UTC+7) TIMESTAMP ALIGNMENT:
 *    - Fixes `parseAbaPaidAtToMs()` to anchor ABA PayWay wall-clock strings to Asia/Phnom_Penh (UTC+7)
 *      instead of Render's UTC+0 server clock, eliminating 7-hour timestamp drift.
 * 4. FAST FALLBACK SWEEP + INSTANT `?scan=1` MICRO-SWEEP + `?sinceMs=` DELTA FEED:
 *    - Cuts missed-push fallback sweep interval from 3,500ms to 1,500ms (`limit: 5`).
 *    - `/recent?scan=1` awaits a bounded micro-sweep (max 1,200ms) so manual/fallback checks return
 *      fresh Telegram messages immediately.
 *    - Supports `?sinceMs=` on `/recent` for tiny delta payloads.
 */
import http from "node:http";
import https from "node:https";
import { TelegramClient } from "telegram";
import { StringSession } from "telegram/sessions/index.js";
import { NewMessage } from "telegram/events/index.js";
import { initializeApp, applicationDefault, cert } from "firebase-admin/app";
import { getFirestore } from "firebase-admin/firestore";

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
const sseClients = new Set(); // Set<{ res, filterSet: Set<string> | null }>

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

function broadcastToSseClients(paymentObj) {
  if (!paymentObj || sseClients.size === 0) return;
  const normChat = normalizeChatId(paymentObj.chatId || "");
  const payload = `data: ${JSON.stringify(paymentObj)}\n\n`;

  for (const clientEntry of sseClients) {
    // Respect optional per-terminal `?chatId=` filter so shops only get their own events
    if (clientEntry.filterSet && normChat && !clientEntry.filterSet.has(normChat)) {
      continue;
    }
    try {
      clientEntry.res.write(payload);
    } catch (e) {
      sseClients.delete(clientEntry);
    }
  }
}

// 15s SSE heartbeat keeps Render proxy & mobile NAT tunnels warm without buffering
setInterval(() => {
  if (sseClients.size === 0) return;
  const beat = `: heartbeat ${Date.now()}\n\n`;
  for (const clientEntry of sseClients) {
    try {
      clientEntry.res.write(beat);
    } catch (e) {
      sseClients.delete(clientEntry);
    }
  }
}, 15000);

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

  // O(1) Duplicate Fast-Path: avoids double-work when both NewMessage & Raw MTProto fire
  if (savedTrxMemory.has(trxId)) {
    return recentPaymentsMap.get(trxId) || null;
  }
  savedTrxMemory.add(trxId);

  const effectiveReceivedAt =
    Number(messageTimestampMs) > 0 ? Number(messageTimestampMs) : Date.now();

  const existing = recentPaymentsMap.get(trxId);
  const docPayload = {
    ...parsed,
    chatId: cleanChatId,
    receivedAt: effectiveReceivedAt,
    claimedByOrderId: existing?.claimedByOrderId || null,
    claimedByInvoiceNo: existing?.claimedByInvoiceNo || null,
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
  db.collection("aba_payments")
    .doc(trxId)
    .set(docPayload, { merge: true })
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

await client.connect();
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
      if (!resolvedPeerByNormId.has(normId)) {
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
        if (parsed && parsed.trxId) {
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

// 10. HTTP Server (`/recent`, `/history`, `/sync-config`, `/events`, `/claim`, `/delete`)
const port = Number(process.env.PORT || 10000);
http
  .createServer(async (req, res) => {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");

    if (req.method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    const urlObj = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    const pathname = urlObj.pathname;
    const shouldScan = urlObj.searchParams.get("scan") === "1";
    const filterChatParam = String(urlObj.searchParams.get("chatId") || "").trim();

    // Endpoint 0: Instant Config & Whitelist Reload (`/sync-config`)
    if (pathname === "/sync-config") {
      await refreshConfiguredShopChatIds();
      await resolveWhitelistedPeers(true);
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(
        JSON.stringify({
          ok: true,
          renderListenerUrl: getEffectiveRenderListenerUrl(),
          renderListenerSource: dynamicRenderUrlSource,
          renderUrlByShopId: Object.fromEntries(renderUrlByShopIdMap),
          allowedChatIds: Array.from(getEffectiveAllowedChatIds()),
          bypassFirebaseDbMap: Object.fromEntries(bypassDbByChatIdMap),
        })
      );
      return;
    }

    // Endpoint A: Deep Historical Backfill (`/history?chatId=...&startMs=...&endMs=...&limit=800`)
    if (pathname === "/history") {
      try {
        const startMs = Number(urlObj.searchParams.get("startMs")) || 0;
        const endMs = Number(urlObj.searchParams.get("endMs")) || Date.now();
        const limit = Number(urlObj.searchParams.get("limit")) || 800;

        const historicalPayments = await fetchHistoricalGroupMessages({
          chatId: filterChatParam,
          startMs,
          endMs,
          maxMessagesPerChat: limit,
        });

        res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
        res.end(
          JSON.stringify({
            ok: true,
            count: historicalPayments.length,
            chatId: filterChatParam,
            startMs,
            endMs,
            payments: historicalPayments,
          })
        );
      } catch (err) {
        res.writeHead(500, { "Content-Type": "application/json", "Cache-Control": "no-store" });
        res.end(JSON.stringify({ ok: false, error: err.message || "History scan failed" }));
      }
      return;
    }

    // Endpoint B: Ultra-Fast Zero-Delay Server-Sent Events (`/events`, `/stream`, `/sse`)
    if (pathname === "/events" || pathname === "/stream" || pathname === "/sse") {
      // Disable Nagle's algorithm & enable TCP keepalive for 0ms packet flushing
      try {
        req.socket?.setNoDelay?.(true);
        req.socket?.setKeepAlive?.(true, 15000);
      } catch (e) {}

      const filterSet = parseFilterChatSet(filterChatParam);
      const snapshotLimit = Math.min(
        120,
        Math.max(0, Number(urlObj.searchParams.get("snapshotLimit")) || 30)
      );

      const initialPayments = [];
      if (snapshotLimit > 0) {
        for (let i = 0; i < recentPaymentsBuffer.length && initialPayments.length < snapshotLimit; i++) {
          const p = recentPaymentsBuffer[i];
          if (isChatAllowed(p.chatId, filterSet)) {
            initialPayments.push(p);
          }
        }
      }

      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache, no-transform",
        Connection: "keep-alive",
        "X-Accel-Buffering": "no",
      });
      if (typeof res.flushHeaders === "function") {
        res.flushHeaders();
      }
      res.write(
        `retry: 1000\ndata: ${JSON.stringify({
          type: "CONNECTED",
          ts: Date.now(),
          payments: initialPayments,
        })}\n\n`
      );

      const clientEntry = { res, filterSet };
      sseClients.add(clientEntry);
      req.on("close", () => sseClients.delete(clientEntry));
      return;
    }

    // Endpoint C: Mark a payment as claimed in memory (`/claim`)
    if (pathname === "/claim") {
      const trxId = String(urlObj.searchParams.get("trxId") || "").trim();
      const orderId = String(urlObj.searchParams.get("orderId") || "").trim();
      const invoiceNo = String(urlObj.searchParams.get("invoiceNo") || "").trim();
      if (trxId) {
        const found = recentPaymentsMap.get(trxId);
        if (found) {
          found.claimedByOrderId = orderId || "CLAIMED";
          if (invoiceNo) found.claimedByInvoiceNo = invoiceNo;
        }
      }
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ ok: true, trxId }));
      return;
    }

    // Endpoint D: Delete payment(s) from in-memory ring buffer (`/delete`)
    if (pathname === "/delete") {
      const rawIds = String(
        urlObj.searchParams.get("trxIds") || urlObj.searchParams.get("trxId") || ""
      ).trim();
      const idsToDelete = new Set(
        rawIds
          .split(/[\s,]+/)
          .map((s) => s.trim())
          .filter(Boolean)
      );
      let removed = 0;
      if (idsToDelete.size > 0) {
        for (let i = recentPaymentsBuffer.length - 1; i >= 0; i--) {
          const itemTrx = String(recentPaymentsBuffer[i]?.trxId || "").trim();
          if (idsToDelete.has(itemTrx)) {
            recentPaymentsBuffer.splice(i, 1);
            recentPaymentsMap.delete(itemTrx);
            savedTrxMemory.delete(itemTrx);
            removed++;
          }
        }
      }
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ ok: true, removed }));
      return;
    }

    // Fast bounded micro-sweep on `?scan=1` so "Check Now" & fallback polls get fresh Telegram data immediately
    if (shouldScan) {
      await Promise.race([
        syncRecentGroupHistory(false, filterChatParam).catch(() => {}),
        new Promise((r) => setTimeout(r, 1200)),
      ]);
    }

    // Endpoint E: JSON Payment Feed (`/recent`, `/payments`, or root `/?scan=1`)
    const filterSet = parseFilterChatSet(filterChatParam);
    const startMsParam = Number(urlObj.searchParams.get("startMs")) || 0;
    const sinceMsParam = Number(urlObj.searchParams.get("sinceMs")) || 0;
    const effectiveMinMs = Math.max(startMsParam, sinceMsParam);
    const endMsParam = Number(urlObj.searchParams.get("endMs")) || 0;
    const rawLimit = Number(urlObj.searchParams.get("limit"));
    const limitParam = Math.min(2000, Math.max(1, isNaN(rawLimit) || rawLimit <= 0 ? 300 : rawLimit));

    const matchedPayments = [];
    for (let i = 0; i < recentPaymentsBuffer.length; i++) {
      const p = recentPaymentsBuffer[i];
      const rec = Number(p.receivedAt) || 0;
      // Early exit: buffer is sorted descending by receivedAt
      if (effectiveMinMs > 0 && rec > 0 && rec < effectiveMinMs) break;
      if (endMsParam > 0 && rec > endMsParam) continue;
      if (!isChatAllowed(p.chatId, filterSet)) continue;
      matchedPayments.push(p);
      if (matchedPayments.length >= limitParam) break;
    }

    res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    res.end(
      JSON.stringify({
        ok: true,
        status: "ok",
        service: "solaris-aba-listener-v7-fastpush",
        ts: Date.now(),
        uptimeSeconds: Math.round(process.uptime()),
        renderListenerUrl: getEffectiveRenderListenerUrl(),
        renderListenerSource: dynamicRenderUrlSource,
        allowedChatIds: Array.from(getEffectiveAllowedChatIds()),
        bypassFirebaseDbMap: Object.fromEntries(bypassDbByChatIdMap),
        cachedPayments: matchedPayments.length,
        firestoreQuotaPaused: Date.now() < firestoreQuotaExhaustedUntil,
        payments: matchedPayments,
      })
    );
  })
  .listen(port, () => {
    console.log(`🌐 Listener HTTP, History & 0ms SSE server active on port ${port}`);
  });

// Dynamic Self-Keep-Alive Ping every 4 minutes using endpoint from Firestore `payway_secrets/`
setInterval(() => {
  try {
    const targetBase = getEffectiveRenderListenerUrl();
    if (!targetBase) return;
    const pingUrl = `${targetBase}/?keepalive=${Date.now()}`;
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
    if (!parsed) return;

    await saveParsedPaymentToFirestore(parsed, incomingChatId, effectiveMs, true);
  } catch (err) {}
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
    if (!parsed) return;

    await saveParsedPaymentToFirestore(parsed, rawPeerId, effectiveMs, true);
  } catch (err) {}
});

// 12. INITIAL BOOT & FAST LIVE TARGET-GROUP SWEEP (1.5s fallback cadence)
async function syncRecentGroupHistory(isInitialBoot = false, targetChatIdFilter = "") {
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
              if (parsed) {
                await saveParsedPaymentToFirestore(
                  parsed,
                  d.chatId,
                  effectiveMs,
                  !isInitialBoot
                );
              }
            }
          } catch (innerErr) {}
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
setInterval(() => syncRecentGroupHistory(false), 1500);
