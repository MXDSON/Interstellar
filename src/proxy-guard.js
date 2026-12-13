import { createHash, timingSafeEqual } from "node:crypto";
import net from "node:net";

// New Wisp sessions an address may open, and how many may be open at once.
// Each session is also capped at MAX_STREAMS_PER_CONNECTION streams by wisp-js.
export const MAX_WISP_CONNECTIONS_PER_MINUTE = 20;
export const MAX_CONCURRENT_WISP_CONNECTIONS = 4;
export const MAX_STREAMS_PER_CONNECTION = 8;
export const MAX_GAME_FETCHES_PER_MINUTE = 60;

const WINDOW_MS = 60_000;
const wispBuckets = new Map();
const gameBuckets = new Map();

function digest(value) {
  return createHash("sha256").update(String(value), "utf8").digest();
}

export function safeEqual(left, right) {
  return timingSafeEqual(digest(left), digest(right));
}

export function proxyCredentials() {
  const user = process.env.BASIC_AUTH_USER ?? "";
  const password = process.env.BASIC_AUTH_PASSWORD ?? "";
  if (!user || !password) return null;
  return { user, password };
}

// 403 when no password is configured. 401 when a password is configured and the request is not it.
export function basicAuthDecision(authorizationHeader) {
  const creds = proxyCredentials();
  if (!creds) return { ok: false, status: 403 };
  const header = typeof authorizationHeader === "string" ? authorizationHeader : "";
  if (!header.startsWith("Basic ")) return { ok: false, status: 401 };
  let decoded = "";
  try {
    decoded = Buffer.from(header.slice("Basic ".length), "base64").toString("utf8");
  } catch {
    return { ok: false, status: 401 };
  }
  const split = decoded.indexOf(":");
  if (split < 0) return { ok: false, status: 401 };
  const user = decoded.slice(0, split);
  const password = decoded.slice(split + 1);
  if (!safeEqual(user, creds.user) || !safeEqual(password, creds.password)) return { ok: false, status: 401 };
  return { ok: true, status: 200 };
}

function ipv4Parts(host) {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map(part => (/^\d{1,3}$/.test(part) ? Number(part) : NaN));
  if (nums.some(n => !Number.isInteger(n) || n > 255)) return null;
  return nums;
}

function blockedIPv4(host) {
  const parts = ipv4Parts(host);
  if (!parts) return false;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

function blockedIPv6(host) {
  const lower = host.toLowerCase();
  if (lower === "::" || lower === "::1") return true;
  const mapped = lower.match(/(?:^|:)ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return blockedIPv4(mapped[1]);
  const first = lower.startsWith("::") ? "0" : lower.split(":")[0];
  const hextet = Number.parseInt(first || "0", 16);
  if (!Number.isInteger(hextet)) return true;
  // fc00::/7 unique local, fe80::/10 link-local.
  if (hextet >= 0xfc00 && hextet <= 0xfdff) return true;
  if (hextet >= 0xfe80 && hextet <= 0xfebf) return true;
  return false;
}

export function isBlockedProxyTarget(raw) {
  if (typeof raw !== "string") return true;
  let host = raw.trim().toLowerCase();
  if (!host) return true;
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (host.startsWith("[") && host.includes("]")) host = host.slice(1, host.indexOf("]"));
  const zone = host.indexOf("%");
  if (zone !== -1) host = host.slice(0, zone);
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (host === "metadata.google.internal" || host === "metadata.internal") return true;
  if (host.includes(":")) return blockedIPv6(host);
  if (ipv4Parts(host)) return blockedIPv4(host);
  return false;
}

export function clientAddress(req) {
  const forwarded = req.headers?.["x-forwarded-for"];
  if (typeof forwarded === "string" && forwarded) {
    const first = forwarded.split(",")[0].trim();
    if (net.isIP(first)) return first;
  }
  return req.socket?.remoteAddress || "unknown";
}

function prune(stamps, now) {
  return stamps.filter(stamp => now - stamp < WINDOW_MS);
}

export function takeWispConnection(ip) {
  const now = Date.now();
  const bucket = wispBuckets.get(ip) ?? { stamps: [], active: 0 };
  bucket.stamps = prune(bucket.stamps, now);
  if (bucket.stamps.length >= MAX_WISP_CONNECTIONS_PER_MINUTE || bucket.active >= MAX_CONCURRENT_WISP_CONNECTIONS) {
    wispBuckets.set(ip, bucket);
    return false;
  }
  bucket.stamps.push(now);
  bucket.active += 1;
  wispBuckets.set(ip, bucket);
  return true;
}

export function releaseWispConnection(ip) {
  const bucket = wispBuckets.get(ip);
  if (!bucket || bucket.active < 1) return;
  bucket.active -= 1;
}

export function takeGameFetch(ip) {
  const now = Date.now();
  const bucket = gameBuckets.get(ip) ?? { stamps: [] };
  bucket.stamps = prune(bucket.stamps, now);
  if (bucket.stamps.length >= MAX_GAME_FETCHES_PER_MINUTE) {
    gameBuckets.set(ip, bucket);
    return false;
  }
  bucket.stamps.push(now);
  gameBuckets.set(ip, bucket);
  return true;
}
