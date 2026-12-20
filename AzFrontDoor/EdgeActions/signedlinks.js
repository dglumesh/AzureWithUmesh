// @ts-check

/**
 * Azure Front Door edge action: expiring signed links (HMAC-SHA256)
 * ------------------------------------------------------------------
 * Protects everything under /secure/. A link is valid only if:
 *   - it carries ?exp=<unix seconds>&sig=<hex>
 *   - sig == HMAC-SHA256(SECRET, "<path>|<exp>") in lowercase hex
 *   - exp is still in the future (checked against the edge clock)
 *
 * Example:
 *   /secure/q4-report?exp=1797224520&sig=62cfc9d4...(64 hex chars)
 *
 * Result is returned to the client in the "x-edge-auth" response header:
 *   valid; expires-in=87s | denied; reason=missing-token|expired|bad-signature|...
 *
 * Also guards POST /api/links (the link-issuing API) with a proof-of-work:
 *   the caller must find x-pow-nonce so that
 *   SHA-256("pow-v1|POST|/api/links|<query>|<x-pow-ts>|<x-pow-nonce>")
 *   starts with POW_MIN_BITS zero bits, and x-pow-ts must be within 2 minutes.
 *
 * Pure JavaScript: no imports, no atob/TextEncoder/crypto needed.
 */

// ---------------- configuration ----------------
// SECRET: replace this placeholder with your own long random value (for example
// `openssl rand -hex 32`) when you create the version. The app that issues links must
// use the same value. Never commit the real one: anyone who can read the edge action's
// version code in the portal can also see it.
const SECRET = "change-me-to-a-long-random-string";
const PROTECTED_PREFIX = "/secure/";                 // only these paths need a signature
const MAX_TTL_SECONDS = 24 * 60 * 60;                // refuse links valid longer than 24 h
// The demo app serves real pages under /secure/, so valid links keep their path.
// Set to "/" to send valid links to the home page instead.
const FORWARD_VALID_TO = "";
const POW_PATH = "/api/links";                       // proof-of-work protects this API
const POW_MIN_BITS = 18;                             // ~262,000 hashes on average to solve
const POW_MAX_SKEW_SECONDS = 120;                    // a proof is usable for 2 minutes
// ------------------------------------------------

/**
 * @param {import("./edge_actions").EdgeActionEvent} event
 * @returns {import("./edge_actions").EdgeActionEvent}
 */
function handler(event) {
    try {
        return verifyLink(event);
    } catch (err) {
        // Fail closed: an unexpected error must never let a /secure/ request through unchecked.
        const message = String((err && err.message) || err).slice(0, 120);
        console.log("ERROR " + message);
        event.response.response_code = 403;
        event.response.headers["x-edge-auth"] = "denied; reason=edge-error";
        event.response.headers["x-edge-error"] = message;
        return event;
    }
}

/**
 * @param {import("./edge_actions").EdgeActionEvent} event
 * @returns {import("./edge_actions").EdgeActionEvent}
 */
function verifyLink(event) {
    const request = event.request;
    const response = event.response;
    const path = request.uri || "/";

    if (path === POW_PATH) {
        return verifyProofOfWork(event);
    }
    if (path.indexOf(PROTECTED_PREFIX) !== 0) {
        return event; // public path: do nothing
    }

    const query = parseQuery(request.query_string || "");
    const exp = query["exp"] || "";
    const sig = (query["sig"] || "").toLowerCase();

    if (!exp || !sig) return deny(event, 401, "missing-token", path, "");
    if (!/^\d{1,12}$/.test(exp)) return deny(event, 403, "bad-exp", path, "");
    if (!/^[0-9a-f]{64}$/.test(sig)) return deny(event, 403, "bad-signature", path, "");

    const clock = readClock(event.context || {});
    response.headers["x-edge-clock"] = clock.source;
    if (clock.seconds === null) return deny(event, 403, "clock-unavailable", path, clock.raw);

    const now = clock.seconds;
    const expiresAt = parseInt(exp, 10);
    const ttl = expiresAt - now;

    // Signature first, so a tampered link never reveals whether it was "expired".
    const expected = hmacSha256Hex(SECRET, path + "|" + exp);
    if (!constantTimeEqual(expected, sig)) return deny(event, 403, "bad-signature", path, clock.raw);
    if (ttl <= 0) return deny(event, 403, "expired", path, clock.raw);
    if (ttl > MAX_TTL_SECONDS) return deny(event, 403, "ttl-too-long", path, clock.raw);

    // Valid link: tell the origin, tell the client, forward the request.
    request.headers["x-edge-verified"] = "signed-link";
    request.headers["x-edge-link-expires"] = new Date(expiresAt * 1000).toISOString();
    if (FORWARD_VALID_TO) {
        request.uri = FORWARD_VALID_TO;
    }

    response.response_code = 200; // 200 = continue processing with these changes
    response.headers["x-edge-auth"] = "valid; expires-in=" + ttl + "s";

    console.log("ALLOW path=" + path + " ttl=" + ttl + "s now=" + clock.raw);
    return event;
}

/**
 * Bot shield: verify the caller spent CPU on a SHA-256 puzzle bound to this exact request.
 * @param {import("./edge_actions").EdgeActionEvent} event
 */
function verifyProofOfWork(event) {
    const request = event.request;
    const response = event.response;
    const path = request.uri || "/";
    if (String(request.method || "").toUpperCase() !== "POST") return event;

    const ts = request.headers["x-pow-ts"] || "";
    const nonce = request.headers["x-pow-nonce"] || "";
    if (!ts || !nonce) return deny(event, 403, "pow-missing", path, "");
    if (!/^\d{1,12}$/.test(ts) || !/^\d{1,15}$/.test(nonce)) return deny(event, 403, "pow-invalid", path, "");

    const clock = readClock(event.context || {});
    response.headers["x-edge-clock"] = clock.source;
    if (clock.seconds === null) return deny(event, 403, "clock-unavailable", path, clock.raw);
    if (Math.abs(clock.seconds - parseInt(ts, 10)) > POW_MAX_SKEW_SECONDS) return deny(event, 403, "pow-stale", path, clock.raw);

    const challenge = "pow-v1|POST|" + path + "|" + (request.query_string || "") + "|" + ts + "|" + nonce;
    const bits = leadingZeroBits(sha256(utf8Bytes(challenge)));
    if (bits < POW_MIN_BITS) return deny(event, 403, "pow-invalid", path, clock.raw);

    request.headers["x-edge-pow"] = "verified; bits=" + bits;
    response.response_code = 200;
    response.headers["x-edge-auth"] = "valid; pow-bits=" + bits;
    console.log("POW ok bits=" + bits + " query=" + (request.query_string || ""));
    return event;
}

/** @param {number[]} digest */
function leadingZeroBits(digest) {
    let bits = 0;
    for (let i = 0; i < digest.length; i++) {
        const b = digest[i];
        if (b === 0) { bits += 8; continue; }
        for (let mask = 0x80; mask > 0 && (b & mask) === 0; mask >>= 1) bits++;
        break;
    }
    return bits;
}

/**
 * Reject the request at the edge. Front Door accepts 401 or 403 here.
 * @param {import("./edge_actions").EdgeActionEvent} event
 * @param {number} code
 * @param {string} reason
 * @param {string} path
 * @param {string} nowRaw
 */
function deny(event, code, reason, path, nowRaw) {
    event.response.response_code = code;
    event.response.headers["x-edge-auth"] = "denied; reason=" + reason;
    event.response.headers["cache-control"] = "no-store";
    console.log("DENY " + code + " reason=" + reason + " path=" + path + " now=" + nowRaw);
    return event;
}

/** Parse "a=1&b=2" into {a:"1", b:"2"}. First value wins. @param {string} qs */
function parseQuery(qs) {
    /** @type {{[key: string]: string}} */
    const out = {};
    const parts = qs.replace(/^\?/, "").split("&");
    for (let i = 0; i < parts.length; i++) {
        const part = parts[i];
        if (!part) continue;
        const eq = part.indexOf("=");
        const key = eq < 0 ? part : part.slice(0, eq);
        const value = eq < 0 ? "" : part.slice(eq + 1);
        if (!(key in out)) out[key] = value;
    }
    return out;
}

/**
 * Current UTC time in seconds. Uses the "now" value Front Door puts in the
 * context; falls back to Date.now(). Fails closed if neither looks sane.
 * @param {{[key: string]: string | undefined}} context
 * @returns {{seconds: number | null, raw: string, source: string}}
 */
function readClock(context) {
    const raw = context["now"] === undefined || context["now"] === null ? "" : String(context["now"]).trim();
    let ms = NaN;
    let source = "context.now";

    if (raw) {
        if (/^\d+(\.\d+)?$/.test(raw)) {
            const n = parseFloat(raw);
            ms = n > 1e11 ? n : n * 1000; // epoch milliseconds or seconds
        } else {
            // ISO-like "2026-12-14T05:00:00Z", "2026-12-14 05:00:00", "...+0000", ".1234567Z"
            const m = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)\s*(Z|UTC|GMT|[+-]\d{2}:?\d{2})?$/i.exec(raw);
            if (m) {
                let zone = m[3] || "Z";
                if (/^(UTC|GMT)$/i.test(zone)) zone = "Z";
                if (/^[+-]\d{4}$/.test(zone)) zone = zone.slice(0, 3) + ":" + zone.slice(3);
                const time = m[2].replace(/(\.\d{3})\d+$/, "$1");
                ms = Date.parse(m[1] + "T" + time + zone.toUpperCase());
            } else {
                ms = Date.parse(raw); // e.g. "Mon, 14 Dec 2026 05:00:00 GMT"
            }
        }
    }

    if (isNaN(ms)) {
        source = raw ? "unparsed-now" : "no-context-now";
        try { ms = Date.now(); source += "+Date.now"; } catch (e) { ms = NaN; }
    }
    // Anything before 2020 means the clock is not usable: fail closed.
    if (isNaN(ms) || ms < 1577836800000) return { seconds: null, raw: raw || "missing", source: source + "+unusable" };
    return { seconds: Math.floor(ms / 1000), raw: raw || "Date.now()", source: source };
}

/** Compare two equal-length strings without an early exit. @param {string} a @param {string} b */
function constantTimeEqual(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return diff === 0;
}

// ---------------- HMAC-SHA256 (pure JS) ----------------

/** @param {string} key @param {string} message @returns {string} lowercase hex */
function hmacSha256Hex(key, message) {
    let k = utf8Bytes(key);
    if (k.length > 64) k = sha256(k);
    const inner = [];
    const outer = [];
    for (let i = 0; i < 64; i++) {
        const b = i < k.length ? k[i] : 0;
        inner.push(b ^ 0x36);
        outer.push(b ^ 0x5c);
    }
    const innerHash = sha256(inner.concat(utf8Bytes(message)));
    const mac = sha256(outer.concat(innerHash));
    let hex = "";
    for (let i = 0; i < mac.length; i++) hex += (mac[i] < 16 ? "0" : "") + mac[i].toString(16);
    return hex;
}

/** @param {string} s @returns {number[]} */
function utf8Bytes(s) {
    const out = [];
    for (let i = 0; i < s.length; i++) {
        let c = s.charCodeAt(i);
        if (c < 0x80) {
            out.push(c);
        } else if (c < 0x800) {
            out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
        } else if (c >= 0xd800 && c < 0xdc00 && i + 1 < s.length) {
            const c2 = s.charCodeAt(++i);
            c = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
            out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
        } else {
            out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
        }
    }
    return out;
}

const SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

/** @param {number} x @param {number} n */
function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
}

/** @param {number[]} message @returns {number[]} 32-byte digest */
function sha256(message) {
    const h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const bytes = message.slice();
    const bitLength = message.length * 8;
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) bytes.push(0);
    const hi = Math.floor(bitLength / 0x100000000);
    const lo = bitLength >>> 0;
    bytes.push((hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255,
               (lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255);

    const w = new Array(64);
    for (let offset = 0; offset < bytes.length; offset += 64) {
        for (let t = 0; t < 16; t++) {
            const j = offset + t * 4;
            w[t] = (bytes[j] << 24) | (bytes[j + 1] << 16) | (bytes[j + 2] << 8) | bytes[j + 3];
        }
        for (let t = 16; t < 64; t++) {
            const x = w[t - 15];
            const y = w[t - 2];
            const s0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3);
            const s1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10);
            w[t] = (w[t - 16] + s0 + w[t - 7] + s1) | 0;
        }
        let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (let t = 0; t < 64; t++) {
            const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const ch = (e & f) ^ (~e & g);
            const t1 = (hh + S1 + ch + SHA256_K[t] + w[t]) | 0;
            const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const t2 = (S0 + maj) | 0;
            hh = g; g = f; f = e; e = (d + t1) | 0;
            d = c; c = b; b = a; a = (t1 + t2) | 0;
        }
        h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
        h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
    }

    const out = [];
    for (let i = 0; i < 8; i++) {
        out.push((h[i] >>> 24) & 255, (h[i] >>> 16) & 255, (h[i] >>> 8) & 255, h[i] & 255);
    }
    return out;
}
