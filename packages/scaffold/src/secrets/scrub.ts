/**
 * Scrubbing released values out of anything bound for the model (plan §2.2,
 * spec §5.4, C adjudication R2, R9, R10).
 *
 * Step 1, precise. Each value's needles are replaced by `[redacted]` at any
 * offset, longest first:
 *
 * - raw;
 * - `encodeURIComponent`, `encodeURI` and form encoding (`URLSearchParams`,
 *   and `encodeURIComponent` with `+` for space), each with upper- and
 *   lower-case percent escapes;
 * - JSON-escaped (`JSON.stringify(v).slice(1, -1)`), once and twice;
 * - the value decoded once and twice by D (below), when that changes it and
 *   leaves at least 8 characters (an Express `s%3A…` cookie echoed decoded);
 * - with `+` for every space, when the value has a space;
 * - lower- and upper-case hex of the UTF-8 bytes and of the UTF-16LE bytes;
 * - base64 and base64url of the UTF-8 and of the UTF-16LE bytes, in all
 *   three alignments: for `k` of 0, 1, 2, the base64 of `k` filler bytes then
 *   the value, without the characters that depend on the neighbouring bytes
 *   at either end. A value inside a larger base64 blob is caught wherever it
 *   starts.
 *
 * Step 2, decoded views. Built one at a time, only when they can differ, and
 * not kept:
 *
 * - V1 = D(out) when `out` holds `%`, `\` or `&`; V2 = D(V1) when that
 *   changed something and V1 still holds one of them (two rounds at most).
 *   D decodes percent runs (as UTF-8), `\uXXXX`, `\xHH` runs (as UTF-8),
 *   `\/ \\ \" \'`, `\n \r \t \b \f`, numeric HTML entities and
 *   `&amp; &lt; &gt; &quot; &apos;`, in one left-to-right pass;
 * - W = `out` without ASCII whitespace, when it has any;
 * - H = ASCII-lower-case of (W, else `out`), when it has any `A`-`Z`;
 * - W and H are also built over V1 (never V2) when V1 differs from `out`.
 *
 * V1 and V2 are searched for every needle, W for the base64, base64url and
 * hex needles, H for the lower-case hex needles. A hit in any view replaces
 * the whole string with `[redacted]` (fail closed). The cost is linear in
 * the string; no regex is built from a value.
 *
 * Values shorter than `VAULT_LIMITS.minValueLength` are refused at `hold`
 * and ignored here (scrubbing them would mangle ordinary text).
 */
import { VAULT_LIMITS } from "@papers-please/contract";

export const REDACTED = "[redacted]";
/** `scrubDeep` replaces anything deeper than this with `[redacted]`. */
export const SCRUB_MAX_DEPTH = 256;
/** `scrubDeep` replaces an array longer than this with `[redacted]` without
 *  walking it (a sparse `length` would otherwise be walked densely). */
export const SCRUB_MAX_ARRAY = 1_000_000;

function lowerEscapes(s: string): string {
  return s.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
}

function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

function utf16le(s: string): Uint8Array {
  const out = new Uint8Array(s.length * 2);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    out[2 * i] = c & 0xff;
    out[2 * i + 1] = c >> 8;
  }
  return out;
}

function hexOf(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

function base64Of(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

/** The base64 characters that depend only on the value's bytes, for the
 *  value placed after `k` filler bytes. */
function base64Core(bytes: Uint8Array, k: number): string {
  const padded = new Uint8Array(k + bytes.length);
  padded.set(bytes, k);
  const b64 = base64Of(padded);
  const start = Math.ceil((8 * k) / 6);
  const end = Math.floor((8 * (k + bytes.length)) / 6);
  return b64.slice(start, end);
}

function usable(v: unknown): v is string {
  return typeof v === "string" && v.length >= VAULT_LIMITS.minValueLength;
}

interface Needles {
  /** Every needle. */
  all: Set<string>;
  /** base64, base64url and hex needles (searched in W). */
  encoded: Set<string>;
  /** Lower-case hex needles (searched in H). */
  lowerHex: Set<string>;
}

function addNeedles(value: string, n: Needles): void {
  const add = (s: string, ...extra: Set<string>[]) => {
    if (s === "") return;
    n.all.add(s);
    for (const e of extra) e.add(s);
  };
  add(value);
  // R2-1: a value that is itself encoded (an Express `s%3A…` cookie) is
  // echoed decoded by the app; match its decoded forms raw too.
  const d1 = decodeOnce(value);
  if (d1 !== value && usable(d1)) add(d1);
  const d2 = decodeOnce(d1);
  if (d2 !== d1 && usable(d2)) add(d2);
  // R2-2: `+` for space from encoders other than JavaScript's (PHP
  // `urlencode`, Python `quote_plus`), matched raw and through V1 and V2.
  if (value.includes(" ")) add(value.replace(/ /g, "+"));
  const pct: string[] = [];
  try {
    pct.push(encodeURIComponent(value), encodeURIComponent(value).replace(/%20/g, "+"), encodeURI(value));
  } catch {
    // a lone surrogate: no percent form exists
  }
  pct.push(new URLSearchParams({ k: value }).toString().slice(2));
  for (const p of pct) {
    add(p);
    add(lowerEscapes(p));
  }
  const json = JSON.stringify(value).slice(1, -1);
  add(json);
  add(JSON.stringify(json).slice(1, -1));
  for (const bytes of [utf8(value), utf16le(value)]) {
    const hex = hexOf(bytes);
    add(hex, n.encoded, n.lowerHex);
    add(hex.toUpperCase(), n.encoded);
    for (let k = 0; k < 3; k++) {
      const core = base64Core(bytes, k);
      add(core, n.encoded);
      add(core.replace(/\+/g, "-").replace(/\//g, "_"), n.encoded);
    }
  }
}

const byLength = (a: string, b: string) => b.length - a.length;

/** Every form of `value` that `scrub` matches precisely, longest first. */
export function scrubForms(value: string): readonly string[] {
  if (!usable(value)) return [];
  const n: Needles = { all: new Set(), encoded: new Set(), lowerHex: new Set() };
  addNeedles(value, n);
  return [...n.all].sort(byLength);
}

// ---- the decoder D ----

const HEX = /^[0-9a-fA-F]$/;
const isHex = (c: string | undefined) => c !== undefined && HEX.test(c);
const SIMPLE_ESCAPES: Readonly<Record<string, string>> = {
  "/": "/",
  "\\": "\\",
  '"': '"',
  "'": "'",
  n: "\n",
  r: "\r",
  t: "\t",
  b: "\b",
  f: "\f",
};
const NAMED: Readonly<Record<string, string>> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
const lenient = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true });

function validCodePoint(cp: number): boolean {
  return Number.isInteger(cp) && cp >= 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff);
}

/** One left-to-right decoding pass (C adjudication R2). Byte runs (`%HH`,
 *  `\xHH`) decode as UTF-8; an invalid byte becomes U+FFFD rather than
 *  keeping the whole run raw, so one planted bad byte cannot hide the
 *  value next to it. */
function decodeOnce(s: string): string {
  const out: string[] = [];
  let last = 0;
  const special = /[%\\&]/g;
  let m: RegExpExecArray | null;
  while ((m = special.exec(s)) !== null) {
    const i = m.index;
    const c = s[i];
    let replacement: string | undefined;
    let end = i;
    if (c === "%" || (c === "\\" && s[i + 1] === "x")) {
      // a run of %HH, or of \xHH
      const bytes: number[] = [];
      let j = i;
      const prefix = c === "%" ? "%" : "\\x";
      while (s.startsWith(prefix, j) && isHex(s[j + prefix.length]) && isHex(s[j + prefix.length + 1])) {
        bytes.push(parseInt(s.slice(j + prefix.length, j + prefix.length + 2), 16));
        j += prefix.length + 2;
      }
      if (bytes.length > 0) {
        replacement = lenient.decode(new Uint8Array(bytes));
        end = j;
      }
    } else if (c === "\\") {
      const d = s[i + 1];
      if (d === "u" && [2, 3, 4, 5].every((k) => isHex(s[i + k]))) {
        replacement = String.fromCharCode(parseInt(s.slice(i + 2, i + 6), 16));
        end = i + 6;
      } else if (d !== undefined && Object.hasOwn(SIMPLE_ESCAPES, d)) {
        replacement = SIMPLE_ESCAPES[d];
        end = i + 2;
      }
    } else {
      // &
      const ent = /^&(?:#([0-9]{1,7});|#[xX]([0-9a-fA-F]{1,6});|(amp|lt|gt|quot|apos);)/.exec(s.slice(i, i + 12));
      if (ent !== null) {
        if (ent[3] !== undefined) replacement = NAMED[ent[3]];
        else {
          const cp = ent[1] !== undefined ? parseInt(ent[1], 10) : parseInt(ent[2]!, 16);
          if (validCodePoint(cp)) replacement = String.fromCodePoint(cp);
        }
        if (replacement !== undefined) end = i + ent[0].length;
      }
    }
    if (replacement === undefined) continue;
    out.push(s.slice(last, i), replacement);
    last = end;
    special.lastIndex = end;
  }
  if (last === 0) return s;
  out.push(s.slice(last));
  return out.join("");
}

const HAS_SPECIAL = /[%\\&]/;
const WHITESPACE = /[ \t\r\n\f]/g;
const HAS_WHITESPACE = /[ \t\r\n\f]/;
const HAS_UPPER = /[A-Z]/;

function hits(text: string, needles: readonly string[]): boolean {
  for (const n of needles) if (text.includes(n)) return true;
  return false;
}

function toIterableArray(values: Iterable<string>): unknown[] {
  if (values === null || values === undefined || typeof values === "string" || typeof (values as { [Symbol.iterator]?: unknown })[Symbol.iterator] !== "function") {
    throw new TypeError("scrub: values must be iterable");
  }
  return Array.from(values);
}

/** One compiled scrubber for a set of values (any iterable of strings). */
export function scrubber(values: Iterable<string>): (text: string) => string {
  const list = toIterableArray(values);
  const n: Needles = { all: new Set(), encoded: new Set(), lowerHex: new Set() };
  for (const v of list) if (usable(v)) addNeedles(v, n);
  const all = [...n.all].sort(byLength);
  if (all.length === 0) return (text) => text;
  const encoded = [...n.encoded];
  const lowerHex = [...n.lowerHex];
  return (text) => {
    if (typeof text !== "string") return text;
    let out = text;
    for (const needle of all) if (out.includes(needle)) out = out.split(needle).join(REDACTED);
    /** W and H of `src` (R2): whitespace removed, then ASCII lower case. */
    const wh = (src: string): boolean => {
      let base = src;
      if (HAS_WHITESPACE.test(src)) {
        const w = src.replace(WHITESPACE, "");
        if (hits(w, encoded)) return true;
        base = w;
      }
      if (HAS_UPPER.test(base)) {
        const h = base.replace(/[A-Z]+/g, (x) => x.toLowerCase());
        if (hits(h, lowerHex)) return true;
      }
      return false;
    };
    if (HAS_SPECIAL.test(out)) {
      const v1 = decodeOnce(out);
      if (v1 !== out) {
        if (hits(v1, all)) return REDACTED;
        if (HAS_SPECIAL.test(v1)) {
          const v2 = decodeOnce(v1);
          if (v2 !== v1 && hits(v2, all)) return REDACTED;
        }
        // R2-4: W and H composed over V1 too (an escaped `\r\n` inside a
        // JSON string, hex separated by `%20`); never over V2.
        if (wh(v1)) return REDACTED;
      }
    }
    if (wh(out)) return REDACTED;
    return out;
  };
}

export function scrub(text: string, values: Iterable<string>): string {
  return scrubber(values)(text);
}

/** A copy of a JSON value with every string and object key scrubbed.
 *
 * - A number or bigint whose digits contain a value becomes `[redacted]`.
 * - A function or symbol becomes `[redacted]` (a `toJSON` is never called).
 * - An object that is not an array or a plain object (prototype
 *   `Object.prototype` or `null`) becomes `[redacted]`: typed arrays,
 *   `ArrayBuffer`, `Map`, `Set`, `Date`, …
 * - A shared reference is walked once (memo); a cycle becomes `[redacted]`.
 * - Anything deeper than `SCRUB_MAX_DEPTH`, and any array longer than
 *   `SCRUB_MAX_ARRAY`, becomes `[redacted]`.
 */
export function scrubDeep(value: unknown, values: Iterable<string>): unknown {
  const s = scrubber(values);
  const memo = new Map<object, unknown>();
  const inProgress = new Set<object>();
  const walk = (x: unknown, depth: number): unknown => {
    if (typeof x === "string") return s(x);
    if (typeof x === "number" || typeof x === "bigint") {
      const t = String(x);
      return s(t) === t ? x : REDACTED;
    }
    if (typeof x === "function" || typeof x === "symbol") return REDACTED;
    if (typeof x !== "object" || x === null) return x;
    if (depth > SCRUB_MAX_DEPTH) return REDACTED;
    if (inProgress.has(x)) return REDACTED;
    if (memo.has(x)) return memo.get(x);
    if (Array.isArray(x) && x.length > SCRUB_MAX_ARRAY) return REDACTED;
    if (!Array.isArray(x)) {
      const proto = Object.getPrototypeOf(x);
      if (proto !== Object.prototype && proto !== null) return REDACTED;
    }
    inProgress.add(x);
    try {
      let out: unknown;
      if (Array.isArray(x)) {
        const arr: unknown[] = [];
        for (let i = 0; i < x.length; i++) arr.push(walk(x[i], depth + 1));
        out = arr;
      } else {
        const obj: Record<string, unknown> = {};
        for (const k of Object.keys(x)) {
          // defineProperty: a `__proto__` key stays a plain own key.
          Object.defineProperty(obj, s(k), {
            value: walk((x as Record<string, unknown>)[k], depth + 1),
            enumerable: true,
            writable: true,
            configurable: true,
          });
        }
        out = obj;
      }
      memo.set(x, out);
      return out;
    } finally {
      inProgress.delete(x);
    }
  };
  return walk(value, 0);
}
