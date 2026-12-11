// Redaction of forwarded CDP events and command results (plan
// 2026-12-08-browser-provider §2.6). Applied to every event and result, for
// every host, always (F1). Table-driven: redaction.generated.json lists, per
// event and per command return, the JSON paths that reach a redaction leaf;
// scripts/build-spec.mjs generates it from the pinned protocol.
//
// Leaves:
//   headers            Network.Headers map: values of sensitive header names
//   headerEntry        { name, value } (CacheStorage.Header, Fetch.HeaderEntry)
//   mismatchedHeader   Preload.PrerenderMismatchedHeaders: both values
//   cookie             Network.Cookie / CookieParam: value
//   deviceBoundSession Network.DeviceBoundSession: cachedChallenge
//   challenge          Network.ChallengeEventDetails: challenge
//   text               headersText, requestHeadersText, rawCookieLine, cookieLine
// Sensitive header names: cookie, set-cookie, authorization,
// proxy-authorization, and every header injected in this browser session,
// compared trimmed and case-insensitively.
//
// Fails closed on an unexpected shape: a missing (undefined) or null value on
// a path passes through, but a present value of the wrong shape (a non-object
// where a named segment or an object leaf is expected, a non-array where "[]"
// is expected) becomes "[redacted]".
//
// Inputs are never mutated: objects on a redacted path are copied, and a value
// with nothing to redact is returned as the same reference.

import table from "./redaction.generated.json";
import { SURFACE_DOMAINS } from "./policy";

export const REDACTED = "[redacted]";

const ALWAYS_SENSITIVE: readonly string[] = ["cookie", "set-cookie", "authorization", "proxy-authorization"];

type Kind = "headers" | "headerEntry" | "mismatchedHeader" | "cookie" | "deviceBoundSession" | "challenge" | "text";
interface Entry {
  path: readonly string[];
  kind: Kind;
}

const EVENTS = table.events as unknown as Readonly<Record<string, readonly Entry[]>>;
const COMMANDS = table.commands as unknown as Readonly<Record<string, readonly Entry[]>>;
const KNOWN_EVENTS: ReadonlySet<string> = new Set(table.knownEvents);

const DROPPED_DOMAINS: ReadonlySet<string> = new Set(["fetch", "tracing", "cloudflare"]);
const DROPPED_EVENTS: ReadonlySet<string> = new Set([
  "Network.requestIntercepted",
  "Target.receivedMessageFromTarget",
  // Untyped report bodies (`report.body` is any object) the table cannot cover.
  "Network.reportingApiReportAdded",
  "Network.reportingApiReportUpdated",
]);

/**
 * Events never forwarded nor buffered: Fetch.*, Tracing.*, Cloudflare.* (any
 * letter case), Network.requestIntercepted, Target.receivedMessageFromTarget,
 * Network.reportingApiReportAdded and Network.reportingApiReportUpdated
 * (untyped report bodies), any event of a domain not on the surface, and any event the pinned protocol
 * does not know (a newer browser's event could carry an unlisted header path).
 */
export function isDroppedEvent(method: string): boolean {
  if (typeof method !== "string") return true;
  const dot = method.indexOf(".");
  if (dot <= 0) return true;
  const domain = method.slice(0, dot);
  if (DROPPED_DOMAINS.has(domain.toLowerCase())) return true;
  if (DROPPED_EVENTS.has(method)) return true;
  if (!SURFACE_DOMAINS.has(domain)) return true;
  return !KNOWN_EVENTS.has(method);
}

export function redactEvent(method: string, params: unknown, sensitiveHeaders: ReadonlySet<string>): unknown {
  return applyEntries(Object.hasOwn(EVENTS, method) ? EVENTS[method] : undefined, params, sensitiveHeaders);
}

export function redactResult(method: string, result: unknown, sensitiveHeaders: ReadonlySet<string>): unknown {
  return applyEntries(Object.hasOwn(COMMANDS, method) ? COMMANDS[method] : undefined, result, sensitiveHeaders);
}

function applyEntries(entries: readonly Entry[] | undefined, value: unknown, injected: ReadonlySet<string>): unknown {
  if (!entries || entries.length === 0) return value;
  const sensitive = new Set(ALWAYS_SENSITIVE);
  for (const h of injected) if (typeof h === "string") sensitive.add(headerKey(h));
  let out = value;
  for (const e of entries) out = atPath(out, e.path, 0, (leaf) => redactLeaf(e.kind, leaf, sensitive));
  return out;
}

function headerKey(name: string): string {
  return name.trim().toLowerCase();
}

function isAbsent(v: unknown): boolean {
  return v === undefined || v === null;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Own-property read; never reaches the prototype chain. */
function own(obj: Record<string, unknown>, key: string): unknown {
  return Object.hasOwn(obj, key) ? obj[key] : undefined;
}

/** Copy of `obj` with `key` set as an own data property (safe for "__proto__"). */
function withKey(obj: Record<string, unknown>, key: string, v: unknown): Record<string, unknown> {
  const copy: Record<string, unknown> = { ...obj };
  Object.defineProperty(copy, key, { value: v, enumerable: true, writable: true, configurable: true });
  return copy;
}

/** Apply `fn` at `path` (segment "[]" = every array element), copying only
 *  the containers on a path where something changed. */
function atPath(value: unknown, path: readonly string[], i: number, fn: (leaf: unknown) => unknown): unknown {
  if (i === path.length) return fn(value);
  if (isAbsent(value)) return value;
  const seg = path[i]!;
  if (seg === "[]") {
    if (!Array.isArray(value)) return REDACTED;
    let copy: unknown[] | undefined;
    for (let k = 0; k < value.length; k++) {
      const next = atPath(value[k], path, i + 1, fn);
      if (next !== value[k]) {
        copy ??= value.slice();
        copy[k] = next;
      }
    }
    return copy ?? value;
  }
  if (!isRecord(value)) return REDACTED;
  if (!Object.hasOwn(value, seg)) return value;
  const cur = value[seg];
  // The raw-text leaf replaces the property whatever its type.
  const next = atPath(cur, path, i + 1, fn);
  return next === cur ? value : withKey(value, seg, next);
}

function redactLeaf(kind: Kind, leaf: unknown, sensitive: ReadonlySet<string>): unknown {
  switch (kind) {
    case "text":
      return leaf === undefined ? leaf : REDACTED;
    default:
      break;
  }
  if (isAbsent(leaf)) return leaf;
  if (!isRecord(leaf)) return REDACTED;
  switch (kind) {
    case "headers": {
      let out = leaf;
      for (const name of Object.keys(leaf)) {
        if (sensitive.has(headerKey(name)) && own(leaf, name) !== REDACTED) out = withKey(out, name, REDACTED);
      }
      return out;
    }
    case "headerEntry": {
      const name = own(leaf, "name");
      // A missing or non-string name fails closed.
      if (typeof name === "string" && !sensitive.has(headerKey(name))) return leaf;
      if (!Object.hasOwn(leaf, "value")) return leaf;
      return withKey(leaf, "value", REDACTED);
    }
    case "mismatchedHeader": {
      const name = own(leaf, "headerName");
      if (typeof name === "string" && !sensitive.has(headerKey(name))) return leaf;
      let out = leaf;
      for (const k of ["initialValue", "activationValue"]) if (Object.hasOwn(leaf, k)) out = withKey(out, k, REDACTED);
      return out;
    }
    case "cookie":
      return Object.hasOwn(leaf, "value") ? withKey(leaf, "value", REDACTED) : leaf;
    case "deviceBoundSession":
      return Object.hasOwn(leaf, "cachedChallenge") ? withKey(leaf, "cachedChallenge", REDACTED) : leaf;
    case "challenge":
      return Object.hasOwn(leaf, "challenge") ? withKey(leaf, "challenge", REDACTED) : leaf;
    default:
      // Unknown kind from a newer table: fail closed.
      return REDACTED;
  }
}
