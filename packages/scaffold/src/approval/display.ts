/**
 * The contract `Display` from the dialog's render (plan Behaviour 8): the
 * same parts `composeDialogMessage` receives, each sanitised as it sanitises
 * them (`sanitiseDialogText`, code points), then cut to the contract's
 * `LIMITS.display` in UTF-16 units: the dialog cuts by code points, so an
 * astral-heavy string would otherwise exceed the Worker's bound.
 *
 * Papers Please re-checks on arrival that every string is already clean
 * (`cleanDialogText` leaves it unchanged), well-formed UTF-16 and within its
 * bound, and refuses otherwise; every cut here keeps a string clean and
 * never splits a surrogate pair.
 *
 * `query` is `key=value` pairs joined by "&" (Papers Please counts pairs with
 * `split("&")` and bounds the whole string at
 * 16 × (40 + 1 + 200) + 15 units). Keys are shown sanitised with "%", "&"
 * and "=" percent-encoded; values as the dialog shows them (numbers and
 * booleans plain, anything else a JSON string literal) with "%" and "&"
 * percent-encoded, so a value can never pose as another pair. Each key is
 * at most 40 units and each shown value at most 200.
 */
import { LIMITS, type Display } from "@papers-please/contract";
import { cleanDialogText, definedQueryPairs, sanitiseDialogText } from "../elicit";

const B = LIMITS.display;

/** The parts the form dialog is composed from (structurally
 *  `DialogMessageParts`), plus the operation id for the headline fallback. */
export interface DisplayParts {
  operationId: string;
  headline: string;
  opaqueBody?: string;
  method: string;
  path: string;
  query?: unknown;
  facts: Readonly<Record<string, string | number | boolean>>;
  items?: readonly string[];
  attachments?: string;
}

/** Dialog bounds (code points) from `elicit.ts`, mirrored where it does not export them. */
const HEADLINE_MAX = 200;
const PATH_MAX = 300;
const QUERY_KEY_MAX = 40;
const QUERY_VALUE_MAX = 200;
const FACT_LABEL_MAX = 40;
const FACT_VALUE_MAX = 200;
const ATTACHMENTS_MAX = 600;
const OPAQUE_DESCRIPTION_MAX = 200;
const ITEM_MAX = 200;
/** Bound of one shown query key / value, in UTF-16 units (see header). */
const QUERY_KEY_UNITS = B.factLabel;
const QUERY_VALUE_UNITS = B.factValue;

const LONE_SURROGATE_G = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;
const ELLIPSIS = "…";

/** Every lone surrogate becomes a space (the contract refuses them; the
 *  dialog would have shown U+FFFD). */
export function wellFormed(s: string): string {
  return s.replace(LONE_SURROGATE_G, " ");
}

/** `cleanDialogText` over well-formed text. */
export function cleanText(s: string): string {
  return cleanDialogText(wellFormed(s));
}

function sanitise(s: string, maxCodePoints: number): string {
  return sanitiseDialogText(wellFormed(s), maxCodePoints);
}

/** At most `max` UTF-16 units: unchanged when it fits, else whole code
 *  points and a trailing `…`. */
export function cutUtf16(s: string, max: number): string {
  if (s.length <= max) return s;
  if (max < 1) return "";
  let out = "";
  for (const cp of s) {
    if (out.length + cp.length > max - 1) break;
    out += cp;
  }
  return out + ELLIPSIS;
}

/** At most `max` UTF-16 units, keeping the head and the tail around a
 *  middle `…` (the trailing path segment, the target id, stays visible). */
export function middleCutUtf16(s: string, max: number): string {
  if (s.length <= max) return s;
  if (max < 1) return "";
  const budget = max - 1;
  const tailBudget = Math.floor(budget / 2);
  const headBudget = budget - tailBudget;
  const cps = Array.from(s);
  let head = "";
  for (const cp of cps) {
    if (head.length + cp.length > headBudget) break;
    head += cp;
  }
  let tail = "";
  for (let i = cps.length - 1; i >= 0; i--) {
    const cp = cps[i]!;
    if (tail.length + cp.length > tailBudget) break;
    tail = cp + tail;
  }
  return head + ELLIPSIS + tail;
}

/** As the dialog's (unexported) `sanitiseDialogTextMiddle`: clean, then a
 *  middle cut at `maxCodePoints` code points. */
function sanitiseMiddle(text: string, maxCodePoints: number): string {
  const cleaned = cleanText(text);
  const cps = Array.from(cleaned);
  if (cps.length <= maxCodePoints) return cleaned;
  const tail = Math.floor(maxCodePoints / 2);
  const head = maxCodePoints - tail;
  return cps.slice(0, head).join("") + ELLIPSIS + cps.slice(cps.length - tail).join("");
}

function percentEncode(s: string, chars: RegExp): string {
  return s.replace(chars, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0"));
}
const KEY_SPECIALS = /[%&=]/g;
const VALUE_SPECIALS = /[%&]/g;

/** The longest cut of `text` whose shown form fits `max` units. */
function fitShown(text: string, show: (t: string) => string, max: number): string {
  let m = text.length;
  for (;;) {
    const shown = show(cutUtf16(text, m));
    if (shown.length <= max) return shown;
    // Each source unit grows to at most 3 shown units ("%" → "%25").
    m = Math.min(m - 1, cutUtf16(text, m).length - Math.ceil((shown.length - max) / 3));
    if (m < 0) m = 0;
  }
}

function queryValueShown(v: unknown): string {
  if (typeof v === "number" || typeof v === "boolean") {
    return fitShown(String(v), (t) => percentEncode(t, VALUE_SPECIALS), QUERY_VALUE_UNITS);
  }
  return fitShown(
    sanitise(String(v), QUERY_VALUE_MAX),
    (t) => percentEncode(JSON.stringify(t), VALUE_SPECIALS),
    QUERY_VALUE_UNITS,
  );
}

function queryKeyShown(k: string): string {
  return fitShown(sanitise(k, QUERY_KEY_MAX), (t) => percentEncode(t, KEY_SPECIALS), QUERY_KEY_UNITS);
}

function factsOf(facts: Readonly<Record<string, string | number | boolean>>): Display["facts"] {
  const out: Display["facts"] = {};
  for (const [rawLabel, rawValue] of Object.entries(facts).slice(0, B.facts)) {
    let label = cutUtf16(sanitise(rawLabel, FACT_LABEL_MAX), B.factLabel);
    // Two labels that sanitise or cut to the same text both stay visible.
    for (let n = 2; Object.hasOwn(out, label); n++) {
      const suffix = ` (${n})`;
      label = cutUtf16(sanitise(rawLabel, FACT_LABEL_MAX), B.factLabel - suffix.length).trimEnd() + suffix;
    }
    const value: string | number | boolean =
      typeof rawValue === "boolean" || (typeof rawValue === "number" && Number.isFinite(rawValue))
        ? rawValue
        : cutUtf16(sanitise(String(rawValue), FACT_VALUE_MAX), B.factValue);
    // defineProperty keeps a "__proto__" label an own fact.
    Object.defineProperty(out, label, { value, enumerable: true, writable: true, configurable: true });
  }
  return out;
}

function assertShowable(d: Display): void {
  const strings = [
    d.headline,
    ...(d.items ?? []),
    d.requestLine,
    d.query,
    ...Object.keys(d.facts),
    ...Object.values(d.facts),
    d.attachments,
    d.opaqueBody,
  ];
  for (const s of strings) {
    if (typeof s === "string" && (cleanDialogText(s) !== s || wellFormed(s) !== s)) {
      throw new Error("approval display: a field is not clean");
    }
  }
}

/** The contract `Display` for the dialog parts. Throws (fixed text) on more
 *  items or query pairs than the dialog shows; the handler refuses those
 *  before any dialog, so this is a backstop. */
export function toContractDisplay(parts: DisplayParts): Display {
  let headline = sanitise(parts.headline, HEADLINE_MAX);
  if (headline.trim() === "") headline = sanitise(`Confirm operation: ${parts.operationId}`, HEADLINE_MAX);
  headline = cutUtf16(headline, B.headline);

  const items = parts.items ?? [];
  if (items.length > B.items) throw new Error("approval display: too many items");

  const method = cleanText(parts.method);
  const path = sanitiseMiddle(parts.path, PATH_MAX);
  const requestLine = `${method} ${middleCutUtf16(path, Math.max(0, B.requestLine - method.length - 1))}`;

  const pairs = definedQueryPairs(parts.query);
  if (pairs.length > B.queryPairs) throw new Error("approval display: too many query pairs");
  const query = pairs.map(([k, v]) => `${queryKeyShown(k)}=${queryValueShown(v)}`).join("&");

  const attachments =
    parts.attachments !== undefined && parts.attachments !== ""
      ? cutUtf16(sanitise(parts.attachments, ATTACHMENTS_MAX), B.attachments)
      : undefined;
  const opaqueBody =
    parts.opaqueBody !== undefined ? cutUtf16(sanitise(parts.opaqueBody, OPAQUE_DESCRIPTION_MAX), B.opaqueBody) : undefined;

  const display: Display = {
    headline,
    ...(items.length > 0 ? { items: items.map((i) => cutUtf16(sanitise(String(i), ITEM_MAX), B.item)) } : {}),
    requestLine: cutUtf16(requestLine, B.requestLine),
    ...(pairs.length > 0 ? { query } : {}),
    facts: factsOf(parts.facts),
    ...(attachments !== undefined ? { attachments } : {}),
    ...(opaqueBody !== undefined ? { opaqueBody } : {}),
  };
  assertShowable(display);
  return display;
}
