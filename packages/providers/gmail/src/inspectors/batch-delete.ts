import type { InspectRequest, InspectResult, UpstreamLookup } from "@local/shared";
import { encodeLookupPath } from "@local/shared";
import { cleanDialogText, MAX_DIALOG_ITEMS, MAX_UPSTREAM_LOOKUP_LIMIT } from "@local/scaffold";
import { isJsonObject } from "./outbound.js";
import { ITEM_GROUP_ITEM_MAX, ITEM_GROUP_KEY_MAX, ITEM_GROUP_PREFIX, groupedItem } from "./item-group.js";

// gmail.users.messages.batchDelete: one all-or-nothing approval that lists
// every message. Raw ids mean nothing to the person approving, so the host
// reads each message first (messages.get, a plain-allow read, metadata only)
// and hands the dialog one line per message, in request order, as a grouped
// item `group:"<sender address>" subject — date` (item-group.ts), so the
// papers-please approval page can show the batch grouped by sender. The user
// approves the whole list or declines it; to keep one of them, they decline
// and the model sends a new batch.
//
// Every message must be listed, so a batch is capped at what the dialog
// lists and the hook may read (one lookup per id): a larger one is denied
// before any read, and so is a batch with a message that cannot be read.

/** Messages per batchDelete call: each is read and listed in the dialog. */
export const MAX_BATCH_DELETE = Math.min(MAX_DIALOG_ITEMS, MAX_UPSTREAM_LOOKUP_LIMIT);

/** gmail.users.messages.get, a plain-allow read (surface-review.ts). */
const MESSAGE_PATH = "/gmail/v1/users/{userId}/messages/{id}";
/** Headers and Gmail's own receive time only: no body, no snippet. */
const MESSAGE_QUERY = { format: "metadata", fields: "id,internalDate,payload/headers" } as const;

/** Reads in flight at once (a Worker holds six connections open). */
const READS_AT_ONCE = 5;

const SEPARATOR = " — ";
const DATE_WIDTH = 10;

const malformed = (message: string): InspectResult => ({
  decision: "deny",
  category: "malformed",
  reason: "batch-delete-malformed",
  message,
});

const BODY_SHAPE =
  "Send a JSON `body` of exactly `{ ids: [...] }`: a non-empty array of message id strings and no other key.";

/** The ids of a well-formed batch, or the deny that stands instead. */
function readIds(body: unknown): { ids: string[] } | { deny: InspectResult } {
  if (!isJsonObject(body)) return { deny: malformed(BODY_SHAPE) };
  const keys = Object.keys(body);
  if (keys.length !== 1 || keys[0] !== "ids") return { deny: malformed(BODY_SHAPE) };
  const ids = body["ids"];
  if (!Array.isArray(ids) || ids.length === 0) return { deny: malformed(BODY_SHAPE) };
  if (!ids.every((id): id is string => typeof id === "string" && id.length > 0)) {
    return { deny: malformed(BODY_SHAPE) };
  }
  if (ids.length > MAX_BATCH_DELETE) {
    return {
      deny: {
        decision: "deny",
        category: "bulk_destructive",
        reason: "batch-delete-too-many",
        message:
          `A permanent bulk delete takes at most ${MAX_BATCH_DELETE} messages per call (this one has ${ids.length}): ` +
          "every message is listed in one approval. Split it into several calls, each approved on its own, or " +
          "move the messages to TRASH instead (gmail.users.messages.batchModify with addLabelIds [\"TRASH\"]), " +
          "which needs no approval and can be undone.",
      },
    };
  }
  if (new Set(ids).size !== ids.length) {
    return {
      deny: {
        decision: "deny",
        category: "malformed",
        reason: "batch-delete-duplicate-id",
        message: "The same message id appears more than once in `ids`; list each message once.",
      },
    };
  }
  return { ids };
}

/** inspect for messages.batchDelete: the body is exactly `{ ids }`, 1 to
 *  MAX_BATCH_DELETE distinct non-empty strings. The decision stays the
 *  entry's static `elicit`. */
export function inspectBatchDelete(req: InspectRequest): InspectResult {
  const read = readIds(req.body);
  if ("deny" in read) return read.deny;
  return { decision: "elicit", category: "bulk_destructive" };
}

// The ` — ` between the fields of a line must always be the host's: a
// sender could otherwise write `bank — Your statement — 2025-11-04` into a
// From header and have the line read as another message. So nothing in a
// field may draw a long dash.
/** Stroke overlays: they turn a hyphen into a dash-like glyph. Dropped. */
const STROKE_OVERLAYS = /[\u0335\u0336]/gu;
/** Every dash (em, en, figure, horizontal bar, two-em, small, fullwidth…),
 *  the minus signs, the hyphen bullet, the horizontal line extension, the
 *  straightness sign, the Canadian syllabics final stroke and the
 *  box-drawing block: each becomes a plain hyphen. */
const DASH_LIKE = /[\p{Pd}\u02D7\u1428\u2043\u2212\u23AF\u23E4\u2500-\u257F]/gu;
/** The katakana prolonged sound marks and the Arabic tatweel look like a
 *  dash too, but are letters that extend the word they sit in. A run of
 *  them that does not follow a letter, digit or mark (it starts the field,
 *  or follows a space, a hyphen or other punctuation) is not part of a word:
 *  the whole run becomes one hyphen. Applied after DASH_LIKE, so one after
 *  what was a dash is caught, and before HYPHEN_RUN, which then merges it. */
const LOOSE_EXTENDER = /(^|[^\p{L}\p{N}\p{M}])[\u30FC\uFF70\u0640]+/gu;
/** A run of hyphens is one hyphen (fonts with ligatures draw `--` and `---`
 *  as dashes). */
const HYPHEN_RUN = /-{2,}/g;
/** A high surrogate not followed by a low one, or a low one not after a high. */
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

/** A header value as the dialog will show it: dialog-unsafe characters
 *  flattened, and anything that could draw the field separator turned into a
 *  single plain hyphen. Cleaned again after the dash rules (dropping a stroke
 *  overlay between two spaces leaves a double space), so the value is clean as
 *  the item grammar requires, then trimmed. A lone surrogate (JSON can carry
 *  one) becomes U+FFFD, so the value is well-formed. */
function shown(text: string): string {
  return cleanDialogText(
    cleanDialogText(text.replace(LONE_SURROGATE, "\uFFFD"))
      .replace(STROKE_OVERLAYS, "")
      .replace(DASH_LIKE, "-")
      .replace(LOOSE_EXTENDER, "$1-")
      .replace(HYPHEN_RUN, "-"),
  ).trim();
}

/** `text` cut to `max` UTF-16 units on a code point boundary, `…` included. */
function fit(text: string, max: number): string {
  if (text.length <= max) return text;
  let out = "";
  for (const cp of text) {
    if (out.length + cp.length > max - 1) break;
    out += cp;
  }
  return out + "…";
}

/** A From value as the group key is made from it: the dialog cleaning only
 *  (unsafe code points to spaces, whitespace runs collapsed, combining runs
 *  capped), a lone surrogate as U+FFFD, trimmed. None of `shown`'s dash
 *  folding: that would fold `my--bank` into `my-bank` and `a\u0336b` into `ab`, so
 *  two different senders would share one group. The key is quoted wherever it
 *  is shown, so its dashes cannot draw a separator. */
function keyText(text: string): string {
  return cleanDialogText(text.replace(LONE_SURROGATE, "\uFFFD")).trim();
}

/** An addr-spec as a From header carries one: no space, angle bracket,
 *  quote, separator or second `@`; non-ASCII allowed (RFC 6531), so a
 *  homoglyph stays in the key and groups apart from the real sender. */
const ADDR_SPEC = /^[^\s<>@",;:()[\]\\]+@[^\s<>@",;:()[\]\\]+$/u;

/** A whole From value of the form `[display name] <addr>`: one angle
 *  address, nothing after it, no other angle bracket. */
const NAME_ADDR = /^[^<>]*<([^<>]*)>$/u;

/** The group key of a message with no From (or one that cleans to nothing).
 *  A From that cleans to exactly this is wrapped in quotes (`senderKey`), so
 *  no header can produce it. */
export const NO_SENDER_KEY = "— no sender —";

/** The domain of an addr-spec with its ASCII letters lowercased (domains are
 *  case-insensitive); the local part as written. Non-ASCII is left alone: a
 *  Unicode case fold maps the Kelvin sign to `k`, which would merge a
 *  lookalike domain into the real one. */
function foldDomain(addr: string): string {
  const at = addr.lastIndexOf("@");
  return addr.slice(0, at + 1) + addr.slice(at + 1).replace(/[A-Z]+/g, (s) => s.toLowerCase());
}

/** The grouping key of a From value (already `keyText`). The address, when
 *  the whole value is a bare addr-spec or exactly `[display name] <addr-spec>`
 *  (the true address, not the display name, groups mail), its domain
 *  case-folded. Anything else (a comment or a second mailbox after the
 *  address, a list, trailing text) is the key whole, so a sender cannot pick
 *  another sender's key by writing it last. Never cut: a key over
 *  `ITEM_GROUP_KEY_MAX` makes the whole batch ungrouped (`batchItems`). */
function senderKey(from: string | undefined): string {
  if (from === undefined) return NO_SENDER_KEY;
  const m = NAME_ADDR.exec(from);
  const addr = m !== null ? m[1]! : from;
  if (ADDR_SPEC.test(addr)) return foldDomain(addr);
  return from === NO_SENDER_KEY ? JSON.stringify(from) : from;
}

/** First value of a header that shows as something, by case-insensitive
 *  name, through `view` (default `shown`). A value of invisible characters
 *  only counts as missing. */
function header(
  message: Record<string, unknown>,
  name: string,
  view: (text: string) => string = shown,
): string | undefined {
  const payload = message["payload"];
  const headers = isJsonObject(payload) ? payload["headers"] : undefined;
  if (!Array.isArray(headers)) return undefined;
  for (const h of headers) {
    if (!isJsonObject(h)) continue;
    const n = h["name"];
    const v = h["value"];
    if (typeof n !== "string" || n.toLowerCase() !== name || typeof v !== "string") continue;
    const text = view(v);
    if (text !== "") return text;
  }
  return undefined;
}

/** Gmail's receive time (`internalDate`, epoch ms) as a UTC `YYYY-MM-DD`. */
function receivedOn(message: Record<string, unknown>): string {
  const raw = message["internalDate"];
  const ms = typeof raw === "string" && /^\d{1,15}$/.test(raw) ? Number(raw) : Number.NaN;
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? "(no date)" : d.toISOString().slice(0, DATE_WIDTH);
}

/** A grouped item: `group:"<key>" <subject> — <date>`, the subject fitted to
 *  what the key and the date leave of the item bound (they are never cut). */
function groupedLine(key: string, message: Record<string, unknown>): string {
  const date = receivedOn(message);
  const room = ITEM_GROUP_ITEM_MAX - ITEM_GROUP_PREFIX.length - JSON.stringify(key).length - 1 - SEPARATOR.length - date.length;
  const subject = fit(header(message, "subject") ?? "(no subject)", room);
  return groupedItem(key, `${subject}${SEPARATOR}${date}`);
}

/** Shown width of the sender in an ungrouped line. */
const FROM_MAX = 60;
/** What is left of an ungrouped line for the subject, so a long sender can
 *  never push the subject or the date past the item bound. */
const SUBJECT_MAX = ITEM_GROUP_ITEM_MAX - FROM_MAX - DATE_WIDTH - 2 * SEPARATOR.length - 4;

/** An ungrouped line, `sender — subject — date`, both fields `shown` (no
 *  field can draw the separator). It never starts with the group prefix, so
 *  it can never parse as a grouped item. */
function plainLine(message: Record<string, unknown>): string {
  const from = fit(header(message, "from") ?? "(no sender)", FROM_MAX);
  const subject = fit(header(message, "subject") ?? "(no subject)", SUBJECT_MAX);
  const line = [from, subject, receivedOn(message)].join(SEPARATOR);
  return line.startsWith(ITEM_GROUP_PREFIX) ? `From ${line}` : line;
}

/** The dialog lines of a batch, in order: grouped items by sender key when
 *  every key fits `ITEM_GROUP_KEY_MAX`, else ungrouped lines for the whole
 *  batch. A cut key could merge two senders, so none is cut; the approval
 *  page groups only when every item is grouped, so an ungrouped batch shows
 *  as plain rows. */
export function batchItems(messages: ReadonlyArray<Record<string, unknown>>): string[] {
  const keys = messages.map((m) => senderKey(header(m, "from", keyText)));
  if (keys.some((k) => k.length > ITEM_GROUP_KEY_MAX)) return messages.map(plainLine);
  return messages.map((m, i) => groupedLine(keys[i]!, m));
}

/** The dialog line of one stored message, as a batch of one. */
export function messageLine(message: Record<string, unknown>): string {
  return batchItems([message])[0]!;
}

/** inspectUpstream for messages.batchDelete: read every message and return
 *  one dialog line each, in request order. Any message that is missing, not
 *  readable or not the one asked for denies the whole batch. Deny messages
 *  name a position in the request and a status only, never upstream text. */
export async function inspectBatchDeleteStored(req: InspectRequest, lookup: UpstreamLookup): Promise<InspectResult> {
  const read = readIds(req.body);
  if ("deny" in read) return read.deny;
  const ids = read.ids;
  const userId = req.pathParams?.["userId"];
  if (typeof userId !== "string" || userId.length === 0) {
    return {
      decision: "deny",
      category: "malformed",
      reason: "batch-delete-path-params-missing",
      message: "Cannot tell which mailbox this delete targets (userId is required).",
    };
  }

  const bodies: Array<Record<string, unknown>> = [];
  for (let start = 0; start < ids.length; start += READS_AT_ONCE) {
    const chunk = ids.slice(start, start + READS_AT_ONCE);
    // The sandbox's query is never forwarded; the path is built from the
    // decoded mailbox and the body's id, each encoded as one segment.
    const results = await Promise.all(
      chunk.map((id) => lookup.get(encodeLookupPath(MESSAGE_PATH, { userId, id }), { ...MESSAGE_QUERY })),
    );
    for (let i = 0; i < results.length; i++) {
      const r = results[i]!;
      const which = `message ${start + i + 1} of ${ids.length}`;
      if (r.status === 404) {
        return {
          decision: "deny",
          category: "malformed",
          reason: "batch-delete-message-not-found",
          message: `Nothing was deleted: ${which} in \`ids\` was not found in this mailbox.`,
        };
      }
      if (r.status < 200 || r.status > 299) {
        return {
          decision: "deny",
          category: "malformed",
          reason: "batch-delete-read-failed",
          message: `Nothing was deleted: reading ${which} before the delete failed (upstream status ${r.status}).`,
        };
      }
      if (!isJsonObject(r.body) || r.body["id"] !== chunk[i]) {
        return {
          decision: "deny",
          category: "malformed",
          reason: "batch-delete-message-unreadable",
          message: `Nothing was deleted: ${which} in \`ids\` could not be read back for the approval dialog.`,
        };
      }
      bodies.push(r.body);
    }
  }
  return { decision: "elicit", category: "bulk_destructive", summary: { count: ids.length }, items: batchItems(bodies) };
}
