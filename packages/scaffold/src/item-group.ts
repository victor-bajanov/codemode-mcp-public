/**
 * A local copy of the papers-please contract's item-group.ts (0.5.0, commit
 * 0b3adea): the vendored contract is 0.1.0 and lacks it. Held to the
 * contract's own vectors by a byte copy of its vector file (sha pinned) in
 * packages/providers/gmail/src/__tests__/item-group.test.ts. When the vendored
 * tarball is refreshed, switch to the contract export and keep that test.
 *
 * The item-group grammar: a Display item that names the group it belongs to,
 *
 *     group:"<JSON-escaped key>" <text>
 *
 * e.g. `group:"alice@example.com" Invoice March — 2026-12-01`. It lives inside
 * the existing `items` strings, so `displayDigest` and the approvals Worker's
 * arrival checks cover it with no change to a frozen file. It is display-only:
 * the approval page uses it to group items (a Gmail bulk delete by sender), and
 * nothing that decides or verifies reads it.
 *
 * The grammar is strict and canonical: `parseGroupedItem(s)` is non-null
 * exactly when `s === groupedItem(key, text)` for some key and text that
 * `groupedItem` accepts, so one key has one spelling. Parsing carries no
 * provenance: a raw item written in this form parses like a built one. A page
 * must therefore group only when every item of a request parses, and show all
 * items literally otherwise.
 *
 * Lengths are UTF-16 code units, as in the contract's `LIMITS`.
 */
/** Most UTF-16 units in a whole item (the contract's `LIMITS.display.item`). */
export const ITEM_GROUP_ITEM_MAX = 200;

/** Every grouped item starts with this. */
export const ITEM_GROUP_PREFIX = "group:" as const;
/** Most UTF-16 units in a group key (the decoded key, not its literal). */
export const ITEM_GROUP_KEY_MAX = 80 as const;

// `cleanDialogText` (elicit.ts), reproduced as the contract reproduces it, so
// this module stays free of imports (elicit.ts imports it). A string is clean when
// cleaning leaves it unchanged.
const DIALOG_UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;
const WHITESPACE_RUN = /[\s\p{Zs}\u115F\u1160\u180E\u2800\u3164\uFFA0]+/gu;
const COMBINING_OVERRUN = /(\p{M}{4})\p{M}+/gu;

function isClean(s: string): boolean {
  return s.replace(DIALOG_UNSAFE, " ").replace(WHITESPACE_RUN, " ").replace(COMBINING_OVERRUN, "$1") === s;
}

/** No lone surrogate. */
function isWellFormed(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function validKey(key: string): boolean {
  return key.length >= 1 && key.length <= ITEM_GROUP_KEY_MAX && isWellFormed(key) && isClean(key);
}

/** Non-empty, not starting with a space (the separator is exactly one), clean. */
function validText(text: string): boolean {
  return text.length >= 1 && text[0] !== " " && isWellFormed(text) && isClean(text);
}

function invalid(): Error {
  return new Error("papers-please: invalid_request");
}

/**
 * `group:` + `JSON.stringify(key)` + one space + `text`. Throws
 * `papers-please: invalid_request` when the key is empty, over
 * `ITEM_GROUP_KEY_MAX` units, not well-formed UTF-16 or not clean; when the
 * text is empty, starts with a space, is not well-formed or not clean; or when
 * the item is over `ITEM_GROUP_ITEM_MAX` units.
 */
export function groupedItem(key: string, text: string): string {
  if (typeof key !== "string" || typeof text !== "string" || !validKey(key) || !validText(text)) throw invalid();
  const item = `${ITEM_GROUP_PREFIX}${JSON.stringify(key)} ${text}`;
  if (item.length > ITEM_GROUP_ITEM_MAX) throw invalid();
  return item;
}

/**
 * The key and text of a grouped item, or `null` for anything that is not
 * exactly `groupedItem`'s output: the prefix, one complete JSON string literal
 * in its canonical spelling, exactly one space, then the text; the key and
 * text as `groupedItem` requires and the item within `ITEM_GROUP_ITEM_MAX`.
 */
export function parseGroupedItem(item: string): { key: string; text: string } | null {
  if (typeof item !== "string" || item.length > ITEM_GROUP_ITEM_MAX || !item.startsWith(ITEM_GROUP_PREFIX)) return null;
  const open = ITEM_GROUP_PREFIX.length;
  if (item[open] !== '"') return null;
  // Scan to the closing quote: a backslash escapes the next unit.
  let close = -1;
  for (let i = open + 1; i < item.length; i++) {
    const ch = item[i];
    if (ch === "\\") i++;
    else if (ch === '"') {
      close = i;
      break;
    }
  }
  if (close < 0) return null;
  const literal = item.slice(open, close + 1);
  let key: unknown;
  try {
    key = JSON.parse(literal);
  } catch {
    return null;
  }
  if (typeof key !== "string" || !validKey(key) || JSON.stringify(key) !== literal) return null;
  if (item[close + 1] !== " ") return null;
  const text = item.slice(close + 2);
  if (!validText(text)) return null;
  return { key, text };
}
