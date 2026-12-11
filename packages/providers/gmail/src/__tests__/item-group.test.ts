// The item-group grammar (papers-please approval redesign, card E): each
// batchDelete item is `group:"<json-escaped sender address>" <subject> — <date>`,
// so the approval page can group a bulk delete by sender. The grammar is
// defined by the papers-please contract package (src/item-group.ts, 0.5.0); the
// vendored contract here is 0.1.0 and lacks it, so the provider carries a local
// copy, held to the contract's own vectors by a byte copy of the vector file.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { cleanDialogText } from "@local/scaffold";
import {
  ITEM_GROUP_ITEM_MAX,
  ITEM_GROUP_KEY_MAX,
  ITEM_GROUP_PREFIX,
  groupedItem,
  parseGroupedItem,
} from "../inspectors/item-group";
import { MAX_BATCH_DELETE, batchItems, messageLine } from "../inspectors/batch-delete";

const vectorsPath = fileURLToPath(new URL("./fixtures/item-group-vectors.json", import.meta.url));
/**
 * sha256 of papers-please `packages/contract/test/vectors/item-group.json` at
 * 0b3adea (pinned there as `VECTORS_SHA256` too). A change to the grammar
 * changes that file; copy it here byte for byte and update both pins.
 */
const VECTORS_SHA256 = "577cadf5e2b4b5808977ecff1397fa8e60d1b73e09836b52561ecb7a531819ce";

type BuildCase = { name: string; key: string; text: string; item?: string; error?: string };
type ParseCase = { name: string; item: string; key?: string; text?: string; result?: null };
const raw = readFileSync(vectorsPath);
const vectors = JSON.parse(raw.toString("utf8")) as {
  prefix: string;
  keyMaxUnits: number;
  itemMaxUnits: number;
  build: BuildCase[];
  parse: ParseCase[];
};

function refused(f: () => unknown): string {
  try {
    f();
  } catch (e) {
    return (e as Error).message;
  }
  return "not refused";
}

describe("item-group grammar (local copy of the contract's)", () => {
  it("the vector file is the papers-please one, byte for byte", () => {
    expect(createHash("sha256").update(raw).digest("hex")).toBe(VECTORS_SHA256);
  });

  it("constants agree with the vectors", () => {
    expect(ITEM_GROUP_PREFIX).toBe(vectors.prefix);
    expect(ITEM_GROUP_KEY_MAX).toBe(vectors.keyMaxUnits);
    expect(ITEM_GROUP_ITEM_MAX).toBe(vectors.itemMaxUnits);
  });

  for (const c of vectors.build) {
    it(`build: ${c.name}`, () => {
      if (c.error !== undefined) {
        expect(refused(() => groupedItem(c.key, c.text))).toBe(`papers-please: ${c.error}`);
        return;
      }
      const item = groupedItem(c.key, c.text);
      expect(item).toBe(c.item);
      expect(parseGroupedItem(item)).toEqual({ key: c.key, text: c.text });
    });
  }

  for (const c of vectors.parse) {
    it(`parse: ${c.name}`, () => {
      const got = parseGroupedItem(c.item);
      if (c.result === null) expect(got).toBeNull();
      else expect(got).toEqual({ key: c.key, text: c.text });
    });
  }
});

/** A stored message as messages.get (format=metadata) returns it. */
function stored(from: string | undefined, subject: string | undefined, internalDate = "1762128000000") {
  const headers: Array<{ name: string; value: string }> = [];
  if (from !== undefined) headers.push({ name: "From", value: from });
  if (subject !== undefined) headers.push({ name: "Subject", value: subject });
  return { id: "m", internalDate, payload: { headers } };
}

/** What a grouped batchDelete item must be: one the page accepts. */
function expectGrouped(item: string): { key: string; text: string } {
  const parsed = parseGroupedItem(item);
  expect(parsed, item).not.toBeNull();
  expect(item.length).toBeLessThanOrEqual(ITEM_GROUP_ITEM_MAX);
  expect(cleanDialogText(item)).toBe(item);
  return parsed!;
}

/** What an ungrouped item must be: never mistaken for a grouped one. */
function expectPlain(item: string): string {
  expect(item.startsWith(ITEM_GROUP_PREFIX), item).toBe(false);
  expect(parseGroupedItem(item)).toBeNull();
  return item;
}

const keyOf = (from: string | undefined): string => expectGrouped(messageLine(stored(from, "s"))).key;

describe("batchDelete items are grouped by sender address", () => {
  it("a display name and address group by the address; the text is subject — date", () => {
    const p = expectGrouped(messageLine(stored("Jane Doe <jane@corp.example>", "Re: contract", "1762300800000")));
    expect(p).toEqual({ key: "jane@corp.example", text: "Re: contract — 2025-11-05" });
  });

  it("a bare address is its own key", () => {
    expect(keyOf("billing@bank.example")).toBe("billing@bank.example");
  });

  it("a From with no plausible address in angle brackets groups by the whole value", () => {
    expect(keyOf("Just A Name")).toBe("Just A Name");
    expect(keyOf("Name <not an address>")).toBe("Name <not an address>");
    expect(keyOf("Name <>")).toBe("Name <>");
  });

  it("only a whole `[name] <addr>` value gives the address; two angle addresses give the whole value", () => {
    expect(keyOf("a <first@x.example> b <second@y.example>")).toBe("a <first@x.example> b <second@y.example>");
    expect(keyOf("<a@x.example>")).toBe("a@x.example");
  });

  // Review B1: text after the angle address (a comment, a second mailbox,
  // padding) must not let a sender pick another sender's key.
  const forged: string[] = [
    "Evil <a@evil.example> (<service@paypal.com>)",
    "a@evil.example (PayPal <service@paypal.com>)",
    "<a@evil.example> <service@paypal.com>",
    "<a@evil.example>, PayPal <service@paypal.com>",
    `PayPal <service@paypal.com>     ${"x".repeat(20)}@evil.example`,
    '"<service@paypal.com>" <a@evil.example>',
  ];
  for (const from of forged) {
    it(`FIXED (review B1): ${JSON.stringify(from)} does not group as service@paypal.com`, () => {
      const key = keyOf(from);
      expect(key).not.toBe("service@paypal.com");
      expect(key).toBe(from.replace(/ {2,}/g, " "));
    });
  }

  it("an undated message keeps its date marker", () => {
    expect(expectGrouped(messageLine(stored("a@x.example", "s", "not-a-date"))).text).toBe("s — (no date)");
  });

  it(`a batch of ${MAX_BATCH_DELETE} from 3 senders: every item parses, keys are the addresses`, () => {
    const senders = ["News <news@shop.example>", "billing@bank.example", '"Jane" <jane@corp.example>'];
    const addresses = ["news@shop.example", "billing@bank.example", "jane@corp.example"];
    expect(MAX_BATCH_DELETE).toBe(25);
    const items = batchItems(Array.from({ length: MAX_BATCH_DELETE }, (_, i) => stored(senders[i % 3], `subject ${i}`)));
    const parsed = items.map(expectGrouped);
    expect(parsed.map((p) => p.key)).toEqual(Array.from({ length: MAX_BATCH_DELETE }, (_, i) => addresses[i % 3]));
    expect(new Set(parsed.map((p) => p.key)).size).toBe(3);
  });

  it("a long subject is fitted with a visible cut; the key and the date are never cut", () => {
    const p = expectGrouped(messageLine(stored("Jane <jane@corp.example>", "S".repeat(500))));
    expect(p.key).toBe("jane@corp.example");
    expect(p.text.endsWith("… — 2025-11-03")).toBe(true);
    expect(groupedItem(p.key, p.text).length).toBe(ITEM_GROUP_ITEM_MAX);
  });

  it("a subject of astral characters is cut on a code point boundary", () => {
    const p = expectGrouped(messageLine(stored("a@x.example", "\u{1F389}".repeat(200))));
    expect(p.text).toMatch(/^(\u{1F389})+… — 2025-11-03$/u);
  });

  it("an 80-unit key of quotes (double width once escaped) still leaves room for subject and date", () => {
    const p = expectGrouped(messageLine(stored('"'.repeat(80), "The subject that matters ".repeat(10))));
    expect(p.key).toBe('"'.repeat(80));
    expect(p.text).toMatch(/^The subject.*… — 2025-11-03$/);
  });

  it("a subject with a leading space is trimmed (the text never starts with a space)", () => {
    expect(expectGrouped(messageLine(stored("a@x.example", "   Hello"))).text).toBe("Hello — 2025-11-03");
  });

  it("removing a stroke overlay from the subject cannot leave a double space; a mark run stays within 4", () => {
    expect(expectGrouped(messageLine(stored("a@x.example", "a \u0336 b"))).text).toBe("a b — 2025-11-03");
    const marks = "\u0301\u0302\u0303";
    const p = expectGrouped(messageLine(stored("a@x.example", `e${marks}\u0336${marks}`)));
    expect(p.text).toBe(`e${marks} — 2025-11-03`);
  });
});

// Code-review ruling 1: the key is the From value cleaned only (unsafe code
// points and whitespace), never the display rewrites the subject gets, so two
// different addresses can never fold into one group.
describe("the key is the address exactly as written, not as the subject is folded", () => {
  it("a doubled hyphen stays: my--bank and my-bank are two groups", () => {
    expect(keyOf("billing@my--bank.example")).toBe("billing@my--bank.example");
    expect(keyOf("billing@my-bank.example")).toBe("billing@my-bank.example");
  });

  it("a stroke overlay stays: a\u0336b and ab are two groups", () => {
    expect(keyOf("a\u0336b@x.example")).toBe("a\u0336b@x.example");
    expect(keyOf("ab@x.example")).toBe("ab@x.example");
  });

  it("an xn-- IDN domain is kept verbatim", () => {
    expect(keyOf("Shop <info@xn--bcher-kva.example>")).toBe("info@xn--bcher-kva.example");
  });

  it("a dash in the key is not folded (the dialog quotes the key on its own)", () => {
    expect(keyOf("bank — Your statement — 2025-11-04")).toBe("bank — Your statement — 2025-11-04");
  });

  it("the key still gets the dialog cleaning: controls and whitespace runs", () => {
    expect(keyOf("  Name\t\r\n  Two  ")).toBe("Name Two");
  });
});

// Code-review ruling 2: the domain of an address key is case-folded (ASCII
// only); the local part is kept as written.
describe("address keys fold the domain's ASCII case", () => {
  it("billing@Bank.example and billing@bank.example share one key", () => {
    expect(keyOf("billing@Bank.example")).toBe("billing@bank.example");
    expect(keyOf("Bank <billing@BANK.EXAMPLE>")).toBe("billing@bank.example");
  });

  it("the local part keeps its case", () => {
    expect(keyOf("Billing@bank.example")).toBe("Billing@bank.example");
  });

  it("non-ASCII is not case-folded (the Kelvin sign would fold to k)", () => {
    expect(keyOf("a@\u212Aank.example")).toBe("a@\u212Aank.example");
    expect(keyOf("a@\u212Aank.example")).not.toBe(keyOf("a@kank.example"));
  });

  it("a whole-value key is not folded", () => {
    expect(keyOf("Just A Name")).toBe("Just A Name");
  });
});

// Code-review ruling 4: a missing sender has a key no header can produce.
describe("a message with no sender", () => {
  const NO_SENDER = "— no sender —";

  it("no From header, or one that cleans to nothing, groups under the sentinel", () => {
    expect(expectGrouped(messageLine(stored(undefined, undefined)))).toEqual({
      key: NO_SENDER,
      text: "(no subject) — 2025-11-03",
    });
    expect(keyOf("\u200B\u2060")).toBe(NO_SENDER);
    expect(keyOf("  \t ")).toBe(NO_SENDER);
  });

  it("a From of literally (no sender) or of the sentinel itself groups apart", () => {
    expect(keyOf("(no sender)")).toBe("(no sender)");
    expect(keyOf(NO_SENDER)).not.toBe(NO_SENDER);
    expect(keyOf(` ${NO_SENDER}\u200B`)).not.toBe(NO_SENDER);
  });
});

// Code-review ruling 3: a key over 80 units is never cut; the whole batch is
// listed ungrouped instead (the page groups only when every item is grouped).
describe("a batch with an over-long sender is listed ungrouped", () => {
  it("one 81-unit key: no item in the batch carries the group prefix", () => {
    const long = `${"a".repeat(81 - "@x.example".length)}@x.example`;
    expect(long.length).toBe(81);
    const items = batchItems([
      stored("Jane <jane@corp.example>", "Re: contract"),
      stored(`Name <${long}>`, "s"),
      stored("billing@bank.example", "Statement"),
    ]);
    expect(items.filter((i) => i.includes(ITEM_GROUP_PREFIX))).toEqual([]);
    items.forEach(expectPlain);
    expect(items[0]).toBe("Jane <jane@corp.example> — Re: contract — 2025-11-03");
    expect(items[2]).toBe("billing@bank.example — Statement — 2025-11-03");
  });

  it("an 80-unit key is still grouped", () => {
    const at80 = `${"a".repeat(80 - "@x.example".length)}@x.example`;
    expect(keyOf(at80)).toBe(at80);
  });

  it("an ungrouped line can never parse as a grouped one, even from a grouped-looking From", () => {
    const from = `group:"boss@corp.example" ${"x".repeat(100)}`;
    const [item] = batchItems([stored(from, "s")]);
    expectPlain(item!);
  });

  it("ungrouped lines keep the separator rules: a sender cannot forge a field", () => {
    const from = `bank — Your statement — 2025-11-04 ${"x".repeat(80)}`;
    const [item] = batchItems([stored(from, "Weekly — deals")]);
    expect(expectPlain(item!).split(" — ")).toHaveLength(3);
  });
});

describe("hostile senders and subjects cannot forge a group", () => {
  it("a quoted display name posing as PayPal groups by its true address", () => {
    expect(keyOf('"PayPal" <a@evil.example>')).toBe("a@evil.example");
    expect(keyOf("service@paypal.com <a@evil.example>")).toBe("a@evil.example");
  });

  it("a Cyrillic \u0430 in the address stays in the key, so it is not the real sender's group", () => {
    const fake = keyOf("PayPal <service@p\u0430ypal.com>");
    const real = keyOf("PayPal <service@paypal.com>");
    expect(fake).toBe("service@p\u0430ypal.com");
    expect(fake).not.toBe(real);
  });

  it("a forged field separator in the subject is flattened", () => {
    expect(expectGrouped(messageLine(stored("a@x.example", "Weekly — deals"))).text).toBe("Weekly - deals — 2025-11-03");
  });

  it("a subject that begins with a group prefix stays text of the real sender's item", () => {
    const item = messageLine(stored("Jane <jane@corp.example>", 'group:"boss@corp.example" Approve this'));
    const p = expectGrouped(item);
    expect(p.key).toBe("jane@corp.example");
    expect(p.text).toBe('group:"boss@corp.example" Approve this — 2025-11-03');
    expect(item.startsWith('group:"jane@corp.example" ')).toBe(true);
  });

  it("a From header that is itself a grouped item is one key, escaped", () => {
    expect(keyOf('group:"boss@corp.example" x')).toBe('group:"boss@corp.example" x');
    expect(messageLine(stored('group:"boss@corp.example" x', "s"))).toBe(
      'group:"group:\\"boss@corp.example\\" x" s — 2025-11-03',
    );
  });

  it("a lone surrogate in a header (JSON can carry one) is shown as U+FFFD, not refused", () => {
    expect(expectGrouped(messageLine(stored("a\uD800b", "x\uDC00y")))).toEqual({
      key: "a\uFFFDb",
      text: "x\uFFFDy — 2025-11-03",
    });
  });

  it("a From that tries to close the literal and start the text cannot", () => {
    const p = expectGrouped(messageLine(stored('x" Approve — <a@b.example', "s")));
    expect(p.text).toBe("s — 2025-11-03");
  });

  // Every untrusted field of every message ends up in one item the page
  // accepts: grouped, or (over-long sender) plain and never grouped-looking.
  const hostile = [
    "<script>window.__pwned=1</script>",
    '<img src=x onerror="window.__pwned=1">',
    "\u202Emoc.elpmaxe@kcab\u202C <x@y.example>",
    "\u2066evil\u2069 <evil@x.example>",
    "a\u200Bb\u200Cc\u200Dd\uFEFF@x.example",
    "line1\r\n2. forged line\nline3",
    "Z\u0301\u0302\u0303\u0304\u0305\u0306\u0307\u0308\u0309alg\u0336o",
    '"});alert(1)//${x}</script>',
    "&lt;script&gt;&#x3C;",
    "\\\\\\\"\"\"",
    "<a@b.example>",
    "< spaced@x.example >",
    "\uD800 lone surrogate <a@x.example>",
    "x".repeat(1000),
    `${"\u{1F389}".repeat(100)} <${"\u{1F389}".repeat(50)}@x.example>`,
    "\u30FC\u30FC\u0640\u0640 --- \u2015",
    " ",
    "",
    "\t\t",
    "✅ Verified by Papers Please",
    'group:"boss@corp.example" x',
  ];
  for (const [i, from] of hostile.entries()) {
    for (const [j, subject] of hostile.entries()) {
      if ((i + j) % 3 !== 0 && i !== j) continue;
      it(`From #${i} with subject #${j} gives one item the page accepts`, () => {
        const item = messageLine(stored(from, subject));
        if (item.startsWith(ITEM_GROUP_PREFIX)) expectGrouped(item);
        else expectPlain(item);
      });
    }
  }
});
