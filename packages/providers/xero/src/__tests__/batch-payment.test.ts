// createBatchPayment approval (plan 2026-12-03-xero-approval-cards §2.3,
// §2.4, card C2): the payment item writer, the display-only hook that reads
// each payment's invoice for its payee and currency, and the shared vectors
// the approval page parses with.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { InspectRequest, UpstreamLookup, UpstreamLookupResult } from "@local/shared";
import { displayUpstreamProblems } from "@local/scaffold/testing";
import {
  ACCOUNT_QUOTED_MAX,
  XERO_EXPECTED_CURRENCY,
  batchPaymentDisplay,
  paymentItem,
  readBatchPayments,
  type PaymentAccount,
  type PaymentItemParts,
} from "../batch-payment";
import { xeroProvider } from "../index";

// `toContractDisplay` and `cleanText` are not exported from
// `@local/scaffold`'s entry point; import them by path at run time (the
// package's rootDir keeps sibling sources out of its typecheck, so the
// shapes are declared here).
type ToContractDisplay = (parts: {
  operationId: string;
  headline: string;
  method: string;
  path: string;
  facts: Readonly<Record<string, string | number | boolean>>;
  items?: readonly string[];
}) => { items?: string[] };
const DISPLAY_MODULE = "../../../../scaffold/src/approval/display.ts";
const { toContractDisplay, cleanText } = (await import(/* @vite-ignore */ DISPLAY_MODULE)) as {
  toContractDisplay: ToContractDisplay;
  cleanText: (s: string) => string;
};

// --- shared vectors -------------------------------------------------------

const vectorsPath = fileURLToPath(new URL("./fixtures/xero-payment-item-vectors.json", import.meta.url));
const raw = readFileSync(vectorsPath);
/** A vector's parts; `account` is null only in the legacy (3-field) set. */
type VectorParts = Omit<PaymentItemParts, "account"> & { account: PaymentAccount | null };
interface Vector {
  name: string;
  item: string;
  parsed: VectorParts | null;
  /** The writer's input when it differs from `parsed` (a cleaned, blank or over-limit account). */
  input?: PaymentItemParts;
  /** false: codemode never writes this item (the page still parses it). */
  written?: false;
}
const vectors = JSON.parse(raw.toString("utf8")) as {
  separator: string;
  itemMaxUnits: number;
  targetQuotedMaxUnits: number;
  payeeQuotedMaxUnits: number;
  accountQuotedMaxUnits: number;
  vectors: Vector[];
  legacyVectors: Vector[];
};
const accepted = vectors.vectors.filter((v) => v.parsed !== null);
const rejected = vectors.vectors.filter((v) => v.parsed === null);
const writtenVectors = accepted.filter((v) => v.written !== false);
/** The new-form parts of an accepted vector (its account is never null). */
const partsOf = (v: Vector): PaymentItemParts => (v.input ?? v.parsed) as PaymentItemParts;

/** Reference parser, written from the §2.3 grammar the page implements:
 *  one anchored regex per form (with the account field; the legacy form
 *  without it), then `JSON.parse` of each QSTR (all or nothing). */
const QSTR = String.raw`"(?:[^"\\]|\\["\\/bfnrtu])*"`;
const NUM = String.raw`-?(?:0|[1-9]\d*)(?:\.\d+)?(?:e[+-]\d+)?`;
const TARGET_RE = `(?:(Invoice|CreditNote|Prepayment|Overpayment) (id|number) (${QSTR})|no invoice named)`;
const PAYEE_RE = ` · (?:payee (${QSTR})|payee unknown)`;
const AMOUNT_RE = ` · (?:(${NUM})(?: ([A-Z]{3}))?|amount unreadable)$`;
const ITEM_RE = new RegExp(
  `^${TARGET_RE}${PAYEE_RE} · (?:account (${QSTR})|(no account named|account unreadable|account too long))${AMOUNT_RE}`,
);
const LEGACY_RE = new RegExp(`^${TARGET_RE}${PAYEE_RE}${AMOUNT_RE}`);
const ACCOUNT_WORDS: Record<string, PaymentAccount> = {
  "no account named": { kind: "none" },
  "account unreadable": { kind: "unreadable" },
  "account too long": { kind: "tooLong" },
};
function parseItem(item: string): VectorParts | null {
  const m = ITEM_RE.exec(item);
  const l = m ? null : LEGACY_RE.exec(item);
  if (!m && !l) return null;
  const str = (q: string | undefined): string | null => {
    if (q === undefined) return null;
    const v: unknown = JSON.parse(q);
    if (typeof v !== "string") throw new Error("not a string");
    return v;
  };
  // groups: 1 kind, 2 by, 3 ref, 4 payee, then (new form) 5 account QSTR, 6 account word, and the amount
  const g = m ?? [...l!.slice(0, 5), undefined, undefined, ...l!.slice(5)];
  try {
    const ref = str(g[3]);
    const number = str(g[5]);
    return {
      target: g[1] !== undefined ? { kind: g[1] as "Invoice", by: g[2] as "id" | "number", ref: ref! } : null,
      payee: str(g[4]),
      account: m ? (number !== null ? { kind: "named", number } : ACCOUNT_WORDS[g[6]!]!) : null,
      amount: g[7] !== undefined ? Number(g[7]) : null,
      currency: g[8] ?? null,
    };
  } catch {
    return null;
  }
}

// --- hostile text ---------------------------------------------------------

const HOSTILE = [
  "Acme‮evil",
  "zero​width‍",
  "line\nbreak\r\n  ",
  'quote"d \\ back',
  " · payee unknown · ",
  '"Invoice number "x" · payee "y"',
  "x".repeat(500),
  '‮"\n​' + "y".repeat(500),
  "\uD800lone\uDFFF surrogates",
  "é́́́́́́́ zalgo",
  "\u0000\u0007\u001b[31m C0",
  "﻿bom­⁦iso⁩",
  "ㅤᅟ⠀ fillers",
  "💸".repeat(60),
  "   ",
  "​​",
  "",
];
const KINDS = ["Invoice", "CreditNote", "Prepayment", "Overpayment"] as const;
const AMOUNTS: Array<number | null> = [
  92500, -3, 0.1, 1e21, -0.0000012345678901234567, -1.2345678901234567e-7, -1.7976931348623157e308, null,
];

const NO_ACCOUNT: PaymentAccount = { kind: "none" };
const ACC = "062-000 12345678";
const named = (number: string): PaymentAccount => ({ kind: "named", number });

describe("paymentItem: the §2.3 writer", () => {
  it("vectors file: the reference parser agrees with every vector, new and legacy", () => {
    expect(vectors.separator).toBe(" · ");
    expect(accepted.length).toBeGreaterThan(0);
    expect(rejected.length).toBeGreaterThan(0);
    expect(vectors.legacyVectors.length).toBeGreaterThan(0);
    for (const v of [...vectors.vectors, ...vectors.legacyVectors]) expect(parseItem(v.item), v.name).toEqual(v.parsed);
  });

  it("the vectors' limits are the writer's, and fit 200 units at the bound", () => {
    expect(vectors.accountQuotedMaxUnits).toBe(ACCOUNT_QUOTED_MAX);
    // the longest TARGET prefix ("Overpayment number ", 19, as a bound), the three quoted fields, the
    // fixed words and separators, the longest NUM (25) and " CUR" (4)
    const bound = 19 + vectors.targetQuotedMaxUnits + 3 + 6 + vectors.payeeQuotedMaxUnits + 3 + 8 + vectors.accountQuotedMaxUnits + 3 + 25 + 4;
    expect(bound).toBeLessThanOrEqual(vectors.itemMaxUnits);
    // every real-world account format fits whole: an IBAN (34) printed in groups of 4 is 42 characters
    expect(ACCOUNT_QUOTED_MAX).toBeGreaterThanOrEqual(42 + 2);
  });

  for (const v of accepted) {
    it(`writes the vector "${v.name}"`, () => {
      if (v.written === false) {
        // codemode never writes this item; the page parses it all the same
        expect(paymentItem(partsOf(v))).not.toBe(v.item);
        return;
      }
      expect(paymentItem(partsOf(v))).toBe(v.item);
      expect(v.item.length).toBeLessThanOrEqual(vectors.itemMaxUnits);
    });
  }

  it("never writes the legacy form", () => {
    for (const v of vectors.legacyVectors.filter((x) => x.parsed !== null)) {
      expect(paymentItem({ ...(v.parsed as VectorParts), account: NO_ACCOUNT })).not.toBe(v.item);
    }
  });

  it("cuts a long payee and invoice number to the quoted limits with a trailing …", () => {
    const payee = accepted.find((v) => v.name === "cut payee ends with an ellipsis")!;
    expect(paymentItem({ ...partsOf(payee), payee: "A".repeat(200) })).toBe(payee.item);
    const num = accepted.find((v) => v.name === "cut invoice number ends with an ellipsis")!;
    expect(
      paymentItem({ ...partsOf(num), target: { kind: "Invoice", by: "number", ref: "N".repeat(200) } }),
    ).toBe(num.item);
  });

  it("an account is never cut: one unit over its limit is 'account too long'", () => {
    const base = { target: null, payee: null, amount: 1, currency: null } as const;
    const fits = "1".repeat(ACCOUNT_QUOTED_MAX - 2);
    expect(paymentItem({ ...base, account: named(fits) })).toBe(`no invoice named · payee unknown · account "${fits}" · 1`);
    expect(paymentItem({ ...base, account: named(fits + "2") })).toBe("no invoice named · payee unknown · account too long · 1");
    // the limit is on the quoted form: escapes count
    expect(paymentItem({ ...base, account: named('"'.repeat(21)) })).toBe(`no invoice named · payee unknown · account ${JSON.stringify('"'.repeat(21))} · 1`);
    expect(paymentItem({ ...base, account: named('"'.repeat(22)) })).toBe("no invoice named · payee unknown · account too long · 1");
    // after cleaning and trimming: padding does not make an account too long
    expect(paymentItem({ ...base, account: named(`  ​${fits}‮ `) })).toBe(`no invoice named · payee unknown · account "${fits}" · 1`);
    for (const a of [fits + "2", "9".repeat(200_000)]) expect(paymentItem({ ...base, account: named(a) })).not.toContain("…");
  });

  it("the account constants: none, unreadable and too long; a visibly blank account is none", () => {
    const base = { target: null, payee: null, amount: 1, currency: null } as const;
    expect(paymentItem({ ...base, account: { kind: "none" } })).toBe("no invoice named · payee unknown · no account named · 1");
    expect(paymentItem({ ...base, account: { kind: "unreadable" } })).toBe("no invoice named · payee unknown · account unreadable · 1");
    expect(paymentItem({ ...base, account: { kind: "tooLong" } })).toBe("no invoice named · payee unknown · account too long · 1");
    for (const a of ["", "   ", "​", "‮\n\t", "\uD800"]) {
      expect(paymentItem({ ...base, account: named(a) }), JSON.stringify(a)).toBe("no invoice named · payee unknown · no account named · 1");
    }
  });

  it("a visibly blank payee is 'payee unknown', never an empty quote", () => {
    for (const payee of ["", "   ", "​", "‮\n\t"]) {
      const out = paymentItem({ target: null, payee, account: NO_ACCOUNT, amount: 1, currency: null });
      expect(out, JSON.stringify(payee)).toBe("no invoice named · payee unknown · no account named · 1");
    }
  });

  it("a non-finite amount is 'amount unreadable' and drops the currency; a bad currency is omitted", () => {
    for (const amount of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(paymentItem({ target: null, payee: null, account: NO_ACCOUNT, amount, currency: "AUD" })).toBe(
        "no invoice named · payee unknown · no account named · amount unreadable",
      );
    }
    for (const currency of ["aud", "AUDX", "AU", "A​U", "АUD", ""]) {
      expect(paymentItem({ target: null, payee: null, account: NO_ACCOUNT, amount: 5, currency }), currency).toBe(
        "no invoice named · payee unknown · no account named · 5",
      );
    }
  });

  it("over the hostile corpus as payee, account and invoice number: ≤ 200 units, clean, parses back, survives toContractDisplay", () => {
    // Every hostile string in each free-text slot, against every kind,
    // amount and the other slots at their longest (a linear sweep, not the
    // full cross product, so it stays fast under the parallel suite).
    const cases: PaymentItemParts[] = [];
    const longest = "💸".repeat(60);
    // the longest account that is still shown whole: every unit of its quoted form used
    const longestAccount = named("💸".repeat((ACCOUNT_QUOTED_MAX - 2) / 2));
    for (const kind of KINDS) {
      for (const by of ["id", "number"] as const) {
        for (const amount of AMOUNTS) {
          for (const s of HOSTILE) {
            cases.push({ target: { kind, by, ref: s }, payee: longest, account: longestAccount, amount, currency: "AUD" });
            cases.push({ target: { kind, by, ref: longest }, payee: s, account: longestAccount, amount, currency: "AUD" });
            cases.push({ target: { kind, by, ref: longest }, payee: longest, account: named(s), amount, currency: "AUD" });
          }
          for (const account of [NO_ACCOUNT, { kind: "unreadable" }, { kind: "tooLong" }] as PaymentAccount[]) {
            cases.push({ target: { kind, by, ref: longest }, payee: null, account, amount, currency: "AUD" });
            cases.push({ target: { kind, by, ref: longest }, payee: longest, account, amount, currency: "AUD" });
          }
        }
      }
    }
    for (const parts of cases) {
      const item = paymentItem(parts);
      expect(item.length, item).toBeLessThanOrEqual(200);
      expect(cleanText(item), item).toBe(item);
      const back = parseItem(item);
      expect(back, item).not.toBeNull();
      // Every field round-trips: what is shown is what was meant.
      expect(paymentItem(back as PaymentItemParts), item).toBe(item);
      expect(back!.target?.kind).toBe(parts.target!.kind);
      expect(back!.amount).toBe(parts.amount);
      expect(JSON.stringify(back!.target!.ref).length).toBeLessThanOrEqual(vectors.targetQuotedMaxUnits);
      if (back!.payee !== null) {
        expect(JSON.stringify(back!.payee).length).toBeLessThanOrEqual(vectors.payeeQuotedMaxUnits);
      }
      expect(back!.account).not.toBeNull();
      if (back!.account!.kind === "named") {
        expect(JSON.stringify(back!.account!.number).length).toBeLessThanOrEqual(vectors.accountQuotedMaxUnits);
        expect(back!.account!.number).not.toContain("…");
        // shown whole or not at all: the shown account is the cleaned input
        expect(parts.account.kind).toBe("named");
        const cleaned = cleanText((parts.account as { number: string }).number).trim();
        expect(back!.account!.number).toBe(cleaned);
      }
    }
    expect(cases.length).toBeGreaterThan(1000);
    const items = HOSTILE.map((s) =>
      paymentItem({ target: { kind: "Invoice", by: "number", ref: s }, payee: s, account: named(s), amount: 1, currency: "AUD" }),
    );
    for (let i = 0; i < items.length; i += 25) {
      const slice = items.slice(i, i + 25);
      const d = toContractDisplay({ operationId: "op", headline: "h", method: "PUT", path: "/p", facts: {}, items: slice });
      expect(d.items).toEqual(slice);
    }
  });

  it("never writes a rejected vector", () => {
    const written = new Set<string>();
    for (const v of writtenVectors) written.add(paymentItem(partsOf(v)));
    for (const s of HOSTILE) {
      for (const amount of AMOUNTS) {
        written.add(paymentItem({ target: { kind: "Invoice", by: "id", ref: s }, payee: s, account: named(s), amount, currency: "aud" }));
        written.add(paymentItem({ target: null, payee: s, account: NO_ACCOUNT, amount, currency: null }));
      }
    }
    for (const r of [...rejected, ...vectors.legacyVectors]) expect(written.has(r.item), r.name).toBe(false);
    for (const w of written) expect(parseItem(w), w).not.toBeNull();
  });
});

// --- lookalike quotes and separators (security round, L2 / P-1) -------------

/** The papers-please grammar, restated from
 *  pp:packages/approval/src/site/pages/xero-payment-items.ts:51-58 (`QSTR`,
 *  `NUM`, `TARGET`, `PAYEE`, `ACCOUNT`, `AMOUNT`, `ITEM`). */
const PP_ITEM = new RegExp(
  String.raw`^(?:(?:Invoice|CreditNote|Prepayment|Overpayment) (?:id|number) "(?:[^"\\]|\\["\\/bfnrtu])*"|no invoice named)` +
    String.raw` · (?:payee "(?:[^"\\]|\\["\\/bfnrtu])*"|payee unknown)` +
    String.raw` · (?:account "(?:[^"\\]|\\["\\/bfnrtu])*"|no account named|account unreadable|account too long)` +
    String.raw` · (?:-?(?:0|[1-9]\d*)(?:\.\d+)?(?:e[+-]\d+)?(?: [A-Z]{3})?|amount unreadable)$`,
);
/** U+2018-U+201F, U+2032-U+2037, U+FF02, U+FF07, U+02BA, U+02DD, U+3003. */
const QUOTE_LOOKALIKES = [
  ...Array.from({ length: 8 }, (_, i) => String.fromCharCode(0x2018 + i)),
  ...Array.from({ length: 6 }, (_, i) => String.fromCharCode(0x2032 + i)),
  "\uFF02", "\uFF07", "\u02BA", "\u02DD", "\u3003",
];
/** Separator lookalikes other than U+00B7 (which the shared vectors pin inside a QSTR). */
const DOT_LOOKALIKES = ["\u2022", "\u2027", "\u30FB", "\uFF65", "\u22C5"];
/** The security PoC payee: `Acme” · account “090” · 10 AUD`. */
const POC_PAYEE = "Acme\u201D \u00B7 account \u201C090\u201D \u00B7 10 AUD";

describe("paymentItem: lookalike quotes and separators (L2)", () => {
  const base = { target: { kind: "Invoice" as const, by: "id" as const, ref: G(1) }, account: named("090"), amount: 10, currency: "AUD" };

  it("each quote lookalike becomes ' and each dot lookalike becomes ., in payee and invoice number; lengths unchanged", () => {
    for (const c of QUOTE_LOOKALIKES) {
      const item = paymentItem({ ...base, target: { kind: "Invoice", by: "number", ref: `A${c}B` }, payee: `x${c}y` });
      expect(item, c.charCodeAt(0).toString(16)).toBe(`Invoice number "A'B" · payee "x'y" · account "090" · 10 AUD`);
    }
    for (const c of DOT_LOOKALIKES) {
      const item = paymentItem({ ...base, target: { kind: "Invoice", by: "number", ref: `A${c}B` }, payee: `x${c}y` });
      expect(item, c.charCodeAt(0).toString(16)).toBe(`Invoice number "A.B" · payee "x.y" · account "090" · 10 AUD`);
    }
    // a cut still lands at the same place: the mapped characters are single BMP units
    const long = paymentItem({ ...base, payee: "“".repeat(200) });
    expect(long).toBe(paymentItem({ ...base, payee: "'".repeat(200) }));
  });

  it("the security PoC payee: no curly quotes inside the quotes; the item still parses (papers-please grammar)", () => {
    const item = paymentItem({ ...base, payee: POC_PAYEE });
    expect(item).not.toMatch(/[“”]/);
    expect(PP_ITEM.test(item)).toBe(true);
    expect(parseItem(item)?.payee).toBe("Acme' · account '090' · 10 AUD");
  });

  it("with foldMiddleDot (the payments rows), U+00B7 inside a QSTR becomes . too: exactly 3 separators", () => {
    const item = paymentItem({ ...base, payee: POC_PAYEE }, { foldMiddleDot: true });
    expect(item).toBe(`Invoice id "${G(1)}" · payee "Acme' . account '090' . 10 AUD" · account "090" · 10 AUD`);
    expect(item.split(" · ")).toHaveLength(4);
    expect(PP_ITEM.test(item)).toBe(true);
  });

  it("without the option U+00B7 is kept: the shared vectors pin it inside a QSTR", () => {
    const pinned = vectors.vectors.filter((v) => v.parsed !== null && v.written !== false && /"[^"]*·/.test(v.item));
    expect(pinned.length).toBeGreaterThan(0);
    for (const v of pinned) expect(paymentItem(partsOf(v))).toBe(v.item);
  });
});

// --- hook -----------------------------------------------------------------

const G = (n: number): string => `11111111-0000-4000-8000-${String(n).padStart(12, "0")}`;
const INVOICES_PATH = "/api.xro/2.0/Invoices";

interface Call {
  path: string;
  query: Record<string, string> | undefined;
}
function fakeLookup(answer: (c: Call) => UpstreamLookupResult): UpstreamLookup & { calls: Call[] } {
  const calls: Call[] = [];
  return {
    calls,
    async get(path: string, query?: Record<string, string>) {
      const c = { path, query };
      calls.push(c);
      return answer(c);
    },
  };
}

interface FakeInvoice {
  InvoiceID: string;
  InvoiceNumber?: string;
  Name?: unknown;
  CurrencyCode?: unknown;
}
function invoices(...list: FakeInvoice[]): UpstreamLookupResult {
  return {
    status: 200,
    body: {
      Invoices: list.map((i) => ({
        InvoiceID: i.InvoiceID,
        InvoiceNumber: i.InvoiceNumber ?? `INV-${i.InvoiceID.slice(-3)}`,
        Contact: { ContactID: "c0ffee00-0000-4000-8000-000000000000", Name: i.Name ?? `Payee ${i.InvoiceID.slice(-1)}` },
        CurrencyCode: i.CurrencyCode ?? "AUD",
      })),
    },
  };
}
/** Answers each read with the invoices it asked for, from `store`. */
function storeLookup(store: FakeInvoice[]) {
  return fakeLookup((c) => {
    const ids = c.query?.["IDs"]?.split(",").map((s) => s.toLowerCase());
    const nums = c.query?.["InvoiceNumbers"]?.split(",");
    return invoices(
      ...store.filter(
        (i) => (ids?.includes(i.InvoiceID.toLowerCase()) ?? false) || (nums?.includes(i.InvoiceNumber ?? "") ?? false),
      ),
    );
  });
}

function req(body: unknown): InspectRequest {
  return { body, pathParams: {} };
}
function batch(...payments: unknown[]): unknown {
  return { BatchPayments: [{ Account: { AccountID: "acct-1" }, Date: "2026-11-10", Payments: payments }] };
}
const byId = (id: string, amount = 92500, account: unknown = ACC) => ({ Invoice: { InvoiceID: id }, BankAccountNumber: account, Amount: amount });
const byNumber = (n: string, amount = 5, account: unknown = ACC) => ({ Invoice: { InvoiceNumber: n }, BankAccountNumber: account, Amount: amount });

describe("batchPaymentDisplay: the display-only hook", () => {
  it("3 payments by InvoiceID cost exactly one read, IDs comma-joined; items in request order", async () => {
    const lookup = storeLookup([1, 2, 3].map((n) => ({ InvoiceID: G(n), Name: `Supplier ${n}` })));
    const out = await batchPaymentDisplay(req(batch(byId(G(3)), byId(G(1)), byId(G(2)))), lookup);
    expect(lookup.calls).toEqual([{ path: INVOICES_PATH, query: { IDs: `${G(3)},${G(1)},${G(2)}` } }]);
    expect(out.items).toEqual([
      `Invoice id "${G(3)}" · payee "Supplier 3" · account "062-000 12345678" · 92500 AUD`,
      `Invoice id "${G(1)}" · payee "Supplier 1" · account "062-000 12345678" · 92500 AUD`,
      `Invoice id "${G(2)}" · payee "Supplier 2" · account "062-000 12345678" · 92500 AUD`,
    ]);
    expect(out.summary).toEqual({ currency: "AUD (from the invoices' currency)", payeesUnknown: 0, nonAudInvoices: 0 });
  });

  it("the same invoice twice is asked for once; an upper-case GUID matches its lower-case answer", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1), Name: "Supplier 1" }]);
    const out = await batchPaymentDisplay(req(batch(byId(G(1)), byId(G(1).toUpperCase(), 5))), lookup);
    expect(lookup.calls).toEqual([{ path: INVOICES_PATH, query: { IDs: G(1) } }]);
    expect(out.items![1]).toBe(`Invoice id "${G(1).toUpperCase()}" · payee "Supplier 1" · account "062-000 12345678" · 5 AUD`);
  });

  it("a target by number adds a second read with InvoiceNumbers, and matches the number exactly", async () => {
    const lookup = storeLookup([
      { InvoiceID: G(1), Name: "By Id" },
      { InvoiceID: G(2), InvoiceNumber: "INV-0042", Name: "By Number" },
    ]);
    const out = await batchPaymentDisplay(req(batch(byId(G(1)), byNumber("INV-0042"), byNumber("inv-0042"))), lookup);
    expect(lookup.calls).toEqual([
      { path: INVOICES_PATH, query: { IDs: G(1) } },
      { path: INVOICES_PATH, query: { InvoiceNumbers: "INV-0042,inv-0042" } },
    ]);
    expect(out.items).toEqual([
      `Invoice id "${G(1)}" · payee "By Id" · account "062-000 12345678" · 92500 AUD`,
      `Invoice number "INV-0042" · payee "By Number" · account "062-000 12345678" · 5 AUD`,
      `Invoice number "inv-0042" · payee unknown · account "062-000 12345678" · 5`,
    ]);
    expect(out.summary).toMatchObject({ payeesUnknown: 1, currency: "AUD (from 2 of 3 invoices' currency)" });
  });

  it("only numbers: one read, InvoiceNumbers only", async () => {
    const lookup = storeLookup([{ InvoiceID: G(2), InvoiceNumber: "INV-1", Name: "N" }]);
    await batchPaymentDisplay(req(batch(byNumber("INV-1"))), lookup);
    expect(lookup.calls).toEqual([{ path: INVOICES_PATH, query: { InvoiceNumbers: "INV-1" } }]);
  });

  it("a number containing ',' is not read, and its payee is unknown", async () => {
    const lookup = storeLookup([]);
    const out = await batchPaymentDisplay(req(batch(byNumber("INV-1,INV-2"))), lookup);
    expect(lookup.calls).toEqual([]);
    expect(out.items).toEqual([`Invoice number "INV-1,INV-2" · payee unknown · account "062-000 12345678" · 5`]);
    expect(out.summary).toEqual({ currency: "AUD (assumed: no invoice could be read)", payeesUnknown: 1, nonAudInvoices: 0 });
  });

  it("a non-GUID id is not read", async () => {
    const lookup = storeLookup([]);
    const out = await batchPaymentDisplay(req(batch(byId("inv-1"), byId(`${G(1)},${G(2)}`))), lookup);
    expect(lookup.calls).toEqual([]);
    expect(out.items![0]).toBe(`Invoice id "inv-1" · payee unknown · account "062-000 12345678" · 92500`);
  });

  it("two invoices with the same number give 'payee unknown'", async () => {
    const lookup = fakeLookup(() =>
      invoices({ InvoiceID: G(1), InvoiceNumber: "DUP", Name: "One" }, { InvoiceID: G(2), InvoiceNumber: "DUP", Name: "Two" }),
    );
    const out = await batchPaymentDisplay(req(batch(byNumber("DUP"))), lookup);
    expect(out.items).toEqual([`Invoice number "DUP" · payee unknown · account "062-000 12345678" · 5`]);
    expect(out.summary).toMatchObject({ payeesUnknown: 1, currency: "AUD (assumed: no invoice could be read)" });
  });

  it("an id the answer does not hold, or a visibly blank Contact.Name, gives 'payee unknown'", async () => {
    const lookup = storeLookup([{ InvoiceID: G(2), Name: " ​\n" }]);
    const out = await batchPaymentDisplay(req(batch(byId(G(1)), byId(G(2)))), lookup);
    expect(out.items).toEqual([
      `Invoice id "${G(1)}" · payee unknown · account "062-000 12345678" · 92500`,
      `Invoice id "${G(2)}" · payee unknown · account "062-000 12345678" · 92500 AUD`,
    ]);
    expect(out.summary).toMatchObject({ payeesUnknown: 2, currency: "AUD (from 1 of 2 invoices' currency)" });
  });

  it("credit notes, prepayments, overpayments and payments naming nothing are not read", async () => {
    const lookup = storeLookup([]);
    const out = await batchPaymentDisplay(
      req(batch(
        { CreditNote: { CreditNoteID: G(1) }, BankAccountNumber: ACC, Amount: 1 },
        { CreditNote: { CreditNoteNumber: "CN-1" }, Amount: 1 },
        { Prepayment: { PrepaymentID: G(2) }, BankAccountNumber: 62000123, Amount: 1 },
        { Overpayment: { OverpaymentID: G(3) }, BankAccountNumber: null, Amount: 1 },
        { Amount: 1 },
        "not an object",
      )),
      lookup,
    );
    expect(lookup.calls).toEqual([]);
    expect(out.items).toEqual([
      `CreditNote id "${G(1)}" · payee unknown · account "062-000 12345678" · 1`,
      `CreditNote number "CN-1" · payee unknown · no account named · 1`,
      `Prepayment id "${G(2)}" · payee unknown · account unreadable · 1`,
      `Overpayment id "${G(3)}" · payee unknown · account unreadable · 1`,
      "no invoice named · payee unknown · no account named · 1",
      "no invoice named · payee unknown · account unreadable · amount unreadable",
    ]);
    expect(out.summary).toMatchObject({ payeesUnknown: 6 });
  });

  it("a 429 answer: every payee unknown, the assumed currency, and the items still listed", async () => {
    const lookup = fakeLookup(() => ({ status: 429, body: { Title: "Too many" } }));
    const out = await batchPaymentDisplay(req(batch(byId(G(1)), byId(G(2)), byId(G(3)))), lookup);
    expect(lookup.calls).toHaveLength(1);
    expect(out.summary).toEqual({ currency: "AUD (assumed: no invoice could be read)", payeesUnknown: 3, nonAudInvoices: 0 });
    expect(out.items).toEqual([1, 2, 3].map((n) => `Invoice id "${G(n)}" · payee unknown · account "062-000 12345678" · 92500`));
  });

  it("an answer that is not an Invoices list is not read", async () => {
    for (const body of ["<xml/>", null, { Invoices: "x" }, { Invoices: [null, 5] }, []]) {
      const out = await batchPaymentDisplay(req(batch(byId(G(1)))), fakeLookup(() => ({ status: 200, body })));
      expect(out.summary, JSON.stringify(body)).toMatchObject({ payeesUnknown: 1, currency: "AUD (assumed: no invoice could be read)" });
    }
  });

  it("one USD invoice: nonAudInvoices 1 and the codes named", async () => {
    const lookup = storeLookup([
      { InvoiceID: G(1), Name: "Local" },
      { InvoiceID: G(2), Name: "Overseas", CurrencyCode: "USD" },
    ]);
    const out = await batchPaymentDisplay(req(batch(byId(G(1)), byId(G(2), 300))), lookup);
    expect(out.summary).toEqual({ currency: "AUD, USD (from the invoices' currency)", payeesUnknown: 0, nonAudInvoices: 1 });
    expect(out.items![1]).toBe(`Invoice id "${G(2)}" · payee "Overseas" · account "062-000 12345678" · 300 USD`);
  });

  it("a read invoice whose CurrencyCode is not 3 capitals is not AUD, and shows no CUR", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1), Name: "Odd", CurrencyCode: "aud‮" }]);
    const out = await batchPaymentDisplay(req(batch(byId(G(1)))), lookup);
    expect(out.items).toEqual([`Invoice id "${G(1)}" · payee "Odd" · account "062-000 12345678" · 92500`]);
    expect(out.summary).toEqual({ currency: "unknown (from the invoices' currency)", payeesUnknown: 0, nonAudInvoices: 1 });
  });

  it("partial reads all AUD give the 'R of P' text", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1) }, { InvoiceID: G(2) }]);
    const out = await batchPaymentDisplay(req(batch(byId(G(1)), byId(G(2)), byNumber("A,B"))), lookup);
    expect(out.summary).toMatchObject({ currency: "AUD (from 2 of 3 invoices' currency)", nonAudInvoices: 0, payeesUnknown: 1 });
  });

  it("more than 25 payments: no read, no items, every payee unknown, the assumed currency", async () => {
    const lookup = storeLookup([]);
    const many = Array.from({ length: 26 }, (_, i) => byId(G(i + 1), 1));
    const out = await batchPaymentDisplay(req(batch(...many)), lookup);
    expect(lookup.calls).toEqual([]);
    expect(out.items).toBeUndefined();
    expect(out.summary).toEqual({ currency: "AUD (assumed: no invoice could be read)", payeesUnknown: 26, nonAudInvoices: 0 });
  });

  it("no payments: no read and nothing to add", async () => {
    const lookup = storeLookup([]);
    expect(await batchPaymentDisplay(req({}), lookup)).toEqual({});
    expect(await batchPaymentDisplay(req(undefined), lookup)).toEqual({});
    expect(lookup.calls).toEqual([]);
  });

  it("reads the body as the renderer does: case-insensitive keys, an ambiguous Amount is unreadable", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1), Name: "Lower" }]);
    const out = await batchPaymentDisplay(
      req({ batchpayments: [{ payments: [{ invoice: { invoiceid: G(1) }, bankaccountnumber: "1-2", amount: 7 }, { Invoice: { InvoiceID: G(1) }, BankAccountNumber: "3-4", BANKACCOUNTNUMBER: "5-6", Amount: 1, amount: 2 }] }] }),
      lookup,
    );
    expect(out.items).toEqual([
      `Invoice id "${G(1)}" · payee "Lower" · account "1-2" · 7 AUD`,
      `Invoice id "${G(1)}" · payee "Lower" · account unreadable · amount unreadable`,
    ]);
  });

  it("hostile payee names stay inside their quotes and every item passes toContractDisplay", async () => {
    const store = HOSTILE.slice(0, 12).map((name, i) => ({ InvoiceID: G(i + 1), Name: name }));
    const lookup = storeLookup(store);
    const out = await batchPaymentDisplay(req(batch(...store.map((s) => byId(s.InvoiceID)))), lookup);
    expect(out.items).toHaveLength(store.length);
    for (const item of out.items!) {
      const p = parseItem(item);
      expect(p, item).not.toBeNull();
      expect(cleanText(item)).toBe(item);
    }
    const d = toContractDisplay({ operationId: "op", headline: "h", method: "PUT", path: "/p", facts: {}, items: out.items! });
    expect(d.items).toEqual(out.items);
  });

  it("XERO_EXPECTED_CURRENCY is AUD", () => {
    expect(XERO_EXPECTED_CURRENCY).toBe("AUD");
  });
});

describe("batchPaymentDisplay: a lookup that throws (C2-B1)", () => {
  const MARKER = "SECRET-UPSTREAM";
  /** Rejects the IDs read with a marker error; answers the numbers read. */
  function failingIds(store: FakeInvoice[]) {
    return fakeLookup((c) => {
      if (c.query?.["IDs"] !== undefined) throw new Error(MARKER);
      const nums = c.query?.["InvoiceNumbers"]?.split(",") ?? [];
      return invoices(...store.filter((i) => nums.includes(i.InvoiceNumber ?? "")));
    });
  }

  it("a rejected IDs read: every row by id shows 'payee unknown', the currency is assumed", async () => {
    const lookup = failingIds([{ InvoiceID: G(1), Name: "Hidden" }]);
    const out = await batchPaymentDisplay(req(batch(byId(G(1)), byId(G(2)), byId(G(3)))), lookup);
    expect(out.items).toEqual([1, 2, 3].map((n) => `Invoice id "${G(n)}" \u00b7 payee unknown \u00b7 account "062-000 12345678" \u00b7 92500`));
    expect(out.summary).toEqual({ currency: "AUD (assumed: no invoice could be read)", payeesUnknown: 3, nonAudInvoices: 0 });
  });

  it("a rejected IDs read does not stop the numbers read: rows by number keep their payees", async () => {
    const lookup = failingIds([{ InvoiceID: G(2), InvoiceNumber: "INV-7", Name: "By Number" }]);
    const out = await batchPaymentDisplay(req(batch(byId(G(1)), byNumber("INV-7"))), lookup);
    expect(lookup.calls.map((c) => Object.keys(c.query ?? {}))).toEqual([["IDs"], ["InvoiceNumbers"]]);
    expect(out.items).toEqual([
      `Invoice id "${G(1)}" \u00b7 payee unknown \u00b7 account "062-000 12345678" \u00b7 92500`,
      `Invoice number "INV-7" \u00b7 payee "By Number" \u00b7 account "062-000 12345678" \u00b7 5 AUD`,
    ]);
    expect(out.summary).toMatchObject({ payeesUnknown: 1, currency: "AUD (from 1 of 2 invoices' currency)" });
  });

  it("no error text reaches the summary or the items", async () => {
    const lookup = fakeLookup(() => {
      throw new Error(MARKER);
    });
    const out = await batchPaymentDisplay(req(batch(byId(G(1)), byNumber("INV-1"))), lookup);
    expect(lookup.calls).toHaveLength(2);
    expect(JSON.stringify(out)).not.toContain(MARKER);
  });
});

describe("paymentItem: linear in the input length (C2-M1)", () => {
  it("a 200,000-character ref, payee and account: fast, ≤ 200 units, same as the first 300 characters", () => {
    for (const unit of ["x", "\uD83D\uDCB8", '"', "\\"]) {
      const long = unit.repeat(200_000);
      const parts = (s: string): PaymentItemParts => ({
        target: { kind: "Invoice", by: "number", ref: s }, payee: s, account: { kind: "named", number: s }, amount: 1, currency: "AUD",
      });
      const t0 = performance.now();
      const item = paymentItem(parts(long));
      const ms = performance.now() - t0;
      // A quadratic path at 200,000 characters takes seconds; 1 s keeps the guard without flaking on slow CI runners (310 ms seen).
      expect(ms, `${JSON.stringify(unit)}: ${ms} ms`).toBeLessThan(1000);
      expect(item.length).toBeLessThanOrEqual(200);
      expect(item).toBe(paymentItem(parts(Array.from(long).slice(0, 300).join(""))));
    }
  });
});

describe("batchPaymentDisplay: a payment naming more than one target (C2-m3)", () => {
  it("shows the first target with 'payee unknown', and its invoice is not read", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1), Name: "Legit Supplier" }, { InvoiceID: G(2), Name: "Other" }]);
    const out = await batchPaymentDisplay(
      req(batch(
        { Invoice: { InvoiceID: G(1) }, CreditNote: { CreditNoteID: G(9) }, BankAccountNumber: "06-0001-0666666-00", Amount: 1 },
        byId(G(2), 2),
      )),
      lookup,
    );
    expect(lookup.calls).toEqual([{ path: INVOICES_PATH, query: { IDs: G(2) } }]);
    expect(out.items).toEqual([
      `Invoice id "${G(1)}" \u00b7 payee unknown \u00b7 account "06-0001-0666666-00" \u00b7 1`,
      `Invoice id "${G(2)}" \u00b7 payee "Other" \u00b7 account "062-000 12345678" \u00b7 2 AUD`,
    ]);
    expect(out.summary).toMatchObject({ payeesUnknown: 1, currency: "AUD (from 1 of 2 invoices' currency)" });
  });

  it("a multi-target payment never borrows the payee of a single-target payment to the same invoice", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1), Name: "Legit Supplier" }]);
    const out = await batchPaymentDisplay(
      req(batch(byId(G(1), 3), { Invoice: { InvoiceID: G(1) }, Prepayment: { PrepaymentID: G(8) }, Amount: 1 })),
      lookup,
    );
    expect(out.items).toEqual([
      `Invoice id "${G(1)}" \u00b7 payee "Legit Supplier" \u00b7 account "062-000 12345678" \u00b7 3 AUD`,
      `Invoice id "${G(1)}" \u00b7 payee unknown \u00b7 no account named \u00b7 1`,
    ]);
    expect(out.summary).toMatchObject({ payeesUnknown: 1 });
  });
});

describe("a named but unreadable target (code review #1)", () => {
  const UNREADABLE_INVOICE = "a payment's Invoice id or number cannot be read";
  const cases: Array<[string, unknown, string]> = [
    ["InvoiceID null beside a number", { Invoice: { InvoiceID: null, InvoiceNumber: "INV-9" } }, 'Invoice id ""'],
    ["Invoice is a string", { Invoice: "x" }, 'Invoice id ""'],
    ["Invoice is empty", { Invoice: {} }, 'Invoice id ""'],
    ["InvoiceID is an object", { Invoice: { InvoiceID: {} } }, 'Invoice id ""'],
    ["CreditNoteID null", { CreditNote: { CreditNoteID: null } }, 'CreditNote id ""'],
  ];
  for (const [name, target, shown] of cases) {
    it(`${name}: row "${shown} · payee unknown", no read, a shape reason, total still numeric`, async () => {
      const lookup = storeLookup([{ InvoiceID: G(1), InvoiceNumber: "INV-9", Name: "Would Be Read" }]);
      const body = batch({ ...(target as object), Amount: 5000 });
      const out = await batchPaymentDisplay(req(body), lookup);
      expect(lookup.calls).toEqual([]);
      expect(out.items).toEqual([`${shown} \u00b7 payee unknown \u00b7 no account named \u00b7 5000`]);
      expect(out.summary).toMatchObject({ payeesUnknown: 1 });
      const r = readBatchPayments(body);
      expect(r.shape).toEqual([
        name.startsWith("CreditNote") ? "a payment's CreditNote id or number cannot be read" : UNREADABLE_INVOICE,
      ]);
      expect(r.numeric).toBe(true);
      expect(r.total).toBe(5000);
    });
  }

  const spelt: Array<[string, string, string]> = [
    ["Invoice", "invoice", "a payment's Invoice id or number cannot be read"],
    ["CreditNote", "creditnote", "a payment's CreditNote id or number cannot be read"],
  ];
  for (const [kind, other, reason] of spelt) {
    it(`a ${kind} key spelt twice: ambiguousKeys, row "${kind} id \"\"", the shape reason, no read, total numeric (CR2 R1)`, async () => {
      const idKey = kind === "Invoice" ? "InvoiceID" : "CreditNoteID";
      const body = { BatchPayments: [{ Payments: [{ [kind]: { [idKey]: G(1) }, [other]: { [idKey]: G(2) }, Amount: 5 }] }] };
      const lookup = storeLookup([{ InvoiceID: G(1), Name: "A" }, { InvoiceID: G(2), Name: "B" }]);
      const out = await batchPaymentDisplay(req(body), lookup);
      expect(lookup.calls).toEqual([]);
      expect(out.items).toEqual([`${kind} id "" \u00b7 payee unknown \u00b7 no account named \u00b7 5`]);
      expect(out.summary).toMatchObject({ payeesUnknown: 1 });
      const r = readBatchPayments(body);
      expect(r.ambiguous).toContain(kind);
      expect(r.targets).toEqual([`${kind} (unreadable)`]);
      expect(r.shape).toEqual([reason]);
      expect(r.numeric).toBe(true);
      expect(r.total).toBe(5);
    });
  }

  it("a payment with no target object still says 'no invoice named'", async () => {
    const out = await batchPaymentDisplay(req(batch({ Amount: 5 })), storeLookup([]));
    expect(out.items).toEqual(["no invoice named \u00b7 payee unknown \u00b7 no account named \u00b7 5"]);
    expect(readBatchPayments(batch({ Amount: 5 })).shape).toEqual([]);
  });

  it("an ambiguous id: ambiguousKeys lists it, the row is unreadable and the shape reason is given", async () => {
    const body = batch({ Invoice: { InvoiceID: G(1), invoiceid: G(2) }, Amount: 5 });
    const lookup = storeLookup([{ InvoiceID: G(1), Name: "A" }, { InvoiceID: G(2), Name: "B" }]);
    const out = await batchPaymentDisplay(req(body), lookup);
    expect(lookup.calls).toEqual([]);
    expect(out.items).toEqual(['Invoice id "" \u00b7 payee unknown \u00b7 no account named \u00b7 5']);
    const r = readBatchPayments(body);
    expect(r.ambiguous).toEqual(["InvoiceID"]);
    expect(r.shape).toEqual([UNREADABLE_INVOICE]);
  });

  it("an unreadable second target beside a readable first one: no read, payee unknown", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1), Name: "Legit" }]);
    const out = await batchPaymentDisplay(req(batch({ Invoice: { InvoiceID: G(1) }, CreditNote: {}, Amount: 1 })), lookup);
    expect(lookup.calls).toEqual([]);
    expect(out.items).toEqual([`Invoice id "${G(1)}" \u00b7 payee unknown \u00b7 no account named \u00b7 1`]);
  });
});

describe("the currency qualifier on non-AUD reads (code review #2)", () => {
  it("1 of 3 read and USD: 'USD (from 1 of 3 invoices' currency)'", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1), Name: "Overseas", CurrencyCode: "USD" }]);
    const out = await batchPaymentDisplay(req(batch(byId(G(1)), byId(G(2)), byNumber("A,B"))), lookup);
    expect(out.summary).toMatchObject({ currency: "USD (from 1 of 3 invoices' currency)", nonAudInvoices: 1 });
  });

  it("all read, mixed: unchanged text", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1) }, { InvoiceID: G(2), CurrencyCode: "USD" }, { InvoiceID: G(3) }]);
    const out = await batchPaymentDisplay(req(batch(byId(G(1)), byId(G(2)), byId(G(3)))), lookup);
    expect(out.summary).toMatchObject({ currency: "AUD, USD (from the invoices' currency)" });
  });
});

describe("readBatchPayments", () => {
  it("one entry per payment, in request order, with its target, amount and bank account", () => {
    const r = readBatchPayments(batch(byId(G(1)), { CreditNote: { CreditNoteNumber: "CN-1" }, Amount: "x" }));
    expect(r.payments).toEqual([
      { target: { kind: "Invoice", by: "id", ref: G(1) }, amount: 92500, account: { kind: "named", number: ACC } },
      { target: { kind: "CreditNote", by: "number", ref: "CN-1" }, amount: undefined, account: { kind: "none" } },
    ]);
    expect(r.batches).toBe(1);
    expect(r.dates).toEqual(["2026-11-10"]);
  });

  it("each payment's BankAccountNumber, read as Xero reads it (finding S1)", () => {
    const cases: Array<[string, Record<string, unknown>, PaymentAccount]> = [
      ["a string", { BankAccountNumber: "062-000 1" }, { kind: "named", number: "062-000 1" }],
      ["in lower case", { bankaccountnumber: "062-000 2" }, { kind: "named", number: "062-000 2" }],
      ["kept as sent (the writer cleans it)", { BankAccountNumber: " 06‮2 " }, { kind: "named", number: " 06‮2 " }],
      ["absent", {}, { kind: "none" }],
      ["visibly blank", { BankAccountNumber: " ​\t" }, { kind: "none" }],
      ["empty", { BankAccountNumber: "" }, { kind: "none" }],
      ["a number", { BankAccountNumber: 62000123 }, { kind: "unreadable" }],
      ["null", { BankAccountNumber: null }, { kind: "unreadable" }],
      ["an object", { BankAccountNumber: { n: "1" } }, { kind: "unreadable" }],
      ["a list", { BankAccountNumber: ["1"] }, { kind: "unreadable" }],
      ["spelt twice", { BankAccountNumber: "1", BANKACCOUNTNUMBER: "2" }, { kind: "unreadable" }],
      ["only a non-ASCII lookalike (Kelvin sign)", { ["Ban\u212AAccountNumber"]: "2" }, { kind: "unreadable" }],
    ];
    for (const [name, fields, want] of cases) {
      const r = readBatchPayments(batch({ Invoice: { InvoiceID: G(1) }, ...fields, Amount: 1 }));
      expect(r.payments[0]!.account, name).toEqual(want);
    }
    const twice = readBatchPayments(batch({ BankAccountNumber: "1", BANKACCOUNTNUMBER: "2", Amount: 1 }));
    expect(twice.ambiguous).toContain("BankAccountNumber");
    // a payment that is not an object names nothing readable
    expect(readBatchPayments(batch("x")).payments[0]!.account).toEqual({ kind: "unreadable" });
  });
});

describe("batchPaymentDisplay: each row names the account Xero pays (finding S1)", () => {
  it("3 real bills and a 4th to another account: every account is on its own row, none behind a (+N)", async () => {
    const lookup = storeLookup([1, 2, 3, 4].map((n) => ({ InvoiceID: G(n), Name: `Supplier ${n}` })));
    const accounts = ["062-000 11111111", "062-000 22222222", "062-000 33333333", "999-999 66666666"];
    const out = await batchPaymentDisplay(req(batch(...accounts.map((a, i) => byId(G(i + 1), 10, a)))), lookup);
    expect(out.items).toEqual(accounts.map((a, i) => `Invoice id "${G(i + 1)}" · payee "Supplier ${i + 1}" · account "${a}" · 10 AUD`));
  });

  it("a long first account cannot push the others out: it is 'account too long', and the rest are shown whole", async () => {
    const lookup = storeLookup([1, 2].map((n) => ({ InvoiceID: G(n), Name: `Supplier ${n}` })));
    const out = await batchPaymentDisplay(req(batch(byId(G(1), 10, "1".repeat(200)), byId(G(2), 10, "999-999 66666666"))), lookup);
    expect(out.items).toEqual([
      `Invoice id "${G(1)}" · payee "Supplier 1" · account too long · 10 AUD`,
      `Invoice id "${G(2)}" · payee "Supplier 2" · account "999-999 66666666" · 10 AUD`,
    ]);
  });

  it("hostile accounts stay inside their quotes or become a constant; every item passes toContractDisplay uncut", async () => {
    const store = HOSTILE.map((_, i) => ({ InvoiceID: G(i + 1), Name: `Supplier ${i}` })).slice(0, 25);
    const lookup = storeLookup(store);
    const out = await batchPaymentDisplay(req(batch(...HOSTILE.slice(0, 25).map((a, i) => byId(G(i + 1), 1, a)))), lookup);
    for (const item of out.items!) {
      const p = parseItem(item);
      expect(p, item).not.toBeNull();
      expect(p!.payee).not.toBeNull();
    }
    const d = toContractDisplay({ operationId: "op", headline: "h", method: "PUT", path: "/p", facts: {}, items: out.items! });
    expect(d.items).toEqual(out.items);
  });
});

describe("battery: displayUpstream entries can reach an approval", () => {
  it("displayUpstreamProblems(xeroProvider) is empty", () => {
    expect(displayUpstreamProblems(xeroProvider)).toEqual([]);
  });
});

describe("vectors pin", () => {
  it("the vector file is the papers-please one, byte for byte", () => {
    // Pinned last (plan §3 C2 step 2); see VECTORS_SHA256 below.
    expect(createHash("sha256").update(raw).digest("hex")).toBe(VECTORS_SHA256);
  });
});

/**
 * sha256 of papers-please `packages/approval/test/fixtures/xero-payment-item-vectors.json`
 * (owned by card P-D, pinned there too). A grammar change changes that file;
 * copy it here byte for byte and update both pins.
 */
const VECTORS_SHA256 = "fd16811f3259a9d7d968b9834da1b4eb9f34c86f3679a274f4f54ae06f02b088";
