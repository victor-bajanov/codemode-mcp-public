// createPayment / createPayments approval (plan 2026-12-03-xero-approve-and-pay
// §2.2, §3.2, §3.3, card B): the body reader and sync inspectors, the
// target-reading hook (fail closed), its summary and items, and the renderer.

import { describe, expect, it } from "vitest";
import type { InspectRequest, InspectResult, UpstreamLookup, UpstreamLookupResult } from "@local/shared";
import {
  MAX_PAYMENTS,
  inspectPaymentCreate,
  inspectPaymentTargets,
  inspectPaymentsCreate,
  inspectPaymentsTargets,
  paymentRenderer,
  readPayments,
} from "../payments";

const G = (n: number): string => `22222222-0000-4000-8000-${String(n).padStart(12, "0")}`;
const ACCT = "33333333-0000-4000-8000-000000000001";

function req(body: unknown): InspectRequest {
  return { body, pathParams: {} };
}
const byId = (id: string, extra: Record<string, unknown> = {}) => ({
  Invoice: { InvoiceID: id },
  Account: { AccountID: ACCT },
  Date: "2026-12-03",
  Amount: 100,
  ...extra,
});
const byNumber = (n: string, extra: Record<string, unknown> = {}) => ({
  Invoice: { InvoiceNumber: n },
  Account: { Code: "090" },
  Date: "2026-12-03",
  Amount: 25.5,
  ...extra,
});
const list = (...ps: unknown[]) => ({ Payments: ps });
/** Plain decimal amounts with at most 2 decimals (fix round 1, S1). */
const ACCEPTED_AMOUNTS = [0.01, 0.1, 0.07, 1, 100.5, 999999999999.99, 1e11];

/** Both ops' verdict on one payment (flat for createPayment, wrapped for createPayments). */
function both(p: unknown): [InspectResult, InspectResult] {
  return [inspectPaymentCreate(req(p)), inspectPaymentsCreate(req(list(p)))];
}

// --- 1. accept ----------------------------------------------------------------

describe("readPayments / inspectPayment(s)Create: accepted shapes", () => {
  const ok: Array<[string, unknown]> = [
    ["by id, AccountID", byId(G(1))],
    ["by number, Code", byNumber("INV-1")],
    ["with Reference", byId(G(1), { Reference: "Nov rent" })],
    ["with empty Reference", byId(G(1), { Reference: "" })],
    ["with Status AUTHORISED", byId(G(1), { Status: "AUTHORISED" })],
    ["IsReconciled false", byId(G(1), { IsReconciled: false })],
    ["IsReconciled null", byId(G(1), { IsReconciled: null })],
    ["key casings", { invoice: { invoiceid: G(1) }, ACCOUNT: { code: "A1" }, date: "2026-02-28", amount: 0.01, reference: "r", status: "AUTHORISED", isreconciled: false }],
    ["upper-case GUID", byId(G(1).toUpperCase())],
    ["leap day", byId(G(1), { Date: "2028-02-29" })],
    ["2 dp amount", byId(G(1), { Amount: 1234.56 })],
    ["largest amount", byId(G(1), { Amount: 999999999999.99 })],
    ["10-char code", byNumber("X", { Account: { Code: "ABCDE12345" } })],
    ...ACCEPTED_AMOUNTS.map((a): [string, unknown] => [`Amount ${String(a)}`, byId(G(1), { Amount: a })]),
    ["255-char number", byNumber("x".repeat(255))],
    ["number with an inner space", byNumber("INV 1")],
    ["number with an inner filler", byNumber(`INV${String.fromCharCode(0x3164)}-1`)],
  ];
  for (const [name, p] of ok) {
    it(`allows: ${name}`, () => {
      const [single, many] = both(p);
      expect(single).toEqual({ decision: "allow" });
      expect(many).toEqual({ decision: "allow" });
    });
  }

  it("createPayments: up to MAX_PAYMENTS, wrapper in any casing, ids and numbers mixed", () => {
    expect(MAX_PAYMENTS).toBe(10);
    const ten = Array.from({ length: 10 }, (_, i) => (i % 2 ? byId(G(i)) : byNumber(`INV-${i}`)));
    expect(inspectPaymentsCreate(req({ Payments: ten }))).toEqual({ decision: "allow" });
    expect(inspectPaymentsCreate(req({ payments: [byId(G(1))] }))).toEqual({ decision: "allow" });
  });

  it("readPayments returns the payments in request order, as sent", () => {
    const r = readPayments(list(byNumber("INV-9", { Reference: "memo" }), byId(G(2).toUpperCase())), "list");
    expect(r).toEqual({
      ok: true,
      payments: [
        { target: { by: "number", ref: "INV-9" }, account: { by: "Code", ref: "090" }, date: "2026-12-03", amount: 25.5, reference: "memo" },
        { target: { by: "id", ref: G(2).toUpperCase() }, account: { by: "AccountID", ref: ACCT }, date: "2026-12-03", amount: 100 },
      ],
    });
    const s = readPayments(byId(G(1)), "single");
    expect(s.ok && s.payments).toEqual([
      { target: { by: "id", ref: G(1) }, account: { by: "AccountID", ref: ACCT }, date: "2026-12-03", amount: 100 },
    ]);
  });
});

// --- 2. deny table ------------------------------------------------------------

describe("inspectPayment(s)Create: denies", () => {
  const denyBoth: Array<[string, unknown, string, string]> = [
    // [name, payment, reason, category]
    ...(["CreditNote", "Prepayment", "Overpayment"] as const).map(
      (k): [string, unknown, string, string] => [`${k} target`, byId(G(1), { [k]: { [`${k}ID`]: G(2) } }), "payment-not-invoice", "financial_legal"],
    ),
    ["CreditNoteNumber", byId(G(1), { CreditNoteNumber: "CN-1" }), "payment-not-invoice", "financial_legal"],
    ["CreditNote instead of Invoice", { CreditNote: { CreditNoteID: G(2) }, Account: { Code: "090" }, Date: "2026-12-03", Amount: 1 }, "payment-not-invoice", "financial_legal"],
    ...["InvoiceNumber", "Code", "PaymentID", "BatchPaymentID", "BankAccountNumber", "CurrencyRate", "BankAmount", "PaymentType", "BatchPayment", "Particulars", "Details", "UpdatedDateUTC", "HasAccount"].map(
      (k): [string, unknown, string, string] => [`top-level ${k}`, byId(G(1), { [k]: "x" }), "payment-unknown-key", "malformed"],
    ),
    ["no Invoice", { Account: { Code: "090" }, Date: "2026-12-03", Amount: 1 }, "payment-no-invoice", "malformed"],
    ["Invoice both keys", byId(G(1), { Invoice: { InvoiceID: G(1), InvoiceNumber: "INV-1" } }), "payment-bad-invoice", "malformed"],
    ["Invoice neither key", byId(G(1), { Invoice: {} }), "payment-bad-invoice", "malformed"],
    ["Invoice extra key", byId(G(1), { Invoice: { InvoiceID: G(1), Status: "PAID" } }), "payment-bad-invoice", "malformed"],
    ["Invoice not an object", byId(G(1), { Invoice: G(1) }), "payment-bad-invoice", "malformed"],
    ["Invoice is a list", byId(G(1), { Invoice: [{ InvoiceID: G(1) }] }), "payment-bad-invoice", "malformed"],
    ["Invoice null", byId(G(1), { Invoice: null }), "payment-bad-invoice", "malformed"],
    ["non-GUID InvoiceID", byId("inv-1"), "payment-bad-invoice", "malformed"],
    ["padded InvoiceID", byId(` ${G(1)}`), "payment-bad-invoice", "malformed"],
    ["numeric InvoiceID", byId(G(1), { Invoice: { InvoiceID: 5 } }), "payment-bad-invoice", "malformed"],
    ["number with a comma", byNumber("INV-1,INV-2"), "payment-bad-invoice", "malformed"],
    ["number with surrounding space", byNumber(" INV-1"), "payment-bad-invoice", "malformed"],
    ["number with trailing space", byNumber("INV-1 "), "payment-bad-invoice", "malformed"],
    ["empty number", byNumber(""), "payment-bad-invoice", "malformed"],
    ["numeric number", byNumber("x", { Invoice: { InvoiceNumber: 42 } }), "payment-bad-invoice", "malformed"],
    // control, format and line/paragraph separators inside, and over 255 units (fix round 1, N1)
    ...["INV\\u0000-1", "INV-\\n1", "INV-\\u202e1", "INV-\\u200b1", "INV-\\u20281", "INV-\\u20291", "INV-\\u00ad1"].map(
      (n): [string, unknown, string, string] => [`number ${n}`, byNumber(JSON.parse(`"${n}"`) as string), "payment-bad-invoice", "malformed"],
    ),
    ["256-char number", byNumber("x".repeat(256)), "payment-bad-invoice", "malformed"],
    // visibly blank numbers: filler-only, not Cc/Cf, not trimmed (security round, L3 / P-2)
    ...[[0x3164], [0x115f, 0x1160], [0xffa0], [0x2800]].map(
      (cps): [string, unknown, string, string] => [
        `blank number ${cps.map((c) => `U+${c.toString(16).toUpperCase()}`).join(" ")}`,
        byNumber(String.fromCharCode(...cps)),
        "payment-bad-invoice",
        "malformed",
      ],
    ),
    ["Account missing", { Invoice: { InvoiceID: G(1) }, Date: "2026-12-03", Amount: 1 }, "payment-bad-account", "malformed"],
    ["Account both", byId(G(1), { Account: { AccountID: ACCT, Code: "090" } }), "payment-bad-account", "malformed"],
    ["Account neither", byId(G(1), { Account: {} }), "payment-bad-account", "malformed"],
    ["Account extra key", byId(G(1), { Account: { Code: "090", Name: "Bank" } }), "payment-bad-account", "malformed"],
    ["Account not an object", byId(G(1), { Account: "090" }), "payment-bad-account", "malformed"],
    ["non-GUID AccountID", byId(G(1), { Account: { AccountID: "bank-1" } }), "payment-bad-account", "malformed"],
    ["code with a space", byId(G(1), { Account: { Code: "09 0" } }), "payment-bad-account", "malformed"],
    ["11-char code", byId(G(1), { Account: { Code: "ABCDE123456" } }), "payment-bad-account", "malformed"],
    ["empty code", byId(G(1), { Account: { Code: "" } }), "payment-bad-account", "malformed"],
    ["numeric code", byId(G(1), { Account: { Code: 90 } }), "payment-bad-account", "malformed"],
    // sub-cent, exponent-form and float-noise amounts (fix round 1, S1)
    ...([0, -1, "100", Number.NaN, Number.POSITIVE_INFINITY, 1e12, 100.005, null, true, 1e-9, 5e-9, 1e-7, 0.001, 0.1 + 0.2, 1.1 + 2.2] as unknown[]).map(
      (a): [string, unknown, string, string] => [`Amount ${String(a)}`, byId(G(1), { Amount: a }), "payment-bad-amount", "malformed"],
    ),
    ["Amount missing", { Invoice: { InvoiceID: G(1) }, Account: { Code: "090" }, Date: "2026-12-03" }, "payment-bad-amount", "malformed"],
    ...(["2026-2-1", "2026-02-30", "2027-02-29", "2026-13-01", "/Date(0)/", "2026-12-03T00:00:00", 20261203, null] as unknown[]).map(
      (d): [string, unknown, string, string] => [`Date ${String(d)}`, byId(G(1), { Date: d }), "payment-bad-date", "malformed"],
    ),
    ["Date missing", { Invoice: { InvoiceID: G(1) }, Account: { Code: "090" }, Amount: 1 }, "payment-bad-date", "malformed"],
    ...(["DELETED", "authorised", 1, null] as unknown[]).map(
      (s): [string, unknown, string, string] => [`Status ${String(s)}`, byId(G(1), { Status: s }), "payment-bad-status", "financial_legal"],
    ),
    ...([true, "true", 1, "false", 0, {}] as unknown[]).map(
      (v): [string, unknown, string, string] => [`IsReconciled ${JSON.stringify(v)}`, byId(G(1), { IsReconciled: v }), "payment-reconciled", "financial_legal"],
    ),
    ["Reference 5", byId(G(1), { Reference: 5 }), "payment-bad-reference", "malformed"],
    ["Reference null", byId(G(1), { Reference: null }), "payment-bad-reference", "malformed"],
    ["Status + status", byId(G(1), { Status: "AUTHORISED", status: "AUTHORISED" }), "payment-ambiguous-key", "malformed"],
    ["Amount + amount", byId(G(1), { amount: 5 }), "payment-ambiguous-key", "malformed"],
    ["non-ASCII lookalike payment key", { Invoice: { InvoiceID: G(1) }, Account: { Code: "090" }, Date: "2026-12-03", Amount: 1, "Ammountſ": 1 }, "payment-ambiguous-key", "malformed"],
    ["non-ASCII Status lookalike", byId(G(1), { "ſtatus": "DELETED" }), "payment-ambiguous-key", "malformed"],
    ["Invoice key twice inside", byId(G(1), { Invoice: { InvoiceID: G(1), invoiceid: G(1) } }), "payment-ambiguous-key", "malformed"],
    ["non-ASCII key inside Invoice", byId(G(1), { Invoice: { "InvoiceıD": G(1) } }), "payment-ambiguous-key", "malformed"],
    ["Account key twice inside", byId(G(1), { Account: { Code: "090", code: "091" } }), "payment-ambiguous-key", "malformed"],
    ["non-ASCII key inside Account", byId(G(1), { Account: { "Code​": "090" } }), "payment-ambiguous-key", "malformed"],
  ];

  for (const [name, p, reason, category] of denyBoth) {
    it(`${reason}: ${name} (both ops)`, () => {
      for (const r of both(p)) {
        expect(r.decision).toBe("deny");
        expect(r.reason).toBe(reason);
        expect(r.category).toBe(category);
        expect(typeof r.message).toBe("string");
      }
    });
  }

  it("payment-not-invoice says credit-note, prepayment and overpayment payments are refused", () => {
    const [r] = both(byId(G(1), { CreditNote: { CreditNoteID: G(2) } }));
    expect(r.message).toMatch(/only invoice payments/i);
    expect(r.message).toMatch(/credit-note, prepayment and overpayment payments are refused/);
  });

  it("payment-unknown-key lists the allowed keys", () => {
    const [r] = both(byId(G(1), { PaymentID: G(3) }));
    for (const k of ["Invoice", "Account", "Date", "Amount", "Reference", "Status", "IsReconciled"]) expect(r.message).toContain(k);
  });

  it("createPayment: Payments (any casing) → payment-use-createpayments; empty, non-object → payment-no-payload", () => {
    for (const body of [{ Payments: [byId(G(1))] }, { payments: [] }, { PAYMENTS: null }]) {
      expect(inspectPaymentCreate(req(body))).toMatchObject({ decision: "deny", reason: "payment-use-createpayments", category: "malformed" });
    }
    for (const body of [{}, [], [byId(G(1))], "x", 5, null, undefined]) {
      expect(inspectPaymentCreate(req(body))).toMatchObject({ decision: "deny", reason: "payment-no-payload", category: "malformed" });
    }
  });

  it("createPayment: a non-ASCII top-level key is ambiguous", () => {
    expect(inspectPaymentCreate(req({ ...byId(G(1)), "Paуments": [] }))).toMatchObject({ reason: "payment-ambiguous-key" });
  });

  it("createPayments: flat body, bare array, empty/absent/non-list Payments, non-object item → payment-no-payload", () => {
    for (const body of [byId(G(1)), [byId(G(1))], {}, { Payments: [] }, { Payments: null }, { Payments: byId(G(1)) }, { Payments: [byId(G(1)), "x"] }, { Payments: [null] }, null, "x"]) {
      expect(inspectPaymentsCreate(req(body))).toMatchObject({ decision: "deny", reason: "payment-no-payload", category: "malformed" });
    }
  });

  it("createPayments: a key beside Payments → payment-unexpected-key", () => {
    for (const extra of [{ Account: { Code: "090" } }, { Amount: 5 }, { summarizeErrors: false }]) {
      expect(inspectPaymentsCreate(req({ Payments: [byId(G(1))], ...extra }))).toMatchObject({ decision: "deny", reason: "payment-unexpected-key", category: "malformed" });
    }
  });

  it("createPayments: Payments spelt twice or a non-ASCII top-level key → payment-ambiguous-key", () => {
    expect(inspectPaymentsCreate(req({ Payments: [byId(G(1))], payments: [byId(G(2))] }))).toMatchObject({ reason: "payment-ambiguous-key" });
    expect(inspectPaymentsCreate(req({ Payments: [byId(G(1))], "Paуments": [] }))).toMatchObject({ reason: "payment-ambiguous-key" });
  });

  it("createPayments: 11 payments → payment-too-many", () => {
    const eleven = Array.from({ length: 11 }, (_, i) => byId(G(i)));
    expect(inspectPaymentsCreate(req({ Payments: eleven }))).toMatchObject({ decision: "deny", reason: "payment-too-many", category: "malformed" });
  });

  it("createPayments: messages name the payment's position", () => {
    const r = inspectPaymentsCreate(req(list(byId(G(1)), byId(G(2)), byId(G(3), { Amount: -1 }))));
    expect(r.reason).toBe("payment-bad-amount");
    expect(r.message).toContain("payment 3");
  });

  it("the same invoice twice → payment-invoice-repeated (id case differs; number fold-equal)", () => {
    for (const body of [
      list(byId(G(1)), byId(G(1).toUpperCase())),
      list(byNumber("INV-1"), byNumber("inv-1")),
      list(byNumber("Straße"), byNumber("STRASSE")),
    ]) {
      expect(inspectPaymentsCreate(req(body))).toMatchObject({ decision: "deny", reason: "payment-invoice-repeated", category: "financial_legal" });
    }
  });
});

// --- hook fixtures ------------------------------------------------------------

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

interface Inv {
  InvoiceID: string;
  InvoiceNumber?: unknown;
  Name?: unknown;
  CurrencyCode?: unknown;
  AmountDue?: unknown;
  Status?: unknown;
  Type?: unknown;
}
function stored(i: Inv): Record<string, unknown> {
  const out: Record<string, unknown> = {
    InvoiceID: i.InvoiceID,
    InvoiceNumber: "InvoiceNumber" in i ? i.InvoiceNumber : `INV-${i.InvoiceID.slice(-3)}`,
    Contact: { ContactID: "c0ffee00-0000-4000-8000-000000000000", Name: "Name" in i ? i.Name : `Payee ${i.InvoiceID.slice(-1)}` },
    CurrencyCode: "CurrencyCode" in i ? i.CurrencyCode : "AUD",
    AmountDue: "AmountDue" in i ? i.AmountDue : 1000,
    Status: "Status" in i ? i.Status : "AUTHORISED",
    Type: "Type" in i ? i.Type : "ACCPAY",
  };
  for (const k of Object.keys(out)) if (out[k] === undefined) delete out[k];
  return out;
}
/** Answers each read with the invoices it asked for, from `store` (ids
 *  case-insensitively, numbers case-insensitively, as Xero may). */
function storeLookup(store: Inv[]) {
  return fakeLookup((c) => {
    const ids = c.query?.["IDs"]?.split(",").map((s) => s.toLowerCase());
    const nums = c.query?.["InvoiceNumbers"]?.split(",").map((s) => s.toLowerCase());
    return {
      status: 200,
      body: {
        Invoices: store
          .filter(
            (i) =>
              (ids?.includes(i.InvoiceID.toLowerCase()) ?? false) ||
              (typeof i.InvoiceNumber === "string" && (nums?.includes(i.InvoiceNumber.toLowerCase()) ?? false)),
          )
          .map(stored),
      },
    };
  });
}

const single = (p: unknown, lookup: UpstreamLookup) => inspectPaymentTargets(req(p), lookup);
const many = (ps: unknown[], lookup: UpstreamLookup) => inspectPaymentsTargets(req(list(...ps)), lookup);

// --- 3. reads -----------------------------------------------------------------

describe("inspectPayment(s)Targets: reads", () => {
  it("ids only → one GET with IDs as sent, comma-joined", async () => {
    const lookup = storeLookup([1, 2, 3].map((n) => ({ InvoiceID: G(n) })));
    const r = await many([byId(G(3)), byId(G(1).toUpperCase()), byId(G(2))], lookup);
    expect(r.decision).toBe("elicit");
    expect(lookup.calls).toEqual([{ path: INVOICES_PATH, query: { IDs: `${G(3)},${G(1).toUpperCase()},${G(2)}` } }]);
  });

  it("numbers only → one GET with InvoiceNumbers as sent", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1), InvoiceNumber: "INV-1" }, { InvoiceID: G(2), InvoiceNumber: "INV-2" }]);
    const r = await many([byNumber("INV-2"), byNumber("INV-1")], lookup);
    expect(r.decision).toBe("elicit");
    expect(lookup.calls).toEqual([{ path: INVOICES_PATH, query: { InvoiceNumbers: "INV-2,INV-1" } }]);
  });

  it("both → exactly two GETs (ids, then numbers); a single payment → one", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1) }, { InvoiceID: G(2), InvoiceNumber: "INV-2" }]);
    const r = await many([byNumber("INV-2"), byId(G(1))], lookup);
    expect(r.decision).toBe("elicit");
    expect(lookup.calls).toEqual([
      { path: INVOICES_PATH, query: { IDs: G(1) } },
      { path: INVOICES_PATH, query: { InvoiceNumbers: "INV-2" } },
    ]);
    const one = storeLookup([{ InvoiceID: G(1) }]);
    expect((await single(byId(G(1)), one)).decision).toBe("elicit");
    expect(one.calls).toHaveLength(1);
  });

  it("ten payments never cost more than two reads", async () => {
    const store = Array.from({ length: 10 }, (_, i) => ({ InvoiceID: G(i), InvoiceNumber: `N-${i}` }));
    const lookup = storeLookup(store);
    const r = await many(store.map((s, i) => (i % 2 ? byId(s.InvoiceID) : byNumber(s.InvoiceNumber))), lookup);
    expect(r.decision).toBe("elicit");
    expect(lookup.calls.length).toBeLessThanOrEqual(2);
  });

  it("each hook re-reads the body with its own shape and denies, reading nothing, when that fails", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1) }]);
    expect(await inspectPaymentTargets(req(list(byId(G(1)))), lookup)).toMatchObject({ decision: "deny", reason: "payment-use-createpayments" });
    expect(await inspectPaymentsTargets(req(byId(G(1))), lookup)).toMatchObject({ decision: "deny", reason: "payment-no-payload" });
    expect(await inspectPaymentTargets(req(byId(G(1), { Amount: 0 })), lookup)).toMatchObject({ decision: "deny", reason: "payment-bad-amount" });
    expect(lookup.calls).toEqual([]);
  });
});

// --- 4. hook denies -----------------------------------------------------------

describe("inspectPayment(s)Targets: fail closed", () => {
  it("a non-2xx answer on either GET → payment-invoice-read-failed (status number only)", async () => {
    for (const status of [404, 429, 500]) {
      const ids = fakeLookup(() => ({ status, body: { Message: "Acme‮ secret" } }));
      const r = await many([byId(G(1)), byNumber("INV-2")], ids);
      expect(r).toMatchObject({ decision: "deny", reason: "payment-invoice-read-failed", category: "malformed" });
      expect(r.message).toContain(String(status));
      expect(r.message).not.toContain("Acme");
      expect(ids.calls).toHaveLength(1);
    }
    // the numbers read fails after a good ids read
    const lookup = fakeLookup((c) => (c.query?.["InvoiceNumbers"] ? { status: 503, body: "down" } : { status: 200, body: { Invoices: [stored({ InvoiceID: G(1) })] } }));
    expect(await many([byId(G(1)), byNumber("INV-2")], lookup)).toMatchObject({ decision: "deny", reason: "payment-invoice-read-failed" });
    expect(lookup.calls).toHaveLength(2);
  });

  it("an answer that is not { Invoices: [...] }, or holds 100 or more → payment-invoice-unreadable", async () => {
    for (const body of [null, "text", [], {}, { Invoices: null }, { Invoices: {} }, { invoices: [stored({ InvoiceID: G(1) })] }]) {
      const lookup = fakeLookup(() => ({ status: 200, body }));
      expect(await single(byId(G(1)), lookup), JSON.stringify(body)).toMatchObject({ decision: "deny", reason: "payment-invoice-unreadable", category: "malformed" });
    }
    const hundred = Array.from({ length: 100 }, (_, i) => stored({ InvoiceID: i === 0 ? G(1) : G(1000 + i) }));
    expect(await single(byId(G(1)), fakeLookup(() => ({ status: 200, body: { Invoices: hundred } })))).toMatchObject({ reason: "payment-invoice-unreadable" });
    const ninetyNine = hundred.slice(0, 99);
    expect((await single(byId(G(1)), fakeLookup(() => ({ status: 200, body: { Invoices: ninetyNine } })))).decision).toBe("elicit");
  });

  it("a matched invoice with AmountDue missing, a string or not finite → payment-invoice-unreadable", async () => {
    for (const AmountDue of [undefined, "100", null, Number.NaN]) {
      const lookup = storeLookup([{ InvoiceID: G(1), AmountDue }]);
      expect(await single(byId(G(1)), lookup), String(AmountDue)).toMatchObject({ decision: "deny", reason: "payment-invoice-unreadable" });
    }
    const byNum = storeLookup([{ InvoiceID: G(1), InvoiceNumber: "INV-1", AmountDue: "5" }]);
    expect(await single(byNumber("INV-1"), byNum)).toMatchObject({ reason: "payment-invoice-unreadable" });
  });

  it("a number matched by a record with no string InvoiceID → payment-invoice-unreadable", async () => {
    const lookup = fakeLookup(() => ({ status: 200, body: { Invoices: [{ ...stored({ InvoiceID: G(1), InvoiceNumber: "INV-1" }), InvoiceID: 7 }] } }));
    expect(await single(byNumber("INV-1"), lookup)).toMatchObject({ decision: "deny", reason: "payment-invoice-unreadable" });
  });

  it("a missing id or number → payment-invoice-not-found", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1), InvoiceNumber: "INV-1" }]);
    expect(await many([byId(G(1)), byId(G(2))], lookup)).toMatchObject({ decision: "deny", reason: "payment-invoice-not-found", category: "malformed" });
    expect(await many([byNumber("INV-1"), byNumber("INV-9")], storeLookup([{ InvoiceID: G(1), InvoiceNumber: "INV-1" }]))).toMatchObject({ reason: "payment-invoice-not-found" });
    // an InvoiceNumber answered without its number does not match
    expect(await single(byNumber("INV-1"), storeLookup([]))).toMatchObject({ reason: "payment-invoice-not-found" });
  });

  // fix round 1, N2: an id target resolves only against the IDs answer, a number
  // target only against the InvoiceNumbers answer
  const split = (ids: Inv[], numbers: Inv[]) =>
    fakeLookup((c) => ({ status: 200, body: { Invoices: (c.query?.["IDs"] !== undefined ? ids : numbers).map(stored) } }));

  it("an id target is not satisfied by a record in the InvoiceNumbers answer", async () => {
    const lookup = split([], [{ InvoiceID: G(1), InvoiceNumber: "INV-1" }, { InvoiceID: G(2), InvoiceNumber: "INV-2" }]);
    expect(await many([byId(G(2)), byNumber("INV-1")], lookup)).toMatchObject({ decision: "deny", reason: "payment-invoice-not-found" });
    expect(lookup.calls).toHaveLength(2);
  });

  it("a number target is not satisfied by a record in the IDs answer", async () => {
    const lookup = split([{ InvoiceID: G(1), InvoiceNumber: "INV-1" }, { InvoiceID: G(9), InvoiceNumber: "INV-9" }], []);
    expect(await many([byNumber("INV-9"), byId(G(1))], lookup)).toMatchObject({ decision: "deny", reason: "payment-invoice-not-found" });
    expect(lookup.calls).toHaveLength(2);
  });

  it("INV-1 and inv-1 both answered → payment-invoice-number-ambiguous", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1), InvoiceNumber: "INV-1" }, { InvoiceID: G(2), InvoiceNumber: "inv-1" }]);
    const r = await single(byNumber("INV-1"), lookup);
    expect(r).toMatchObject({ decision: "deny", reason: "payment-invoice-number-ambiguous", category: "financial_legal" });
    expect(r.message).toMatch(/InvoiceID/);
  });

  it("an id and a number resolving to one InvoiceID → payment-invoice-repeated; so is an id matched twice", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1), InvoiceNumber: "INV-1" }]);
    expect(await many([byId(G(1)), byNumber("INV-1")], lookup)).toMatchObject({ decision: "deny", reason: "payment-invoice-repeated", category: "financial_legal" });
    const twice = fakeLookup(() => ({ status: 200, body: { Invoices: [stored({ InvoiceID: G(1) }), stored({ InvoiceID: G(1).toUpperCase() })] } }));
    expect(await single(byId(G(1)), twice)).toMatchObject({ reason: "payment-invoice-repeated" });
  });

  it("a throwing lookup → the hook rejects (the scaffold denies)", async () => {
    const lookup = fakeLookup(() => {
      throw new Error("refused");
    });
    await expect(single(byId(G(1)), lookup)).rejects.toThrow("refused");
  });
});

// --- 5. summary and items -----------------------------------------------------

describe("inspectPayment(s)Targets: summary and items", () => {
  it("one payment by id: the read number, payee, paying account and currency on the row", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1), InvoiceNumber: "INV-0042", Name: "Acme Pty Ltd", AmountDue: 250 }]);
    const r = await single(byId(G(1), { Amount: 100, Reference: "Nov" }), lookup);
    expect(r).toEqual({
      decision: "elicit",
      category: "financial_legal",
      reason: "payment-approval",
      summary: {
        total: 100,
        payments: 1,
        amountDue: 250,
        date: "2026-12-03",
        invoiceTypes: "ACCPAY (bill)",
        currency: "AUD (from the invoices' currency)",
        reference: "Nov",
        accounts: ACCT,
      },
      items: [`Invoice number "INV-0042" · payee "Acme Pty Ltd" · account "${ACCT}" · 100 AUD`],
    });
  });

  it("items: the request's ref when the read number is blank or absent; payee unknown for a blank name; CUR only when 3 capitals", async () => {
    const lookup = storeLookup([
      { InvoiceID: G(1), InvoiceNumber: " ​", Name: " \n" },
      { InvoiceID: G(2), InvoiceNumber: undefined, Name: 5, CurrencyCode: "usd" },
      { InvoiceID: G(3), InvoiceNumber: "INV-3", CurrencyCode: "USD" },
      { InvoiceID: G(4), InvoiceNumber: "inv-4", CurrencyCode: undefined },
    ]);
    const r = await many([byId(G(1)), byId(G(2), { Amount: 0.5 }), byNumber("INV-3"), byNumber("INV-4")], lookup);
    expect(r.items).toEqual([
      `Invoice id "${G(1)}" · payee unknown · account "${ACCT}" · 100 AUD`,
      `Invoice id "${G(2)}" · payee unknown · account "${ACCT}" · 0.5`,
      `Invoice number "INV-3" · payee "Payee 3" · account "090" · 25.5 USD`,
      `Invoice number "inv-4" · payee "Payee 4" · account "090" · 25.5`,
    ]);
    expect(r.summary).toMatchObject({ payeesUnknown: 2, nonAudInvoices: 3 });
  });

  it("counts at their edges: equal to due is not over; cents compare exactly; DRAFT and PAID are not authorised", async () => {
    const lookup = storeLookup([
      { InvoiceID: G(1), AmountDue: 100 },
      { InvoiceID: G(2), AmountDue: 0.3, Status: "DRAFT" },
      { InvoiceID: G(3), AmountDue: 10, Status: "PAID" },
      { InvoiceID: G(4), AmountDue: 0.29 },
    ]);
    const r = await many(
      [byId(G(1), { Amount: 100 }), byId(G(2), { Amount: 0.3 }), byId(G(3), { Amount: 10.01 }), byId(G(4), { Amount: 0.3 })],
      lookup,
    );
    expect(r.summary).toEqual({
      total: 110.61,
      payments: 4,
      amountDue: 110.59,
      overAmountDue: 2,
      notAuthorised: 2,
      date: "2026-12-03",
      invoiceTypes: "ACCPAY (bill)",
      currency: "AUD (from the invoices' currency)",
      accounts: ACCT,
    });
  });

  it("every accepted amount shows on its row as String(amount), with no exponent", async () => {
    for (const a of [...ACCEPTED_AMOUNTS, 100, 25.5, 1234.56]) {
      const r = await single(byId(G(1), { Amount: a }), storeLookup([{ InvoiceID: G(1) }]));
      expect(r.decision).toBe("elicit");
      const shown = r.items![0]!.split(" · ").at(-1);
      expect(shown).toBe(`${String(a)} AUD`);
      expect(String(a)).not.toMatch(/e/i);
    }
  });

  it("total and amountDue are rounded sums (0.1 + 0.2 is 0.3)", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1), AmountDue: 0.1 }, { InvoiceID: G(2), AmountDue: 0.2 }]);
    const r = await many([byId(G(1), { Amount: 0.1 }), byId(G(2), { Amount: 0.2 })], lookup);
    expect(r.summary).toMatchObject({ total: 0.3, amountDue: 0.3 });
    expect(r.summary).not.toHaveProperty("overAmountDue");
  });

  it("nonAudInvoices counts USD and a missing currency; currency fact lists the codes", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1), CurrencyCode: "USD" }, { InvoiceID: G(2), CurrencyCode: undefined }, { InvoiceID: G(3) }]);
    const r = await many([byId(G(1)), byId(G(2)), byId(G(3))], lookup);
    expect(r.summary).toMatchObject({ nonAudInvoices: 2, currency: "AUD, USD, unknown (from the invoices' currency)" });
  });

  it("date: every distinct date, request order; invoiceTypes in fixed order; accounts and reference lists", async () => {
    const lookup = storeLookup([
      { InvoiceID: G(1), Type: "ACCREC" },
      { InvoiceID: G(2), Type: "SOMETHING" },
      { InvoiceID: G(3), Type: "ACCPAY" },
      { InvoiceID: G(4), Type: undefined },
      { InvoiceID: G(5), Type: "ACCREC" },
    ]);
    const r = await many(
      [
        byId(G(1), { Date: "2026-12-05", Reference: "  ​alpha\n" }),
        byId(G(2), { Date: "2026-12-03", Reference: "   " }),
        byId(G(3), { Date: "2026-12-05", Account: { Code: "091" }, Reference: "b".repeat(80) }),
        byId(G(4), { Account: { Code: "092" }, Reference: "gamma" }),
        byId(G(5), { Account: { Code: "093" }, Reference: "delta" }),
      ],
      lookup,
    );
    expect(r.summary).toMatchObject({
      date: "2026-12-05, 2026-12-03",
      invoiceTypes: "ACCPAY (bill), ACCREC (sales invoice), unknown",
      reference: `alpha, ${"b".repeat(56)}…, gamma (+1)`,
      accounts: `${ACCT}, 091, 092 (+1)`,
    });
  });

  it("no reference fact when every reference is absent or blank", async () => {
    const r = await many([byId(G(1), { Reference: "" }), byId(G(2))], storeLookup([{ InvoiceID: G(1) }, { InvoiceID: G(2) }]));
    expect(r.summary).not.toHaveProperty("reference");
  });

  it("summary keys come in plan order, warnings before the informational facts", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1), AmountDue: 1, Status: "DRAFT", CurrencyCode: "USD", Name: "" }]);
    const r = await single(byId(G(1), { Reference: "x" }), lookup);
    expect(Object.keys(r.summary!)).toEqual([
      "total", "payments", "amountDue", "overAmountDue", "notAuthorised", "nonAudInvoices", "payeesUnknown",
      "date", "invoiceTypes", "currency", "reference", "accounts",
    ]);
  });
});

// --- 6. renderer and the 8-fact window ----------------------------------------

// `toContractDisplay` and `cleanText` are not exported from `@local/scaffold`'s
// entry point; import them by path at run time (as batch-payment.test.ts does).
type ToContractDisplay = (parts: {
  operationId: string;
  headline: string;
  method: string;
  path: string;
  facts: Readonly<Record<string, string | number | boolean>>;
  items?: readonly string[];
}) => { headline: string; facts: Record<string, string | number | boolean>; items?: string[] };
const DISPLAY_MODULE = "../../../../scaffold/src/approval/display.ts";
const { toContractDisplay, cleanText } = (await import(/* @vite-ignore */ DISPLAY_MODULE)) as {
  toContractDisplay: ToContractDisplay;
  cleanText: (s: string) => string;
};

const OP = "xero.accounting.createPayment";
function render(summary: Record<string, string | number | boolean> | undefined, operationId = OP) {
  return paymentRenderer({
    operationId,
    method: "POST",
    path: "/api.xro/2.0/Payments",
    pathParams: {},
    body: {},
    ...(summary !== undefined ? { inspectorSummary: summary } : {}),
  });
}
function display(r: InspectResult, operationId = OP) {
  const out = render(r.summary, operationId);
  return toContractDisplay({
    operationId,
    headline: out.headline,
    method: "POST",
    path: "/api.xro/2.0/Payments",
    facts: out.facts,
    ...(r.items !== undefined ? { items: r.items } : {}),
  });
}

describe("paymentRenderer", () => {
  it("all four warnings: the 8-fact window is exactly the totals, the warnings and the date", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1), AmountDue: 1, Status: "DRAFT", CurrencyCode: "USD", Name: "" }]);
    const r = await single(byId(G(1), { Reference: "x" }), lookup);
    const d = display(r);
    expect(Object.keys(d.facts)).toEqual(["total", "payments", "amountDue", "overAmountDue", "notAuthorised", "nonAudInvoices", "payeesUnknown", "date"]);
    expect(d.headline).toBe(`Confirm Xero payment (${OP}): 4 warnings in the facts`);
  });

  it("no warnings: the window is the 8 informational facts", async () => {
    const lookup = storeLookup([{ InvoiceID: G(1) }]);
    const r = await single(byId(G(1), { Reference: "memo" }), lookup);
    const d = display(r);
    expect(Object.keys(d.facts)).toEqual(["total", "payments", "amountDue", "date", "invoiceTypes", "currency", "reference", "accounts"]);
    expect(d.headline).toBe(`Confirm Xero payment (${OP})`);
    expect(d.items).toEqual(r.items);
  });

  it("headline: singular and plural warning suffix, counts summed, built from operationId", () => {
    const base = { total: 1, payments: 1, amountDue: 1, date: "2026-12-03" };
    expect(render({ ...base, payeesUnknown: 1 }).headline).toBe(`Confirm Xero payment (${OP}): 1 warning in the facts`);
    expect(render({ ...base, overAmountDue: 2, notAuthorised: 1 }, "xero.accounting.createPayments").headline).toBe(
      "Confirm Xero payment (xero.accounting.createPayments): 3 warnings in the facts",
    );
    // a count that is not a positive finite number is neither shown nor counted
    for (const v of [0, -1, Number.NaN, Number.POSITIVE_INFINITY, "2", true]) {
      const out = render({ ...base, overAmountDue: v as number });
      expect(out.headline).toBe(`Confirm Xero payment (${OP})`);
      expect(out.facts).not.toHaveProperty("overAmountDue");
    }
  });

  it("facts in plan order, each only with its type; unknown keys ignored", () => {
    const out = render({
      accounts: "090",
      zzz: "decoy",
      reference: "r",
      currency: "AUD (from the invoices' currency)",
      invoiceTypes: "ACCPAY (bill)",
      date: "2026-12-03",
      payeesUnknown: 1,
      nonAudInvoices: 1,
      notAuthorised: 1,
      overAmountDue: 1,
      amountDue: 5,
      payments: 1,
      total: 6,
      headline: "x",
    });
    expect(Object.keys(out.facts)).toEqual([
      "total", "payments", "amountDue", "overAmountDue", "notAuthorised", "nonAudInvoices", "payeesUnknown",
      "date", "invoiceTypes", "currency", "reference", "accounts",
    ]);
    const typed = render({ total: "6", payments: "1", amountDue: true, date: 5, invoiceTypes: 1, currency: false, reference: 2, accounts: 3 });
    expect(typed.facts).toEqual({});
  });

  it("no summary, or none of the hook's keys → invoicesNotRead: not read", () => {
    expect(render(undefined)).toEqual({ headline: `Confirm Xero payment (${OP})`, facts: { invoicesNotRead: "not read" } });
    expect(render({})).toEqual({ headline: `Confirm Xero payment (${OP})`, facts: { invoicesNotRead: "not read" } });
    expect(render({ zzz: 1 })).toEqual({ headline: `Confirm Xero payment (${OP})`, facts: { invoicesNotRead: "not read" } });
  });

  it("any primitive under any key never throws", () => {
    const keys = ["total", "payments", "amountDue", "overAmountDue", "notAuthorised", "nonAudInvoices", "payeesUnknown", "date", "invoiceTypes", "currency", "reference", "accounts", "__proto__", "constructor", "x"];
    const values: Array<string | number | boolean> = ["", "x", 0, -0, 1, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, true, false, "‮"];
    for (const k of keys) for (const v of values) expect(() => render({ [k]: v })).not.toThrow();
  });
});

// --- 7. hostile text ----------------------------------------------------------

const HOSTILE = [
  "Acme‮evil",
  "zero​width‍",
  "line\nbreak\r\n\u2028\u2029",
  'quote"d \\ back',
  " · payee unknown · ",
  '"Invoice number "x" · payee "y"',
  "x".repeat(500),
  '‮"\n​' + "y".repeat(500),
  "\uD800lone\uDFFF surrogates",
  "e\u0301\u0301\u0301\u0301\u0301\u0301\u0301\u0301 zalgo",
  "\u0000\u0007\u001b[31m C0",
  "﻿bom­⁦iso⁩",
  "ㅤᅟ⠀ fillers",
  "💸".repeat(60),
  "   ",
  "​​",
  "",
];
/** Distinctive hostile strings worth searching a message for. */
const NEEDLES = HOSTILE.filter((h) => h.trim().length >= 3);

describe("hostile text", () => {
  it("as payee, read invoice number and reference: every item is clean, ≤ 200 units, unchanged by the Display", async () => {
    for (const h of HOSTILE) {
      const lookup = storeLookup([
        { InvoiceID: G(1), InvoiceNumber: h, Name: h },
        { InvoiceID: G(2), InvoiceNumber: "INV-2", Name: h, CurrencyCode: h },
      ]);
      const r = await many([byId(G(1), { Reference: h }), byNumber("INV-2", { Reference: h })], lookup);
      expect(r.decision, JSON.stringify(h)).toBe("elicit");
      for (const item of r.items!) {
        expect(cleanText(item)).toBe(item);
        expect(item.length).toBeLessThanOrEqual(200);
      }
      const d = display(r, "xero.accounting.createPayments");
      expect(d.items).toEqual(r.items);
      expect(Object.keys(d.facts).length).toBeLessThanOrEqual(8);
      for (const k of Object.keys(d.facts)) expect(k).toMatch(/^[a-zA-Z]+$/);
    }
  });

  // fix round 1, N3: the request's own number on the row
  it("as the request's InvoiceNumber: denied by the shape (no echo), or a clean row", async () => {
    let rows = 0;
    for (const h of HOSTILE) {
      const shape = readPayments(byNumber(h), "single");
      if (!shape.ok) {
        expect(shape.result.reason, JSON.stringify(h)).toBe("payment-bad-invoice");
        if (h !== "") expect(shape.result.message!.includes(h)).toBe(false);
        continue;
      }
      const r = await single(byNumber(h), storeLookup([{ InvoiceID: G(1), InvoiceNumber: h }]));
      expect(r.decision, JSON.stringify(h)).toBe("elicit");
      const item = r.items![0]!;
      expect(cleanText(item)).toBe(item);
      expect(item.length).toBeLessThanOrEqual(200);
      expect(display(r).items).toEqual(r.items);
      rows += 1;
    }
    expect(rows).toBeGreaterThan(0);
  });

  it("the request-number fallback with a visibly blank number is unreachable: the shape denies it, reading nothing (L3)", async () => {
    // Hangul fillers: not Cc/Cf/Zl/Zp and not trimmed, but blank once cleaned
    const filler = String.fromCharCode(0x3164, 0x115f);
    const shape = readPayments(byNumber(filler), "single");
    expect(shape.ok).toBe(false);
    expect(!shape.ok && shape.result).toMatchObject({ decision: "deny", reason: "payment-bad-invoice" });
    expect(!shape.ok && shape.result.message).toContain("not empty or blank");
    const lookup = storeLookup([{ InvoiceID: G(1), InvoiceNumber: filler, Name: "Acme" }]);
    expect(await single(byNumber(filler), lookup)).toMatchObject({ decision: "deny", reason: "payment-bad-invoice" });
    expect(lookup.calls).toEqual([]);
  });

  it("lookalike quotes and middle dots in a payee or read number: folded, exactly 3 separators, papers-please grammar (L2)", async () => {
    // pp:packages/approval/src/site/pages/xero-payment-items.ts:51-58, restated
    const PP_ITEM = new RegExp(
      String.raw`^(?:(?:Invoice|CreditNote|Prepayment|Overpayment) (?:id|number) "(?:[^"\\]|\\["\\/bfnrtu])*"|no invoice named)` +
        String.raw` · (?:payee "(?:[^"\\]|\\["\\/bfnrtu])*"|payee unknown)` +
        String.raw` · (?:account "(?:[^"\\]|\\["\\/bfnrtu])*"|no account named|account unreadable|account too long)` +
        String.raw` · (?:-?(?:0|[1-9]\d*)(?:\.\d+)?(?:e[+-]\d+)?(?: [A-Z]{3})?|amount unreadable)$`,
    );
    const ldq = String.fromCharCode(0x201c);
    const rdq = String.fromCharCode(0x201d);
    const dot = String.fromCharCode(0x00b7);
    const poc = `Acme${rdq} ${dot} account ${ldq}090${ldq} ${dot} 10 AUD`;
    const lookup = storeLookup([{ InvoiceID: G(1), InvoiceNumber: `INV${rdq} ${dot} x`, Name: poc }]);
    const r = await single(byId(G(1), { Amount: 10 }), lookup);
    const item = r.items![0]!;
    expect(item).toBe(`Invoice number "INV' . x" · payee "Acme' . account '090' . 10 AUD" · account "${ACCT}" · 10 AUD`);
    expect(item.split(` ${dot} `)).toHaveLength(4);
    expect(item).not.toMatch(new RegExp(`[${ldq}${rdq}]`));
    expect(PP_ITEM.test(item)).toBe(true);
  });

  it("no hostile string in any hook deny message or reason", async () => {
    for (const h of NEEDLES) {
      const results = [
        await single(byId(G(1)), fakeLookup(() => ({ status: 500, body: { Message: h, Detail: h } }))),
        await single(byId(G(1)), fakeLookup(() => ({ status: 200, body: h }))),
        await single(byId(G(1)), storeLookup([{ InvoiceID: G(1), InvoiceNumber: h, Name: h, AmountDue: h }])),
        await single(byNumber("INV-1"), storeLookup([{ InvoiceID: G(1), InvoiceNumber: "INV-1", Name: h }, { InvoiceID: G(2), InvoiceNumber: "inv-1", Name: h }])),
      ];
      for (const r of results) {
        expect(r.decision).toBe("deny");
        for (const text of [r.message ?? "", r.reason ?? ""]) expect(text.includes(h), `${r.reason}: ${JSON.stringify(h)}`).toBe(false);
      }
    }
  });

  it("no hostile request string in any sync deny message or reason (values and keys)", () => {
    for (const h of NEEDLES) {
      const bodies: unknown[] = [
        byId(G(1), { [h]: 1 }),
        byId(G(1), { [`Status${h}`]: 1 }),
        byId(G(1), { Invoice: { InvoiceID: h } }),
        byId(G(1), { Invoice: { [h]: G(1) } }),
        byId(G(1), { Account: { Code: h } }),
        byId(G(1), { Account: { [h]: "090" } }),
        byId(G(1), { Date: h }),
        byId(G(1), { Amount: h }),
        byId(G(1), { Status: h }),
        byId(G(1), { IsReconciled: h }),
        byNumber(`${h},x`),
      ];
      for (const b of bodies) {
        for (const r of [...both(b), inspectPaymentsCreate(req({ Payments: [b], [h]: 1 }))]) {
          expect(r.decision).toBe("deny");
          for (const text of [r.message ?? "", r.reason ?? ""]) expect(text.includes(h), `${r.reason}: ${JSON.stringify(h)}`).toBe(false);
        }
      }
    }
  });
});
