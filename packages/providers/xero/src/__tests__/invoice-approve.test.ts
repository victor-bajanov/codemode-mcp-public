// Invoice approval (plan 2026-12-03-xero-approve-and-pay §2.1, §3.1, card A):
// a status-only `Status: "AUTHORISED"` body on updateInvoice is escalated to an
// approval, the stored invoice is read (must be DRAFT or SUBMITTED) and shown,
// and every other request keeps the draft inspector and hook unchanged.

import { describe, expect, it } from "vitest";
import type { InspectRequest, InspectResult, UpstreamLookup, UpstreamLookupResult } from "@local/shared";
import {
  afterInvoiceAuthorise,
  approveRequest,
  INVOICE_AUTHORISED_CHANGED_WARNING,
  INVOICE_AUTHORISED_STATUS_WARNING,
  INVOICE_AUTHORISED_UNVERIFIED_WARNING,
  inspectInvoiceUpdate,
  inspectStoredInvoiceUpdate,
  invoiceApproveRenderer,
} from "../invoice-approve";
import { inspectInvoiceDraft } from "../inspectors/drafts";
import { inspectStoredInvoice } from "../inspectors/stored-status";
import { checkAndMarkAuthorising, checkAndMarkEditing, resetInvoiceInterlock } from "../invoice-interlock";
import { FINGERPRINT_SHOWN_HEX, invoiceFingerprint } from "../invoice-fingerprint";

// `toContractDisplay` is not exported from `@local/scaffold`'s entry point;
// import it by path at run time (as email-invoice.test.ts does).
type ToContractDisplay = (parts: {
  operationId: string;
  headline: string;
  method: string;
  path: string;
  facts: Readonly<Record<string, string | number | boolean>>;
  items?: readonly string[];
}) => { facts: Record<string, string | number | boolean> };
const DISPLAY_MODULE = "../../../../scaffold/src/approval/display.ts";
const { toContractDisplay } = (await import(/* @vite-ignore */ DISPLAY_MODULE)) as { toContractDisplay: ToContractDisplay };

const ID = "0b2c3d4e-1111-2222-3333-444455556666";
const OTHER_ID = "9a8b7c6d-aaaa-bbbb-cccc-ddddeeeeffff";
const OP = "xero.accounting.updateInvoice";
const READ_PATH = `/api.xro/2.0/Invoices/${encodeURIComponent(ID)}`;

const ELICIT: InspectResult = { decision: "elicit", category: "financial_legal", reason: "invoice-approve" };

// Copied from batch-payment.test.ts (test data; plan §5: no shared test file).
const HOSTILE = [
  "Acme‮evil",
  "zero​width‍",
  "line\nbreak\r\n\u2028\u2029", // U+2028 LINE SEPARATOR, U+2029 PARAGRAPH SEPARATOR
  'quote"d \\ back',
  " · payee unknown · ",
  '"Invoice number "x" · payee "y"',
  "x".repeat(500),
  '‮"\n​' + "y".repeat(500),
  "\uD800lone\uDFFF surrogates",
  "e\u0301\u0301\u0301\u0301\u0301\u0301\u0301\u0301 zalgo", // ASCII e + 8 x U+0301
  "\u0000\u0007\u001b[31m C0",
  "﻿bom­⁦iso⁩",
  "ㅤᅟ⠀ fillers",
  "💸".repeat(60),
  "   ",
  "​​",
  "",
];

function byId(body: unknown, id: string | null = ID): InspectRequest {
  return id === null ? { body } : { body, pathParams: { InvoiceID: id } };
}

function fakeLookup(...answers: UpstreamLookupResult[]): UpstreamLookup & { calls: unknown[][] } {
  const calls: unknown[][] = [];
  return {
    calls,
    async get(...args: unknown[]) {
      calls.push(args);
      const a = answers.shift();
      if (!a) throw new Error("unexpected lookup");
      return a;
    },
  } as UpstreamLookup & { calls: unknown[][] };
}

/** Answers every read with the same result (for the differential tests). */
function constLookup(answer: UpstreamLookupResult): UpstreamLookup & { calls: unknown[][] } {
  const calls: unknown[][] = [];
  return {
    calls,
    async get(...args: unknown[]) {
      calls.push(args);
      return structuredClone(answer);
    },
  } as UpstreamLookup & { calls: unknown[][] };
}

function stored(over: Record<string, unknown> = {}, id = ID): UpstreamLookupResult {
  return {
    status: 200,
    body: {
      Invoices: [
        {
          InvoiceID: id,
          Status: "DRAFT",
          Type: "ACCREC",
          InvoiceNumber: "INV-0042",
          Contact: { ContactID: OTHER_ID, Name: "Acme Pty Ltd" },
          Total: 1234.5,
          CurrencyCode: "AUD",
          DueDateString: "2026-12-31T00:00:00",
          UpdatedDateUTC: "/Date(1796083200000+0000)/",
          ...over,
        },
      ],
    },
  };
}

/** The Display's content item for a stored answer (§10). */
async function fingerprintItem(answer: UpstreamLookupResult): Promise<string> {
  const inv = (answer.body as { Invoices: Array<Record<string, unknown>> }).Invoices[0]!;
  return `content fingerprint ${(await invoiceFingerprint(inv)).slice(0, FINGERPRINT_SHOWN_HEX)}`;
}

// --- 1. accept shape -------------------------------------------------------

describe("approveRequest / inspectInvoiceUpdate: the accept shape elicits", () => {
  const accepted: Array<[string, unknown, string?]> = [
    ["flat", { Status: "AUTHORISED" }],
    ["wrapper", { Invoices: [{ Status: "AUTHORISED" }] }],
    ["wrapper cased invoices", { invoices: [{ Status: "AUTHORISED" }] }],
    ["key cased status", { status: "AUTHORISED" }],
    ["with the path id", { Status: "AUTHORISED", InvoiceID: ID }],
    ["with the path id upper case and padded", { Status: "AUTHORISED", InvoiceID: `  ${ID.toUpperCase()} ` }],
    ["wrapper with id key cased", { Invoices: [{ STATUS: "AUTHORISED", invoiceid: ID }] }],
    ["path id upper case", { Status: "AUTHORISED", InvoiceID: ID }, ID.toUpperCase()],
  ];
  for (const [name, body, pathId] of accepted) {
    it(name, () => {
      const req = byId(body, pathId ?? ID);
      expect(approveRequest(req)).toEqual({ kind: "accept", pathId: pathId ?? ID });
      expect(inspectInvoiceUpdate(req)).toEqual(ELICIT);
    });
  }
});

// --- 2. extra fields -------------------------------------------------------

describe("invoice-approve-extra-fields", () => {
  const extras: Array<[string, unknown]> = [
    ["LineItems", [{ Description: "x", UnitAmount: 1 }]],
    ["Contact", { ContactID: OTHER_ID }],
    ["Reference", "ref"],
    ["DueDate", "2026-12-31"],
    ["Date", "2026-12-01"],
    ["SentToContact", false],
    ["SentToContact", true],
    ["InvoiceNumber", "INV-1"],
    ["Type", "ACCREC"],
    ["Url", "https://example.com"],
    ["CurrencyCode", "USD"],
    ["Total", 10],
    ["lineitems", []],
  ];
  for (const [key, value] of extras) {
    it(`${key}: ${JSON.stringify(value)}`, () => {
      for (const body of [{ Status: "AUTHORISED", [key]: value }, { Invoices: [{ Status: "AUTHORISED", InvoiceID: ID, [key]: value }] }]) {
        const r = inspectInvoiceUpdate(byId(body));
        expect(r.decision).toBe("deny");
        expect(r.category).toBe("irreversible");
        expect(r.reason).toBe("invoice-approve-extra-fields");
        expect(r.message).toContain("separate call");
        expect(r.message).toContain('Status "AUTHORISED"');
        expect(approveRequest(byId(body)).kind).toBe("deny");
      }
    });
  }
});

// --- 3. the other denies ---------------------------------------------------

describe("approval-shape denies", () => {
  const cases: Array<[string, InspectRequest, string, string]> = [
    ["two items, one AUTHORISED", byId({ Invoices: [{ Status: "AUTHORISED" }, { Status: "DRAFT" }] }), "invoice-approve-multiple-items", "malformed"],
    ["two items, second AUTHORISED", byId({ Invoices: [{ Status: "DRAFT" }, { Status: "AUTHORISED" }] }), "invoice-approve-multiple-items", "malformed"],
    ["no pathParams", byId({ Status: "AUTHORISED" }, null), "invoice-approve-bad-id", "malformed"],
    ["empty path id", byId({ Status: "AUTHORISED" }, ""), "invoice-approve-bad-id", "malformed"],
    ["non-GUID path id", byId({ Status: "AUTHORISED" }, "INV-0042"), "invoice-approve-bad-id", "malformed"],
    ["padded path id", byId({ Status: "AUTHORISED" }, ` ${ID}`), "invoice-approve-bad-id", "malformed"],
    ["other body id", byId({ Status: "AUTHORISED", InvoiceID: OTHER_ID }), "invoice-approve-id-mismatch", "malformed"],
    ["numeric body id", byId({ Status: "AUTHORISED", InvoiceID: 42 }), "invoice-approve-id-mismatch", "malformed"],
    ["null body id", byId({ Status: "AUTHORISED", InvoiceID: null }), "invoice-approve-id-mismatch", "malformed"],
    ["lower-case status value", byId({ Status: "authorised" }), "invoice-approve-status-spelling", "malformed"],
    ["mixed-case status value", byId({ Status: "Authorised" }), "invoice-approve-status-spelling", "malformed"],
    ["InvoiceID spelt twice", byId({ Status: "AUTHORISED", InvoiceID: ID, invoiceid: ID }), "invoice-approve-ambiguous-key", "malformed"],
    // U+0131 dotless i folds onto "InvoiceID".
    ["non-ASCII lookalike of InvoiceID", byId({ Status: "AUTHORISED", "ınvoiceID": ID }), "invoice-approve-ambiguous-key", "malformed"],
  ];
  for (const [name, req, reason, category] of cases) {
    it(name, () => {
      const r = inspectInvoiceUpdate(req);
      expect(r).toMatchObject({ decision: "deny", reason, category });
      expect(typeof r.message).toBe("string");
      const a = approveRequest(req);
      expect(a.kind).toBe("deny");
      if (a.kind === "deny") expect(a.result).toEqual(r);
    });
  }

  it("messages are fixed text", () => {
    expect(inspectInvoiceUpdate(byId({ Invoices: [{ Status: "AUTHORISED" }, { Status: "DRAFT" }] })).message).toBe(
      'Authorising takes exactly one invoice: the one in the path. Send one item with only Status "AUTHORISED".',
    );
    expect(inspectInvoiceUpdate(byId({ Status: "AUTHORISED" }, "x")).message).toBe(
      "To authorise an invoice, the path must carry its Xero InvoiceID (a GUID).",
    );
    expect(inspectInvoiceUpdate(byId({ Status: "AUTHORISED", InvoiceID: OTHER_ID })).message).toBe(
      "The body's InvoiceID must match the invoice in the path; send the same id or omit it.",
    );
    expect(inspectInvoiceUpdate(byId({ Status: "Authorised" })).message).toBe(
      'Send Status exactly as "AUTHORISED" to authorise an invoice.',
    );
    expect(inspectInvoiceUpdate(byId({ Status: "AUTHORISED", Reference: "r" })).message).toBe(
      'To approve (authorise) an invoice, send only Status "AUTHORISED", optionally with the same InvoiceID as the path. ' +
        'Any other field is refused beside it: edit the draft in one call (Status "DRAFT" or "SUBMITTED"), then authorise it ' +
        "in a separate call with a status-only body.",
    );
  });

  it("an extra non-ASCII key never puts request text in the message", () => {
    // Folds onto neither Status nor InvoiceID: an extra field (plan erratum E-A2).
    const r = inspectInvoiceUpdate(byId({ Status: "AUTHORISED", "R\u00e9f\u00e9rence\u202e": "x" }));
    expect(r.decision).toBe("deny");
    expect(r.reason).toBe("invoice-approve-extra-fields");
    expect(r.category).toBe("irreversible");
    expect(r.message).toBe(
      'To approve (authorise) an invoice, send only Status "AUTHORISED", optionally with the same InvoiceID as the path. ' +
        'Any other field is refused beside it: edit the draft in one call (Status "DRAFT" or "SUBMITTED"), then authorise it ' +
        "in a separate call with a status-only body.",
    );
    expect(r.message).not.toContain("R\u00e9f");
    expect(r.message).not.toContain("\u202e");
  });

  it("Status spelt twice keeps the draft path's ambiguous-key deny (not an approval request)", () => {
    const req = byId({ Status: "AUTHORISED", status: "AUTHORISED" });
    expect(approveRequest(req)).toEqual({ kind: "none" });
    expect(inspectInvoiceUpdate(req)).toEqual(inspectInvoiceDraft(req));
    expect(inspectInvoiceUpdate(req).reason).toBe("invoice-ambiguous-key");
  });
});

// --- 4. differential: the draft path is unchanged --------------------------

const NON_APPROVAL: Array<[string, unknown]> = [
  ["DRAFT flat", { Status: "DRAFT" }],
  ["SUBMITTED flat with id", { Status: "SUBMITTED", InvoiceID: ID }],
  ["DRAFT wrapper with line items", { Invoices: [{ Status: "DRAFT", LineItems: [{ Description: "x" }] }] }],
  ["DRAFT wrapper with id", { Invoices: [{ Status: "draft", InvoiceID: ID }] }],
  ["VOIDED", { Status: "VOIDED" }],
  ["DELETED", { Invoices: [{ Status: "DELETED", InvoiceID: ID }] }],
  ["PAID", { Status: "PAID" }],
  ["no Status", { Reference: "x" }],
  ["null Status", { Status: null }],
  ["numeric Status", { Status: 3 }],
  ["padded AUTHORISED", { Status: " AUTHORISED " }],
  ["Status spelt twice", { Status: "AUTHORISED", status: "DRAFT" }],
  ["only a lookalike Status key", { "ſtatus": "AUTHORISED" }],
  ["ambiguous wrapper", { Invoices: [{ Status: "AUTHORISED" }], invoices: [{ Status: "AUTHORISED" }] }],
  ["key beside the wrapper", { Invoices: [{ Status: "AUTHORISED" }], Reference: "x" }],
  ["singular Invoice beside", { Status: "AUTHORISED", Invoice: {} }],
  ["SentToContact true", { Status: "DRAFT", SentToContact: true }],
  ["inline contact details", { Status: "DRAFT", Contact: { Name: "x", EmailAddress: "a@b.example" } }],
  ["id mismatch", { Status: "DRAFT", InvoiceID: OTHER_ID }],
  ["two items on by-id", { Invoices: [{ Status: "DRAFT" }, { Status: "DRAFT" }] }],
  ["numbered DRAFT", { Status: "DRAFT", InvoiceNumber: "INV-9" }],
  ["empty object", {}],
  ["no body", undefined],
  ["empty wrapper", { Invoices: [] }],
  ["non-array wrapper", { Invoices: { Status: "AUTHORISED" } }],
  // U+017F LATIN SMALL LETTER LONG S folds onto "s": Status is ambiguous.
  ["ASCII Status beside a non-ASCII Status lookalike", { Status: "AUTHORISED", "\u017ftatus": "AUTHORISED" }],
  ["padded InvoiceNumber", { Status: "DRAFT", InvoiceNumber: " INV-9 " }],
  ["numeric InvoiceID on a DRAFT", { Status: "DRAFT", InvoiceID: 42 }],
  ['SentToContact "false"', { Status: "DRAFT", SentToContact: "false" }],
  ["SentToContact spelt twice", { Status: "DRAFT", SentToContact: false, sentToContact: false }],
];

describe("differential: non-approval bodies keep inspectInvoiceDraft byte for byte", () => {
  for (const [name, body] of NON_APPROVAL) {
    for (const pathId of [ID, null]) {
      it(`${name} (${pathId ? "by id" : "no path id"})`, () => {
        const req = byId(body, pathId);
        expect(approveRequest(req)).toEqual({ kind: "none" });
        expect(inspectInvoiceUpdate(req)).toEqual(inspectInvoiceDraft(req));
      });
    }
  }
});

// --- 5. hook: accept shape -------------------------------------------------

describe("inspectStoredInvoiceUpdate: approval of a stored draft", () => {
  it("stored DRAFT: elicit with the exact summary, one read, no query", async () => {
    const lookup = fakeLookup(stored());
    const r = await inspectStoredInvoiceUpdate(byId({ Status: "AUTHORISED" }), lookup);
    expect(r).toEqual({
      ...ELICIT,
      summary: {
        status: "DRAFT → AUTHORISED",
        type: "ACCREC (sales invoice)",
        invoiceNumber: "INV-0042",
        contact: "Acme Pty Ltd",
        total: 1234.5,
        currency: "AUD",
        dueDate: "2026-12-31",
      },
      items: ["last edited in Xero 2026-12-01T00:00:00.000Z", await fingerprintItem(stored())],
    });
    expect(Object.keys(r.summary!)).toEqual(["status", "type", "invoiceNumber", "contact", "total", "currency", "dueDate"]);
    expect(lookup.calls).toEqual([[READ_PATH]]);
  });

  it("stored SUBMITTED (any case) on the wrapper body, ACCPAY in USD", async () => {
    const lookup = fakeLookup(stored({ Status: "submitted", Type: "ACCPAY", CurrencyCode: "USD" }));
    const r = await inspectStoredInvoiceUpdate(byId({ Invoices: [{ Status: "AUTHORISED", InvoiceID: ID.toUpperCase() }] }), lookup);
    expect(r.summary).toEqual({
      status: "SUBMITTED → AUTHORISED",
      nonAudInvoice: true,
      type: "ACCPAY (bill)",
      invoiceNumber: "INV-0042",
      contact: "Acme Pty Ltd",
      total: 1234.5,
      currency: "USD",
      dueDate: "2026-12-31",
    });
    expect(Object.keys(r.summary!)).toEqual([
      "status",
      "nonAudInvoice",
      "type",
      "invoiceNumber",
      "contact",
      "total",
      "currency",
      "dueDate",
    ]);
    expect(lookup.calls).toEqual([[READ_PATH]]);
  });

  it("reads the path id, encoded, with the path's spelling", async () => {
    const upper = ID.toUpperCase();
    const lookup = fakeLookup(stored({}, upper));
    await inspectStoredInvoiceUpdate(byId({ Status: "AUTHORISED" }, upper), lookup);
    expect(lookup.calls).toEqual([[`/api.xro/2.0/Invoices/${encodeURIComponent(upper)}`]]);
  });

  it("missing currency warns and shows no currency; odd type is unknown; blank contact and number shown/omitted", async () => {
    const lookup = fakeLookup(
      stored({ CurrencyCode: undefined, Type: "ACCRECCREDIT", Contact: { Name: "   " }, InvoiceNumber: "", Total: "12" }),
    );
    const r = await inspectStoredInvoiceUpdate(byId({ Status: "AUTHORISED" }), lookup);
    expect(r.summary).toEqual({
      status: "DRAFT → AUTHORISED",
      nonAudInvoice: true,
      type: "unknown",
      invoiceNumber: "",
      dueDate: "2026-12-31",
    });
  });

  it("non-string type, lower-case currency, /Date()/ due date, no contact", async () => {
    const lookup = fakeLookup(
      stored({
        Type: 7,
        CurrencyCode: "aud",
        Contact: undefined,
        DueDateString: undefined,
        DueDate: "/Date(1798675200000+0000)/",
        InvoiceNumber: 42,
        Total: Number.POSITIVE_INFINITY,
      }),
    );
    const r = await inspectStoredInvoiceUpdate(byId({ Status: "AUTHORISED" }), lookup);
    expect(r.summary).toEqual({
      status: "DRAFT → AUTHORISED",
      nonAudInvoice: true,
      type: "unknown",
      dueDate: "2026-12-31",
    });
  });
});

// --- 6. hook: denies -------------------------------------------------------

describe("inspectStoredInvoiceUpdate: denies", () => {
  for (const status of ["AUTHORISED", "PAID", "VOIDED", "DELETED", "authorised", "SUBMITTEDX", ""]) {
    it(`stored ${JSON.stringify(status)} → invoice-approve-not-draft-upstream`, async () => {
      const r = await inspectStoredInvoiceUpdate(byId({ Status: "AUTHORISED" }), fakeLookup(stored({ Status: status })));
      expect(r).toEqual({
        decision: "deny",
        category: "irreversible",
        reason: "invoice-approve-not-draft-upstream",
        message:
          "Only a DRAFT or SUBMITTED invoice can be authorised here; this invoice is not a draft in Xero " +
          "(authorised, paid, voided and deleted invoices cannot be changed through this API).",
      });
    });
  }

  it("404 → invoice-approve-not-found", async () => {
    const r = await inspectStoredInvoiceUpdate(byId({ Status: "AUTHORISED" }), fakeLookup({ status: 404, body: "nope" }));
    expect(r).toEqual({
      decision: "deny",
      category: "malformed",
      reason: "invoice-approve-not-found",
      message: "The invoice to authorise was not found in Xero.",
    });
  });

  for (const status of [500, 429, 302, 199]) {
    it(`${status} → invoice-approve-read-failed with the number only`, async () => {
      const r = await inspectStoredInvoiceUpdate(
        byId({ Status: "AUTHORISED" }),
        fakeLookup({ status, body: { Message: "upstream secret text" } }),
      );
      expect(r).toEqual({
        decision: "deny",
        category: "malformed",
        reason: "invoice-approve-read-failed",
        message: `Reading the invoice before authorising it failed (upstream status ${status}), so the request was refused.`,
      });
    });
  }

  const unreadable: Array<[string, UpstreamLookupResult]> = [
    ["two records", { status: 200, body: { Invoices: [(stored().body as { Invoices: unknown[] }).Invoices[0], (stored().body as { Invoices: unknown[] }).Invoices[0]] } }],
    ["id mismatch", stored({}, OTHER_ID)],
    ["non-string Status", stored({ Status: 1 })],
    ["missing Status", stored({ Status: undefined })],
    ["non-object body", { status: 200, body: "text" }],
    ["null body", { status: 200, body: null }],
    ["empty list", { status: 200, body: { Invoices: [] } }],
    ["non-object record", { status: 200, body: { Invoices: ["x"] } }],
  ];
  for (const [name, answer] of unreadable) {
    it(`${name} → invoice-approve-read-unreadable`, async () => {
      const r = await inspectStoredInvoiceUpdate(byId({ Status: "AUTHORISED" }), fakeLookup(answer));
      expect(r).toEqual({
        decision: "deny",
        category: "malformed",
        reason: "invoice-approve-read-unreadable",
        message:
          "Reading the invoice before authorising it returned an answer that could not be read, so the request was refused.",
      });
    });
  }

  it("a lookup that throws rejects (not caught)", async () => {
    const lookup: UpstreamLookup = {
      async get() {
        throw new Error("refused");
      },
    };
    await expect(inspectStoredInvoiceUpdate(byId({ Status: "AUTHORISED" }), lookup)).rejects.toThrow("refused");
  });

  it("a request that is not the accept shape is denied without a read", async () => {
    for (const req of [
      byId({ Status: "AUTHORISED", Reference: "x" }),
      byId({ Status: "AUTHORISED" }, null),
      byId({ Status: "Authorised" }),
      byId({ Invoices: [{ Status: "AUTHORISED" }, { Status: "AUTHORISED" }] }),
    ]) {
      const lookup = fakeLookup();
      const r = await inspectStoredInvoiceUpdate(req, lookup);
      expect(r).toMatchObject({ decision: "deny", reason: "invoice-approve-bad-id", category: "malformed" });
      expect(lookup.calls).toEqual([]);
    }
  });

  it("no message or reason carries a hostile upstream string", async () => {
    const answers: UpstreamLookupResult[] = [];
    for (const h of HOSTILE) {
      for (const status of ["DRAFT", "AUTHORISED", h]) {
        answers.push(stored({ Status: status, InvoiceNumber: h, Contact: { Name: h }, Type: h, CurrencyCode: h }));
      }
      answers.push({ status: 500, body: h });
      answers.push({ status: 404, body: h });
      answers.push({ status: 200, body: { Invoices: [{ InvoiceID: h, Status: "DRAFT" }] } });
    }
    for (const a of answers) {
      const r = await inspectStoredInvoiceUpdate(byId({ Status: "AUTHORISED" }), fakeLookup(a));
      for (const h of HOSTILE) {
        if (h.trim() === "") continue;
        expect(r.message ?? "").not.toContain(h);
        expect(r.reason ?? "").not.toContain(h);
      }
    }
  });
});

// --- 7. hook differential --------------------------------------------------

describe("differential: non-approval requests keep inspectStoredInvoice", () => {
  const answers: Array<[string, UpstreamLookupResult]> = [
    ["DRAFT", stored({ Status: "DRAFT" })],
    ["SUBMITTED", stored({ Status: "SUBMITTED" })],
    ["AUTHORISED", stored({ Status: "AUTHORISED" })],
    ["PAID", stored({ Status: "PAID" })],
    ["404", { status: 404, body: null }],
    ["500", { status: 500, body: null }],
  ];
  for (const [name, body] of NON_APPROVAL) {
    for (const pathId of [ID, null]) {
      for (const [stName, answer] of answers) {
        it(`${name} (${pathId ? "by id" : "no path id"}), stored ${stName}`, async () => {
          const req = byId(body, pathId);
          const a = constLookup(answer);
          const b = constLookup(answer);
          const got = await inspectStoredInvoiceUpdate(req, a);
          const want = await inspectStoredInvoice(req, b);
          expect(got).toEqual(want);
          expect(a.calls).toEqual(b.calls);
        });
      }
    }
  }
});

// --- 8. renderer -----------------------------------------------------------

function render(summary?: Record<string, string | number | boolean>) {
  return invoiceApproveRenderer({
    operationId: OP,
    method: "POST",
    path: `/api.xro/2.0/Invoices/${ID}`,
    pathParams: { InvoiceID: ID },
    body: { Status: "AUTHORISED" },
    ...(summary === undefined ? {} : { inspectorSummary: summary }),
  });
}

const FULL = {
  status: "SUBMITTED → AUTHORISED",
  nonAudInvoice: true,
  contactNameUnusual: true,
  type: "ACCPAY (bill)",
  invoiceNumber: "INV-7",
  contact: "Acme",
  total: 12.5,
  currency: "USD",
  dueDate: "2026-12-31",
};

describe("invoiceApproveRenderer", () => {
  it("headline is exact; no summary → invoiceNotRead", () => {
    expect(render()).toEqual({
      headline: "Confirm Xero invoice approval (xero.accounting.updateInvoice)",
      facts: { invoiceNotRead: "not read" },
    });
    expect(render({})).toEqual({
      headline: "Confirm Xero invoice approval (xero.accounting.updateInvoice)",
      facts: { invoiceNotRead: "not read" },
    });
    expect(render({ unrelated: "x" }).facts).toEqual({ invoiceNotRead: "not read" });
  });

  it("fixed order whatever the summary's order; unknown keys ignored", () => {
    const reversed = Object.fromEntries([...Object.entries(FULL)].reverse().concat([["zzz", "evil"], ["invoiceId", "x"]]));
    const out = render(reversed);
    expect(out.facts).toEqual(FULL);
    expect(Object.keys(out.facts)).toEqual(Object.keys(FULL));
  });

  it("each key shown only with its type", () => {
    const out = render({
      status: 1,
      nonAudInvoice: "true",
      contactNameUnusual: "true",
      type: false,
      invoiceNumber: 42,
      contact: true,
      total: "12",
      currency: 3,
      dueDate: 20261231,
    });
    expect(out.facts).toEqual({});
    expect(render({ status: "DRAFT → AUTHORISED", nonAudInvoice: false, contactNameUnusual: false, total: Number.NaN }).facts).toEqual({
      status: "DRAFT → AUTHORISED",
    });
  });

  it("any primitive under any key never throws", () => {
    const keys = [...Object.keys(FULL), "invoiceNotRead", "other"];
    const values: Array<string | number | boolean> = [
      "",
      "x",
      0,
      -1,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      1e308,
      true,
      false,
      ...HOSTILE,
    ];
    for (const k of keys) for (const v of values) expect(() => render({ [k]: v })).not.toThrow();
  });

  it("hostile number and contact: the Display builds, ≤ 8 facts, labels unchanged", () => {
    for (const h of HOSTILE) {
      const out = render({ ...FULL, invoiceNumber: h, contact: h });
      expect(Object.keys(out.facts)).toEqual(Object.keys(FULL));
      const d = toContractDisplay({
        operationId: OP,
        headline: out.headline,
        method: "POST",
        path: `/api.xro/2.0/Invoices/${ID}`,
        facts: out.facts,
      });
      expect(Object.keys(d.facts).length).toBeLessThanOrEqual(8);
      // Nine facts with both warnings: the informational dueDate falls out of the window.
      expect(Object.keys(d.facts)).toEqual(Object.keys(FULL).slice(0, 8));
    }
  });
});

// --- security fix round (reports/SEC-adj-xap.md §2 I-1, I-2, I-3) ---------

const approve = (answer: UpstreamLookupResult) => inspectStoredInvoiceUpdate(byId({ Status: "AUTHORISED" }), fakeLookup(answer));

describe("I-2: the content-version item (L1)", () => {
  const ok: Array<[string, string]> = [
    ["/Date(1796083200000+0000)/", "2026-12-01T00:00:00.000Z"],
    ["/Date(1796083260000)/", "2026-12-01T00:01:00.000Z"],
    ["/Date(1796083200000-0500)/", "2026-12-01T00:00:00.000Z"],
    ["/Date(0)/", "1970-01-01T00:00:00.000Z"],
    ["2026-11-30T09:15:00.123", "2026-11-30T09:15:00.123"],
    ["2026-11-30T09:15:00Z", "2026-11-30T09:15:00Z"],
    ["2026-11-30T09:15:00.1234567Z", "2026-11-30T09:15:00.1234567Z"],
  ];
  for (const [raw, shown] of ok) {
    it(`${raw} → "last edited in Xero ${shown}"`, async () => {
      const r = await approve(stored({ UpdatedDateUTC: raw }));
      expect(r.decision).toBe("elicit");
      expect(r.items).toEqual([`last edited in Xero ${shown}`, await fingerprintItem(stored({ UpdatedDateUTC: raw }))]);
    });
  }

  const bad: unknown[] = [
    undefined,
    null,
    42,
    "",
    "yesterday",
    "/Date(abc)/",
    "/Date(1234567890123456)/",
    "/Date(-1)/",
    "/Date(1796083200000+00)/",
    " /Date(1796083200000)/",
    "2026-11-30",
    "2026-11-30T09:15:00.12345678",
    "2026-11-30T09:15:00+10:00",
    "2026-11-30 09:15:00",
    "2026-11-30T09:15:00Z\n",
    "‮2026-11-30T09:15:00Z",
  ];
  for (const raw of bad) {
    it(`UpdatedDateUTC ${JSON.stringify(raw)} → invoice-approve-read-unreadable`, async () => {
      const r = await approve(stored({ UpdatedDateUTC: raw }));
      expect(r).toMatchObject({ decision: "deny", reason: "invoice-approve-read-unreadable", category: "malformed" });
      expect(r.items).toBeUndefined();
    });
  }

  it("an unreadable version marks nothing (an edit is still allowed)", async () => {
    await approve(stored({ UpdatedDateUTC: "nope" }));
    expect(checkAndMarkEditing([ID])).toBeUndefined();
  });
});

describe("I-3: contactNameUnusual (M4a)", () => {
  const unusual = [
    "Acme  Pty Ltd",
    "Acme Pty Ltd",
    "Acme Pty Ltd ",
    " Acme Pty Ltd",
    "Аcme Pty Ltd", // Cyrillic capital A
    "Café",
    "Acme\tPty Ltd",
    "Acme\u0007Pty",
    "Acme​Pty Ltd",
    "AcmeㅤPty Ltd",
    "Acme Pty Ltd\n",
  ];
  for (const name of unusual) {
    it(`${JSON.stringify(name)} warns`, async () => {
      const r = await approve(stored({ Contact: { Name: name } }));
      expect(r.summary?.["contactNameUnusual"]).toBe(true);
      expect(r.summary?.["contact"]).toBe(name);
    });
  }

  it("a plain ASCII name with single spaces does not warn", async () => {
    for (const name of ["Acme Pty Ltd", "O'Brien & Sons (No. 2)", "X"]) {
      const r = await approve(stored({ Contact: { Name: name } }));
      expect(r.summary).not.toHaveProperty("contactNameUnusual");
    }
  });

  it("a blank or missing name does not warn (no contact shown)", async () => {
    for (const contact of [{ Name: "   " }, { Name: "" }, {}, undefined, { Name: 7 }]) {
      const r = await approve(stored({ Contact: contact }));
      expect(r.summary).not.toHaveProperty("contactNameUnusual");
      expect(r.summary).not.toHaveProperty("contact");
    }
  });

  it("order: status, nonAudInvoice, contactNameUnusual, type, …; with USD the Display window keeps both warnings", async () => {
    const r = await approve(stored({ CurrencyCode: "USD", Contact: { Name: "Acme  Pty Ltd" } }));
    expect(Object.keys(r.summary!)).toEqual([
      "status",
      "nonAudInvoice",
      "contactNameUnusual",
      "type",
      "invoiceNumber",
      "contact",
      "total",
      "currency",
      "dueDate",
    ]);
    const out = render(r.summary as Record<string, string | number | boolean>);
    const d = toContractDisplay({ operationId: OP, headline: out.headline, method: "POST", path: `/api.xro/2.0/Invoices/${ID}`, facts: out.facts });
    expect(Object.keys(d.facts)).toEqual([
      "status",
      "nonAudInvoice",
      "contactNameUnusual",
      "type",
      "invoiceNumber",
      "contact",
      "total",
      "currency",
    ]);
  });

  it("the hostile corpus as the contact never throws and keeps the labels", async () => {
    const LABELS = ["status", "nonAudInvoice", "contactNameUnusual", "type", "invoiceNumber", "contact", "total", "currency", "dueDate"];
    for (const h of HOSTILE) {
      resetInvoiceInterlock();
      const r = await approve(stored({ CurrencyCode: "USD", Contact: { Name: h } }));
      expect(r.decision).toBe("elicit");
      const out = render(r.summary as Record<string, string | number | boolean>);
      const d = toContractDisplay({ operationId: OP, headline: out.headline, method: "POST", path: `/api.xro/2.0/Invoices/${ID}`, facts: out.facts });
      expect(Object.keys(d.facts).length).toBeLessThanOrEqual(8);
      for (const k of Object.keys(d.facts)) expect(LABELS).toContain(k);
    }
  });
});

describe("I-1: the approval hook and the interlock (H1, M1)", () => {
  it("an invoice edited within the hold cannot be authorised: invoice-approve-edit-in-flight, after its one read", async () => {
    expect(checkAndMarkEditing([ID])).toBeUndefined();
    const lookup = fakeLookup(stored());
    expect(await inspectStoredInvoiceUpdate(byId({ Status: "AUTHORISED" }), lookup)).toEqual({
      decision: "deny",
      category: "financial_legal",
      reason: "invoice-approve-edit-in-flight",
      message:
        "This invoice was edited in the last 90 seconds and that edit may still be in progress, so it cannot be authorised yet. Retry in about 90 seconds.",
    });
    expect(lookup.calls).toEqual([[READ_PATH]]);
  });

  it("an elicited approval marks the path id: an edit (any id spelling) is then refused", async () => {
    expect((await inspectStoredInvoiceUpdate(byId({ Status: "AUTHORISED" }, ID.toUpperCase()), fakeLookup(stored({}, ID.toUpperCase())))).decision).toBe("elicit");
    expect(checkAndMarkEditing([ID])).toMatchObject({ reason: "invoice-edit-while-authorising" });
  });

  it("the draft path of the same hook is guarded: an edit while authorising is refused", async () => {
    expect(checkAndMarkAuthorising(ID)).toBeUndefined();
    const r = await inspectStoredInvoiceUpdate(byId({ Status: "DRAFT", Reference: "x" }), fakeLookup(stored()));
    expect(r).toMatchObject({ decision: "deny", reason: "invoice-edit-while-authorising", category: "financial_legal" });
  });

  it("a denied approval marks nothing", async () => {
    for (const answer of [stored({ Status: "AUTHORISED" }), { status: 404, body: null }, { status: 500, body: null }, stored({ Status: 1 })]) {
      await approve(answer as UpstreamLookupResult);
      expect(checkAndMarkEditing([ID])).toBeUndefined();
      resetInvoiceInterlock();
    }
  });

  it("different invoices do not interfere", async () => {
    expect(checkAndMarkEditing([OTHER_ID])).toBeUndefined();
    expect((await approve(stored())).decision).toBe("elicit");
  });
});

// --- Round 2 (SEC-adj-xap R2-1): the approval marks the stored number -----

describe("R2-1: the approval hook keys the stored InvoiceNumber too", () => {
  it("an elicited approval holds the folded number: an edit naming it is refused", async () => {
    expect((await approve(stored({ InvoiceNumber: "INV-0042" }))).decision).toBe("elicit");
    expect(checkAndMarkEditing([], ["inv-0042"])).toMatchObject({ reason: "invoice-edit-while-authorising" });
  });

  it("an edit naming the number moments ago refuses the approval of the invoice that has it", async () => {
    expect(checkAndMarkEditing([], ["inv-0042"])).toBeUndefined();
    expect(await approve(stored({ InvoiceNumber: "INV-0042" }))).toMatchObject({ reason: "invoice-approve-edit-in-flight" });
  });

  it("a blank or missing stored number keys by id only", async () => {
    for (const n of ["", undefined, 42]) {
      resetInvoiceInterlock();
      expect((await approve(stored({ InvoiceNumber: n }))).decision).toBe("elicit");
      expect(checkAndMarkEditing([], [""])).toBeUndefined();
      expect(checkAndMarkEditing([], ["42"])).toBeUndefined();
    }
  });
});

// --- §10: the content fingerprint item ---------------------------------------

describe("§10: the content fingerprint item", () => {
  const LINE = { LineItemID: "l-1", Description: "Consulting", Quantity: 2, UnitAmount: 500, AccountCode: "400", LineAmount: 1000 };

  it("the second item is `content fingerprint <32 hex>`, computed from the read", async () => {
    const r = await approve(stored({ LineItems: [LINE] }));
    expect(r.items).toHaveLength(2);
    expect(r.items![1]).toMatch(/^content fingerprint [0-9a-f]{32}$/);
    expect(r.items![1]).toBe(await fingerprintItem(stored({ LineItems: [LINE] })));
  });

  it("same UpdatedDateUTC, a changed line item: the version item is equal, the fingerprint item differs", async () => {
    const a = await approve(stored({ LineItems: [LINE] }));
    resetInvoiceInterlock();
    const b = await approve(stored({ LineItems: [{ ...LINE, UnitAmount: 5000, LineAmount: 10000 }] }));
    expect(b.items![0]).toBe(a.items![0]);
    expect(b.items![1]).not.toBe(a.items![1]);
    expect(b.summary).toEqual(a.summary);
  });

  it("request text never reaches the item (the body is status-only; the hash comes from the read)", async () => {
    const r1 = await inspectStoredInvoiceUpdate(byId({ Status: "AUTHORISED" }), fakeLookup(stored()));
    resetInvoiceInterlock();
    const r2 = await inspectStoredInvoiceUpdate(byId({ Invoices: [{ Status: "AUTHORISED", InvoiceID: ID }] }), fakeLookup(stored()));
    expect(r2.items).toEqual(r1.items);
  });

  it("both items fit the Display (no cut, ASCII only)", async () => {
    const r = await approve(stored());
    for (const item of r.items!) {
      expect(item.length).toBeLessThanOrEqual(200);
      expect(item).toMatch(/^[ -~]+$/);
    }
  });
});

// --- §10: the post-write check (afterApprovedWrite) --------------------------

describe("§10: afterInvoiceAuthorise, the post-write check", () => {
  const LINE = { LineItemID: "l-1", Description: "Consulting", Quantity: 2, UnitAmount: 500, AccountCode: "400", LineAmount: 1000 };
  const approvedFor = async (answer: UpstreamLookupResult) => ({
    summary: { status: "DRAFT → AUTHORISED" },
    items: ["last edited in Xero 2026-12-01T00:00:00.000Z", await fingerprintItem(answer)],
  });
  const authorised = (over: Record<string, unknown> = {}) =>
    stored({ LineItems: [LINE], Status: "AUTHORISED", UpdatedDateUTC: "/Date(1796083299000+0000)/", AmountDue: 1234.5, ...over });
  const APPROVE_REQ = byId({ Status: "AUTHORISED" });

  it("same content, now AUTHORISED: no warning, exactly one read of the path id", async () => {
    const approved = await approvedFor(stored({ LineItems: [LINE] }));
    const lookup = fakeLookup(authorised());
    expect(await afterInvoiceAuthorise(APPROVE_REQ, approved, lookup)).toBeUndefined();
    expect(lookup.calls).toEqual([[READ_PATH]]);
  });

  it("a changed line item: the content-changed warning", async () => {
    const approved = await approvedFor(stored({ LineItems: [LINE] }));
    const r = await afterInvoiceAuthorise(APPROVE_REQ, approved, fakeLookup(authorised({ LineItems: [{ ...LINE, AccountCode: "999" }] })));
    expect(r).toEqual({ warnings: [INVOICE_AUTHORISED_CHANGED_WARNING], reason: "invoice-authorise-content-changed" });
    expect(INVOICE_AUTHORISED_CHANGED_WARNING).toMatch(/the invoice read after authorising differs from the one the user approved/);
    // Review S2: the race is a possibility, not a fact.
    expect(INVOICE_AUTHORISED_CHANGED_WARNING).toMatch(/may have been edited concurrently, or Xero changed fields when authorising/);
    expect(INVOICE_AUTHORISED_CHANGED_WARNING).not.toMatch(/landed in between/);
    expect(INVOICE_AUTHORISED_CHANGED_WARNING).toMatch(/void it there if needed/);
  });

  for (const status of ["DRAFT", "SUBMITTED", "PAID", "VOIDED", 42, undefined]) {
    it(`status ${JSON.stringify(status)} after the write: the status warning`, async () => {
      const approved = await approvedFor(stored({ LineItems: [LINE] }));
      const r = await afterInvoiceAuthorise(APPROVE_REQ, approved, fakeLookup(authorised({ Status: status })));
      expect(r).toEqual({ warnings: [INVOICE_AUTHORISED_STATUS_WARNING], reason: "invoice-authorise-status-unconfirmed" });
    });
  }

  it("both a changed content and a wrong status: both warnings", async () => {
    const approved = await approvedFor(stored({ LineItems: [LINE] }));
    const r = await afterInvoiceAuthorise(APPROVE_REQ, approved, fakeLookup(authorised({ Status: "DRAFT", Reference: "moved" })));
    expect(r!.warnings).toEqual([INVOICE_AUTHORISED_CHANGED_WARNING, INVOICE_AUTHORISED_STATUS_WARNING]);
    expect(r!.reason).toBe("invoice-authorise-content-changed");
  });

  const unreadable: Array<[string, () => UpstreamLookup]> = [
    ["the read throws", () => ({ get: async () => { throw new Error("SECRET-LOOKUP"); } })],
    ["a 404", () => fakeLookup({ status: 404, body: { Title: "SECRET-UPSTREAM" } })],
    ["a 500", () => fakeLookup({ status: 500, body: "SECRET-UPSTREAM" })],
    ["no Invoices", () => fakeLookup({ status: 200, body: { Other: [] } })],
    ["another invoice", () => fakeLookup(stored({}, OTHER_ID))],
  ];
  for (const [what, mk] of unreadable) {
    it(`${what}: the could-not-verify warning (fixed text)`, async () => {
      const approved = await approvedFor(stored({ LineItems: [LINE] }));
      const r = await afterInvoiceAuthorise(APPROVE_REQ, approved, mk());
      expect(r).toEqual({ warnings: [INVOICE_AUTHORISED_UNVERIFIED_WARNING], reason: "invoice-authorise-unverified" });
      expect(INVOICE_AUTHORISED_UNVERIFIED_WARNING).toMatch(/could not verify/);
      expect(JSON.stringify(r)).not.toContain("SECRET");
    });
  }

  it("no fingerprint item among what was approved: could not verify, and no read", async () => {
    const lookup = fakeLookup(authorised());
    const r = await afterInvoiceAuthorise(APPROVE_REQ, { items: ["last edited in Xero 2026-12-01T00:00:00.000Z"] }, lookup);
    expect(r).toEqual({ warnings: [INVOICE_AUTHORISED_UNVERIFIED_WARNING], reason: "invoice-authorise-unverified" });
    expect(lookup.calls).toEqual([]);
  });

  it("not an approval request (a draft edit): nothing, no read", async () => {
    const lookup = fakeLookup(authorised());
    expect(await afterInvoiceAuthorise(byId({ Status: "DRAFT", Reference: "x" }), await approvedFor(stored()), lookup)).toBeUndefined();
    expect(lookup.calls).toEqual([]);
  });

  it("the warnings are fixed ASCII text with no invoice data", () => {
    for (const w of [INVOICE_AUTHORISED_CHANGED_WARNING, INVOICE_AUTHORISED_STATUS_WARNING, INVOICE_AUTHORISED_UNVERIFIED_WARNING]) {
      expect(w).toMatch(/^WARNING: [ -~]+$/);
      expect(w.length).toBeLessThanOrEqual(1000);
      expect(w).toMatch(/not voided automatically/);
    }
  });
});
