// Whole-invoice content fingerprint (plan 2026-12-03-xero-approve-and-pay
// §10 "Fingerprint and post-write check"): a deterministic SHA-256 over the
// stored invoice's content, minus the fields Xero (or a later payment,
// allocation or email) moves without a content edit. Shown in the approval
// Display, so `displayDigest` binds every content field, and recomputed after
// the authorise to detect an edit that raced it.

import { describe, expect, it } from "vitest";
import {
  canonicalJson,
  FINGERPRINT_EXCLUDED,
  FINGERPRINT_SHOWN_HEX,
  invoiceFingerprint,
} from "../invoice-fingerprint";

const ID = "0b2c3d4e-1111-2222-3333-444455556666";
const CONTACT_ID = "9a8b7c6d-aaaa-bbbb-cccc-ddddeeeeffff";

function invoice(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    InvoiceID: ID,
    Type: "ACCPAY",
    Status: "DRAFT",
    InvoiceNumber: "BILL-7",
    Reference: "PO 12",
    Contact: { ContactID: CONTACT_ID, Name: "Acme Pty Ltd" },
    Date: "/Date(1796083200000+0000)/",
    DateString: "2026-12-01T00:00:00",
    DueDate: "/Date(1798675200000+0000)/",
    DueDateString: "2026-12-31T00:00:00",
    LineAmountTypes: "Exclusive",
    LineItems: [
      {
        LineItemID: "11111111-2222-3333-4444-555555555555",
        Description: "Consulting",
        Quantity: 2,
        UnitAmount: 500,
        AccountCode: "400",
        TaxType: "INPUT",
        TaxAmount: 100,
        LineAmount: 1000,
        Tracking: [{ TrackingCategoryID: "t-1", TrackingOptionID: "o-1", Name: "Region", Option: "North" }],
      },
    ],
    SubTotal: 1000,
    TotalTax: 100,
    Total: 1100,
    CurrencyCode: "AUD",
    CurrencyRate: 1,
    BrandingThemeID: "b-1",
    Url: "https://example.com/doc",
    HasAttachments: false,
    UpdatedDateUTC: "/Date(1796083200000+0000)/",
    AmountDue: 1100,
    AmountPaid: 0,
    AmountCredited: 0,
    SentToContact: false,
    HasErrors: false,
    ...over,
  };
}

describe("canonicalJson", () => {
  it("sorts object keys at every depth and keeps array order", () => {
    expect(canonicalJson({ b: 1, a: [{ d: 1, c: 2 }, 3], c: { z: null, y: "x" } })).toBe(
      '{"a":[{"c":2,"d":1},3],"b":1,"c":{"y":"x","z":null}}',
    );
  });

  it("is independent of insertion order", () => {
    expect(canonicalJson({ a: 1, b: { c: 2, d: 3 } })).toBe(canonicalJson({ b: { d: 3, c: 2 }, a: 1 }));
  });

  it("escapes strings as JSON does and treats __proto__ as an ordinary key", () => {
    const hostile = JSON.parse('{"__proto__":{"x":1},"q":"a\\"b\\n\\u2028"}') as unknown;
    expect(canonicalJson(hostile)).toBe('{"__proto__":{"x":1},"q":"a\\"b\\n "}');
  });

  it("drops undefined values the way JSON.stringify does", () => {
    expect(canonicalJson({ a: undefined, b: [undefined] })).toBe('{"b":[null]}');
  });
});

describe("invoiceFingerprint: deterministic", () => {
  it("is 64 lowercase hex characters, and the same for the same invoice", async () => {
    const a = await invoiceFingerprint(invoice());
    expect(a).toMatch(/^[0-9a-f]{64}$/);
    expect(await invoiceFingerprint(invoice())).toBe(a);
  });

  it("does not depend on key order (top level, line items, tracking)", async () => {
    const shuffled = Object.fromEntries(Object.entries(invoice()).reverse());
    const line = (shuffled["LineItems"] as Array<Record<string, unknown>>)[0]!;
    (shuffled["LineItems"] as unknown[])[0] = Object.fromEntries(Object.entries(line).reverse());
    expect(await invoiceFingerprint(shuffled)).toBe(await invoiceFingerprint(invoice()));
  });

  it("shows a 32-hex prefix", () => {
    expect(FINGERPRINT_SHOWN_HEX).toBe(32);
  });
});

describe("invoiceFingerprint: excluded fields do not change it", () => {
  const moves: Array<[string, unknown]> = [
    ["Status", "AUTHORISED"],
    ["UpdatedDateUTC", "/Date(1796083299000+0000)/"],
    // Live check 2026-12-04: Xero sends the version twice; the string form moves on every write, authorise included.
    ["UpdatedDateUTCString", "2026-12-03T22:59:39Z"],
    ["AmountDue", 0],
    ["AmountPaid", 1100],
    ["AmountCredited", 50],
    ["FullyPaidOnDate", "/Date(1796083299000+0000)/"],
    ["Payments", [{ PaymentID: "p-1", Amount: 1100 }]],
    ["Prepayments", [{ PrepaymentID: "pp-1" }]],
    ["Overpayments", [{ OverpaymentID: "op-1" }]],
    ["CreditNotes", [{ CreditNoteID: "cn-1" }]],
    ["SentToContact", true],
    ["HasErrors", true],
    ["ValidationErrors", [{ Message: "x" }]],
    ["Warnings", [{ Message: "y" }]],
    ["StatusAttributeString", "OK"],
    // Review S2: values Xero may set itself when it authorises (InvoiceAddresses unverified live; CurrencyRate re-included after the live check).
    ["InvoiceAddresses", [{ InvoiceAddressType: "FROM", AddressLine1: "1 Main St" }]],
  ];
  for (const [field, value] of moves) {
    it(`${field}`, async () => {
      expect(await invoiceFingerprint(invoice({ [field]: value }))).toBe(await invoiceFingerprint(invoice()));
    });
  }

  it("removing an excluded field does not change it either", async () => {
    const inv = invoice();
    delete inv["AmountDue"];
    delete inv["UpdatedDateUTC"];
    expect(await invoiceFingerprint(inv)).toBe(await invoiceFingerprint(invoice()));
  });

  it("the excluded list is exactly the documented one", () => {
    expect([...FINGERPRINT_EXCLUDED].sort()).toEqual(
      [
        "AmountCredited",
        "AmountDue",
        "InvoiceAddresses",
        "AmountPaid",
        "CreditNotes",
        "FullyPaidOnDate",
        "HasErrors",
        "Overpayments",
        "Payments",
        "Prepayments",
        "SentToContact",
        "Status",
        "StatusAttributeString",
        "UpdatedDateUTC",
        "UpdatedDateUTCString",
        "ValidationErrors",
        "Warnings",
      ].sort(),
    );
  });

  it("only the contact's ContactID and Name count (the embedded contact record is the contact's, not the invoice's)", async () => {
    const richer = invoice({
      Contact: {
        ContactID: CONTACT_ID,
        Name: "Acme Pty Ltd",
        Balances: { AccountsPayable: { Outstanding: 1100, Overdue: 0 } },
        UpdatedDateUTC: "/Date(1796083299000+0000)/",
        EmailAddress: "ap@example.com",
        Addresses: [{ AddressType: "POBOX" }],
      },
    });
    expect(await invoiceFingerprint(richer)).toBe(await invoiceFingerprint(invoice()));
  });
});

describe("invoiceFingerprint: content fields change it", () => {
  const base = invoice();
  const line = (over: Record<string, unknown>) => ({
    LineItems: [{ ...(base["LineItems"] as Array<Record<string, unknown>>)[0]!, ...over }],
  });
  const edits: Array<[string, Record<string, unknown>]> = [
    ["line UnitAmount", line({ UnitAmount: 501 })],
    ["line Quantity", line({ Quantity: 3 })],
    ["line Description", line({ Description: "Consulting (revised)" })],
    ["line AccountCode", line({ AccountCode: "401" })],
    ["line TaxType", line({ TaxType: "BASEXCLUDED" })],
    ["line Tracking option", line({ Tracking: [{ TrackingCategoryID: "t-1", TrackingOptionID: "o-2", Name: "Region", Option: "South" }] })],
    ["line ItemCode", line({ ItemCode: "SKU-9" })],
    ["line DiscountRate", line({ DiscountRate: 10 })],
    ["an unknown line field", line({ SomethingNew: 1 })],
    ["a second line", { LineItems: [...(base["LineItems"] as unknown[]), { Description: "extra", LineAmount: 1 }] }],
    ["line order", { LineItems: [{ Description: "a" }, { Description: "b" }] }],
    ["Contact.ContactID", { Contact: { ContactID: "other", Name: "Acme Pty Ltd" } }],
    ["Contact.Name", { Contact: { ContactID: CONTACT_ID, Name: "Acme Pty Ltd." } }],
    ["Date", { Date: "/Date(1796169600000+0000)/" }],
    ["DateString", { DateString: "2026-12-02T00:00:00" }],
    ["DueDate", { DueDate: "/Date(1798761600000+0000)/" }],
    ["Reference", { Reference: "PO 13" }],
    ["InvoiceNumber", { InvoiceNumber: "BILL-8" }],
    ["Type", { Type: "ACCREC" }],
    ["CurrencyCode", { CurrencyCode: "USD" }],
    ["CurrencyRate (re-included: the live authorise left it unchanged)", { CurrencyRate: 0.65 }],
    ["LineAmountTypes", { LineAmountTypes: "Inclusive" }],
    ["BrandingThemeID", { BrandingThemeID: "b-2" }],
    ["Url", { Url: "https://example.com/other" }],
    ["Total", { Total: 1101 }],
    ["SubTotal", { SubTotal: 1001 }],
    ["TotalTax", { TotalTax: 101 }],
    ["HasAttachments", { HasAttachments: true }],
    ["ExpectedPaymentDate", { ExpectedPaymentDate: "2027-01-05" }],
    ["PlannedPaymentDate", { PlannedPaymentDate: "2027-01-05" }],
    ["an unknown top-level field", { SomethingNew: true }],
  ];
  for (const [what, over] of edits) {
    it(what, async () => {
      expect(await invoiceFingerprint(invoice(over))).not.toBe(await invoiceFingerprint(base));
    });
  }

  it("a type change (number 1 vs string \"1\") changes it", async () => {
    expect(await invoiceFingerprint(invoice(line({ Quantity: "2" })))).not.toBe(await invoiceFingerprint(base));
  });
});

describe("invoiceFingerprint: the live authorise diff (Xero dev, 2026-12-04)", () => {
  it("a draft and its authorised read differ only in excluded fields, so the fingerprint matches", async () => {
    const draft = invoice({ Status: "DRAFT", UpdatedDateUTC: "/Date(1796338621820+0000)/", UpdatedDateUTCString: "2026-12-03T22:57:01Z" });
    const authorised = invoice({ Status: "AUTHORISED", UpdatedDateUTC: "/Date(1796338779753+0000)/", UpdatedDateUTCString: "2026-12-03T22:59:39Z" });
    expect(await invoiceFingerprint(authorised)).toBe(await invoiceFingerprint(draft));
  });
});
