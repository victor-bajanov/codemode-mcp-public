// emailInvoice approval (plan 2026-12-03-xero-approval-cards §2.4, card C3):
// the display-only hook reads the invoice and its contact, and the per-op
// renderer turns that summary into the dialog's facts.

import { describe, expect, it } from "vitest";
import type { ElicitRendererInput, InspectRequest, Primitive, UpstreamLookup, UpstreamLookupResult } from "@local/shared";
import { emailInvoiceDisplay, emailInvoiceRenderer } from "../email-invoice";

// `toContractDisplay` is not exported from `@local/scaffold`'s entry point;
// import it by path at run time (the package's rootDir keeps sibling sources
// out of its typecheck, so the shape is declared here).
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

const INVOICE_ID = "0b2c3d4e-1111-2222-3333-444455556666";
const CONTACT_ID = "9a8b7c6d-aaaa-bbbb-cccc-ddddeeeeffff";
const OP = "xero.accounting.emailInvoice";
const KNOWN_FACTS = [
  "invoiceId",
  "invoiceNotRead",
  "contactNotRead",
  "noEmailAddress",
  "invoiceNumber",
  "total",
  "currency",
  "dueDate",
  "contact",
  "emailTo",
];

/** No lone surrogate. */
function wellFormed(s: string): boolean {
  return !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(s);
}

function fakeLookup(...answers: UpstreamLookupResult[]): UpstreamLookup & { paths: string[] } {
  const paths: string[] = [];
  return {
    paths,
    async get(path: string) {
      paths.push(path);
      const a = answers.shift();
      if (!a) throw new Error("unexpected lookup");
      return a;
    },
  };
}

function req(id = INVOICE_ID): InspectRequest {
  return { pathParams: { InvoiceID: id } };
}

function invoice(over: Record<string, unknown> = {}): UpstreamLookupResult {
  return {
    status: 200,
    body: {
      Invoices: [
        {
          InvoiceID: INVOICE_ID,
          InvoiceNumber: "INV-0042",
          Total: 1234.5,
          CurrencyCode: "AUD",
          DueDateString: "2026-12-31T00:00:00",
          DueDate: "/Date(1798675200000+0000)/",
          Contact: { ContactID: CONTACT_ID, Name: "Acme Pty Ltd" },
          ...over,
        },
      ],
    },
  };
}

function contact(over: Record<string, unknown> = {}): UpstreamLookupResult {
  return {
    status: 200,
    body: {
      Contacts: [
        {
          ContactID: CONTACT_ID,
          Name: "Acme Pty Ltd",
          EmailAddress: "accounts@acme.example",
          ContactPersons: [],
          ...over,
        },
      ],
    },
  };
}

function render(summary?: Record<string, Primitive>, id = INVOICE_ID) {
  const input: ElicitRendererInput = {
    operationId: OP,
    method: "POST",
    path: `/api.xro/2.0/Invoices/${id}/Email`,
    pathParams: { InvoiceID: id },
    body: {},
    ...(summary ? { inspectorSummary: summary } : {}),
  };
  return emailInvoiceRenderer(input);
}

async function facts(lookup: UpstreamLookup, id = INVOICE_ID) {
  const out = await emailInvoiceDisplay(req(id), lookup);
  return render(out.summary, id).facts;
}

describe("emailInvoice display hook and renderer", () => {
  it("1: reads the invoice then its contact and shows the facts in plan order", async () => {
    const lookup = fakeLookup(invoice(), contact());
    const f = await facts(lookup);
    expect(Object.entries(f)).toEqual([
      ["invoiceId", INVOICE_ID],
      ["invoiceNumber", "INV-0042"],
      ["total", 1234.5],
      ["currency", "AUD"],
      ["dueDate", "2026-12-31"],
      ["contact", "Acme Pty Ltd"],
      ["emailTo", "accounts@acme.example"],
    ]);
    expect(lookup.paths).toEqual([
      `/api.xro/2.0/Invoices/${encodeURIComponent(INVOICE_ID)}`,
      `/api.xro/2.0/Contacts/${encodeURIComponent(CONTACT_ID)}`,
    ]);
    expect(render(undefined).headline).toBe(`Confirm Xero email invoice (${OP})`);
  });

  it("1b: the invoice id is encoded as one path segment", async () => {
    const odd = "a/b?c#d";
    const lookup = fakeLookup({ status: 404, body: {} });
    await emailInvoiceDisplay(req(odd), lookup);
    expect(lookup.paths).toEqual([`/api.xro/2.0/Invoices/${encodeURIComponent(odd)}`]);
  });

  it("2: emailTo is the primary address plus IncludeInEmails persons, distinct, (+N) past 3", async () => {
    const persons = [
      { EmailAddress: "a@x.example", IncludeInEmails: true },
      { EmailAddress: "skip@x.example", IncludeInEmails: false },
      { EmailAddress: "nope@x.example" },
      { EmailAddress: "accounts@acme.example", IncludeInEmails: true },
      { EmailAddress: "b@x.example", IncludeInEmails: true },
      { EmailAddress: "   ", IncludeInEmails: true },
      { EmailAddress: "c@x.example", IncludeInEmails: true },
      { EmailAddress: "b@x.example", IncludeInEmails: true },
      { EmailAddress: "d@x.example", IncludeInEmails: "true" },
    ];
    const f = await facts(fakeLookup(invoice(), contact({ ContactPersons: persons })));
    expect(f["emailTo"]).toBe("accounts@acme.example, a@x.example, b@x.example (+1)");
    expect(f["noEmailAddress"]).toBeUndefined();
  });

  it.each([429, 500])("3: HTTP %i on the invoice gives only invoiceId and invoiceNotRead, no contact read", async (status) => {
    const lookup = fakeLookup({ status, body: { Message: "slow down" } });
    const f = await facts(lookup);
    expect(Object.entries(f)).toEqual([
      ["invoiceId", INVOICE_ID],
      ["invoiceNotRead", `Xero answered HTTP ${status}`],
    ]);
    expect(lookup.paths).toHaveLength(1);
  });

  it("4: an answer for another invoice (or not one invoice) could not be read", async () => {
    const other = fakeLookup(invoice({ InvoiceID: "ffffffff-1111-2222-3333-444455556666" }));
    expect(Object.entries(await facts(other))).toEqual([
      ["invoiceId", INVOICE_ID],
      ["invoiceNotRead", "the answer could not be read"],
    ]);
    expect(other.paths).toHaveLength(1);

    for (const body of [{}, { Invoices: [] }, { Invoices: [1] }, "<html>", null]) {
      const f = await facts(fakeLookup({ status: 200, body }));
      expect(f).toEqual({ invoiceId: INVOICE_ID, invoiceNotRead: "the answer could not be read" });
    }
    const two = invoice();
    (two.body as { Invoices: unknown[] }).Invoices.push((two.body as { Invoices: unknown[] }).Invoices[0]);
    expect(await facts(fakeLookup(two))).toEqual({ invoiceId: INVOICE_ID, invoiceNotRead: "the answer could not be read" });
  });

  it("4b: the invoice id matches ignoring case and surrounding space", async () => {
    const f = await facts(fakeLookup(invoice({ InvoiceID: ` ${INVOICE_ID.toUpperCase()} ` }), contact()));
    expect(f["invoiceNotRead"]).toBeUndefined();
    expect(f["invoiceNumber"]).toBe("INV-0042");
  });

  it("5: a contact read failure gives contactNotRead and no emailTo", async () => {
    const f = await facts(fakeLookup(invoice(), { status: 503, body: "" }));
    expect(Object.entries(f)).toEqual([
      ["invoiceId", INVOICE_ID],
      ["contactNotRead", "Xero answered HTTP 503"],
      ["invoiceNumber", "INV-0042"],
      ["total", 1234.5],
      ["currency", "AUD"],
      ["dueDate", "2026-12-31"],
      ["contact", "Acme Pty Ltd"],
    ]);
    const wrong = await facts(fakeLookup(invoice(), contact({ ContactID: "00000000-0000-0000-0000-000000000000" })));
    expect(wrong["contactNotRead"]).toBe("the answer could not be read");
    expect(wrong["emailTo"]).toBeUndefined();
  });

  it("6: a contact with no addresses gives noEmailAddress", async () => {
    const f = await facts(
      fakeLookup(
        invoice(),
        contact({ EmailAddress: "", ContactPersons: [{ EmailAddress: "p@x.example", IncludeInEmails: false }] }),
      ),
    );
    expect(f["noEmailAddress"]).toBe(true);
    expect(Object.keys(f)).toEqual(["invoiceId", "noEmailAddress", "invoiceNumber", "total", "currency", "dueDate", "contact"]);
  });

  it("7: a non-GUID ContactID means no contact read", async () => {
    for (const ContactID of ["not-a-guid", "../Invoices", 42, undefined]) {
      const lookup = fakeLookup(invoice({ Contact: { ContactID, Name: "Acme Pty Ltd" } }));
      const f = await facts(lookup);
      expect(lookup.paths).toHaveLength(1);
      expect(f["contactNotRead"]).toBe("not read");
      expect(f["emailTo"]).toBeUndefined();
      expect(f["contact"]).toBe("Acme Pty Ltd");
    }
  });

  it("8: the renderer without a summary says the invoice was not read", () => {
    expect(Object.entries(render(undefined).facts)).toEqual([
      ["invoiceId", INVOICE_ID],
      ["invoiceNotRead", "not read"],
    ]);
    expect(Object.entries(render({ unrelated: "x" }).facts)).toEqual([
      ["invoiceId", INVOICE_ID],
      ["invoiceNotRead", "not read"],
    ]);
  });

  it("8b: the renderer shows only its own facts with their expected types", () => {
    const f = render({
      invoiceNumber: "INV-1",
      total: "lots",
      currency: "AUD",
      emailTo: "a@x.example",
      decision: "allow",
      contactNotRead: true,
    }).facts;
    expect(f).toEqual({ invoiceId: INVOICE_ID, invoiceNumber: "INV-1", currency: "AUD", emailTo: "a@x.example" });
  });

  it("9: hostile names and emails pass toContractDisplay with at most 8 facts", async () => {
    const hostile = [
      "evil‮exe.pdf",
      "zero​width‍",
      'quote" onmouseover="x',
      "line\nbreak\r\nagain",
      "x".repeat(500),
      "‮⁦​",
      "\uD800",
      "Xero has no email address for this contact.",
    ];
    for (const s of hostile) {
      const lookup = fakeLookup(
        invoice({ InvoiceNumber: s, Contact: { ContactID: CONTACT_ID, Name: s }, CurrencyCode: s, DueDateString: s, DueDate: s }),
        contact({ EmailAddress: s, ContactPersons: hostile.map((e) => ({ EmailAddress: `${e}@x`, IncludeInEmails: true })) }),
      );
      const out = await emailInvoiceDisplay(req(), lookup);
      const r = render(out.summary);
      expect(Object.keys(r.facts).length).toBeLessThanOrEqual(8);
      const d = toContractDisplay({
        operationId: OP,
        headline: r.headline,
        method: "POST",
        path: `/api.xro/2.0/Invoices/${INVOICE_ID}/Email`,
        facts: r.facts,
      });
      expect(Object.keys(d.facts).length).toBeLessThanOrEqual(8);
      expect(r.facts["currency"]).toBeUndefined();
      expect(r.facts["dueDate"]).toBeUndefined();
      for (const k of Object.keys(r.facts)) expect(KNOWN_FACTS).toContain(k);
      for (const w of ["invoiceNotRead", "contactNotRead", "noEmailAddress"]) expect(r.facts[w]).toBeUndefined();
      for (const v of Object.values(d.facts)) {
        if (typeof v !== "string") continue;
        expect(v.length).toBeLessThanOrEqual(200);
        expect(wellFormed(v)).toBe(true);
      }
    }
  });

  it("R1: a long address cannot cut later recipients or the (+N) count off emailTo", async () => {
    for (const long of ["a".repeat(250) + "@x.example", "\u{1F600}".repeat(100) + "@x"]) {
      const persons = ["p1@x.example", "p2@x.example", "p3@x.example", "p4@x.example"].map((EmailAddress) => ({
        EmailAddress,
        IncludeInEmails: true,
      }));
      const out = await emailInvoiceDisplay(req(), fakeLookup(invoice(), contact({ EmailAddress: long, ContactPersons: persons })));
      const r = render(out.summary);
      const d = toContractDisplay({
        operationId: OP,
        headline: r.headline,
        method: "POST",
        path: `/api.xro/2.0/Invoices/${INVOICE_ID}/Email`,
        facts: r.facts,
      });
      const v = d.facts["emailTo"];
      expect(typeof v).toBe("string");
      expect((v as string).endsWith(" (+2)")).toBe(true);
      expect((v as string).length).toBeLessThanOrEqual(200);
      expect(wellFormed(v as string)).toBe(true);
    }
  });

  async function emailToOf(primary: string, included: string[]): Promise<string> {
    const persons = included.map((EmailAddress) => ({ EmailAddress, IncludeInEmails: true }));
    const out = await emailInvoiceDisplay(req(), fakeLookup(invoice(), contact({ EmailAddress: primary, ContactPersons: persons })));
    return out.summary?.["emailTo"] as string;
  }

  it("R6a: distinct addresses sharing a 56-unit prefix both count (dedupe before the cut)", async () => {
    const p = "p".repeat(56);
    const v = await emailToOf("", [`${p}1@x`, `${p}2@x`]);
    expect(v.split(", ")).toEqual([`${p}…`, `${p}…`]);
  });

  it("R6b: the (+N) count comes from the uncut distinct addresses", async () => {
    const p = "p".repeat(60);
    const v = await emailToOf(`${"a".repeat(60)}@x`, [`${"b".repeat(60)}@x`, `${"c".repeat(60)}@x`, `${p}1@x`, `${p}2@x`]);
    expect(v.endsWith(" (+2)")).toBe(true);
    expect(v.split(", ")).toHaveLength(3);
  });

  it("R6c: exact duplicates of the uncut address still count once", async () => {
    const long = `${"d".repeat(70)}@x.example`;
    expect(await emailToOf(long, [long, long, "e@x.example"])).toBe(`${"d".repeat(56)}…, e@x.example`);
  });

  it("R2: a blank string InvoiceNumber is still shown; a non-string one is not", async () => {
    for (const InvoiceNumber of ["", "   "]) {
      const out = await emailInvoiceDisplay(req(), fakeLookup(invoice({ InvoiceNumber }), contact()));
      expect(out.summary?.["invoiceNumber"]).toBe(InvoiceNumber);
      expect(render(out.summary).facts["invoiceNumber"]).toBe(InvoiceNumber);
    }
    for (const InvoiceNumber of [42, undefined]) {
      const out = await emailInvoiceDisplay(req(), fakeLookup(invoice({ InvoiceNumber }), contact()));
      expect(out.summary?.["invoiceNumber"]).toBeUndefined();
    }
  });

  it("R7: a throwing lookup makes the hook reject as a whole", async () => {
    await expect(emailInvoiceDisplay(req(), fakeLookup())).rejects.toThrow();
    await expect(emailInvoiceDisplay(req(), fakeLookup(invoice()))).rejects.toThrow();
  });

  it("10: dueDate from DueDateString, then from /Date(ms)/, else omitted", async () => {
    const from = async (over: Record<string, unknown>) =>
      (await facts(fakeLookup(invoice(over), contact())))["dueDate"];
    expect(await from({ DueDateString: "2026-01-15T00:00:00", DueDate: "/Date(1767139200000+0000)/" })).toBe("2026-01-15");
    expect(await from({ DueDateString: undefined, DueDate: "/Date(1767139200000+0000)/" })).toBe("2025-12-31");
    expect(await from({ DueDateString: "soon", DueDate: "/Date(1767139200000)/" })).toBe("2025-12-31");
    expect(await from({ DueDateString: undefined, DueDate: undefined })).toBeUndefined();
    expect(await from({ DueDateString: "31/12/2025", DueDate: "tomorrow" })).toBeUndefined();
    expect(await from({ DueDateString: undefined, DueDate: "/Date(99999999999999999999)/" })).toBeUndefined();
  });

  it("currency is shown only as 3 capitals; total only as a finite number", async () => {
    const f = await facts(fakeLookup(invoice({ CurrencyCode: "aud", Total: "1234.50" }), contact()));
    expect(f["currency"]).toBeUndefined();
    expect(f["total"]).toBeUndefined();
  });
});
