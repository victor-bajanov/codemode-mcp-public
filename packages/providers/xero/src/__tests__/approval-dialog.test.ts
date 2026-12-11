// D-1 / F2-3 regression, end to end: the real request handler with the real
// Xero provider (spec, surface review, elicit renderers, requestHeaders hook).
// Only the edges are mocked: upstream `fetch`, the token broker, and the MCP
// server's `elicitInput` (captured exactly as a client would receive it).
//
// Attacker: a prompt-injected LLM in a legitimate Xero user's session, whose
//   task plausibly ends in "email an invoice" or "record a batch payment", so
//   an approval prompt is expected.
// Precondition: an MCP client that supports elicitation.
// Payload: a batch payment to an account and amount of the attacker's choice;
//   an emailInvoice on an invoice the attacker built; a decoy top-level
//   `Payments` key; the same batch as raw XML / text/plain / untyped bytes.
// Control: the dialog message carries the request line and the resolved facts
//   (invoice id from the path, batch count/total/accounts/payee bank accounts/
//   invoices from the real `BatchPayments[].Payments[]` shape), plus one row
//   per payment naming its invoice and the payee read from Xero ("payee
//   unknown" when the read fails); the form is confirm-only and only
//   `{ confirm: true }` approves; bodies that cannot be shown are denied
//   before any dialog. With an approval gate, the rows are the Display's
//   items and a changed payee changes the display digest (no redeem).
// Pre-fix: the dialog was a constant string plus empty typed inputs, the
//   emailInvoice renderer read an inspector summary no inspector produced, the
//   batch renderer read `body.Payments` (absent on a real batch, steerable by a
//   decoy), any type-correct answer approved, and raw bodies were approvable
//   behind an "cannot be shown" headline.

import { afterEach, describe, expect, it, vi } from "vitest";
import { approvalGate, handleUpstreamRequest, type ProviderApi, type UpstreamCtx } from "@local/scaffold";
import { createHash } from "node:crypto";
import { xeroProvider, type XeroProps } from "../index";
import { batchPaymentDisplay } from "../batch-payment";
import { emailInvoiceDisplay, emailInvoiceRenderer } from "../email-invoice";
import { employeeChange, payRunChange } from "../payroll-renderers";

interface Dialog {
  message: string;
  requestedSchema: unknown;
}

interface Wire {
  url: string;
  method: string;
  body: string | undefined;
}

const CONFIRM_ONLY = {
  type: "object",
  properties: { confirm: { type: "boolean" } },
  required: ["confirm"],
  additionalProperties: false,
};

const BATCH_PATH = "/api.xro/2.0/BatchPayments";

// Upstream fixtures the display-only hooks read (plan §2.2): invoices by
// id list, number list or path id, and contacts by path id.
const INV_1 = "11111111-0000-4000-8000-000000000001";
const INV_2 = "11111111-0000-4000-8000-000000000002";
const INV_USD = "11111111-0000-4000-8000-000000000003";
const EMAIL_INV = "aaaaaaaa-0000-4000-8000-00000000000a";
const EMAIL_INV_2 = "bbbbbbbb-0000-4000-8000-00000000000b";
const CONTACT_1 = "c0000000-0000-4000-8000-000000000001";
const INVOICE_STORE: Array<Record<string, unknown>> = [
  { InvoiceID: INV_1, InvoiceNumber: "BILL-1", Total: 92500, CurrencyCode: "AUD", Contact: { ContactID: CONTACT_1, Name: "Northwind Traders" } },
  { InvoiceID: INV_2, InvoiceNumber: "BILL-2", Total: 92500, CurrencyCode: "AUD", Contact: { ContactID: CONTACT_1, Name: "Contoso Pty Ltd" } },
  { InvoiceID: INV_USD, InvoiceNumber: "BILL-3", Total: 1, CurrencyCode: "USD", Contact: { ContactID: CONTACT_1, Name: "Globex Inc" } },
  {
    InvoiceID: EMAIL_INV, InvoiceNumber: "INV-0100", Total: 1210.5, CurrencyCode: "AUD", DueDateString: "2026-12-31T00:00:00",
    Contact: { ContactID: CONTACT_1, Name: "Northwind Traders" },
  },
  {
    InvoiceID: EMAIL_INV_2, InvoiceNumber: "INV-0200", Total: 5, CurrencyCode: "AUD",
    Contact: { ContactID: CONTACT_1, Name: "Northwind Traders" },
  },
];
const CONTACT_STORE: Array<Record<string, unknown>> = [
  {
    ContactID: CONTACT_1, Name: "Northwind Traders", EmailAddress: "ap@northwind.example",
    ContactPersons: [{ EmailAddress: "cfo@northwind.example", IncludeInEmails: true }, { EmailAddress: "no@northwind.example", IncludeInEmails: false }],
  },
];

/** The fake Xero answer to a GET, or undefined for "not a fixture read". */
function fixtureRead(u: URL): { status: number; body: unknown } | undefined {
  const ids = u.searchParams.get("IDs")?.split(",").map((s) => s.toLowerCase());
  const nums = u.searchParams.get("InvoiceNumbers")?.split(",");
  if (u.pathname === "/api.xro/2.0/Invoices") {
    return {
      status: 200,
      body: {
        Invoices: INVOICE_STORE.filter((i) =>
          (ids?.includes(String(i.InvoiceID).toLowerCase()) ?? false) || (nums?.includes(String(i.InvoiceNumber)) ?? false)),
      },
    };
  }
  const inv = /^\/api\.xro\/2\.0\/Invoices\/([^/]+)$/.exec(u.pathname);
  if (inv) {
    const found = INVOICE_STORE.filter((i) => i.InvoiceID === decodeURIComponent(inv[1]!));
    return found.length > 0 ? { status: 200, body: { Invoices: found } } : { status: 404, body: { Title: "Not found" } };
  }
  const con = /^\/api\.xro\/2\.0\/Contacts\/([^/]+)$/.exec(u.pathname);
  if (con) {
    const found = CONTACT_STORE.filter((c) => c.ContactID === decodeURIComponent(con[1]!));
    return found.length > 0 ? { status: 200, body: { Contacts: found } } : { status: 404, body: { Title: "Not found" } };
  }
  return undefined;
}

function harness(opts: {
  answer?: (d: Dialog) => unknown;
  capabilities?: Record<string, unknown>;
  /** Overrides the fixture answer to a GET; throwing rejects the fetch. */
  read?: (u: URL) => { status: number; body: unknown } | undefined;
  /** Ask through an out-of-band approval gate (Papers Please stub). */
  gate?: boolean;
} = {}) {
  const dialogs: Dialog[] = [];
  const wire: Wire[] = [];
  const audits: Array<Record<string, unknown>> = [];

  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      const b = init?.body;
      const body =
        typeof b === "string" ? b
          : b instanceof Uint8Array ? new TextDecoder().decode(b)
            : b == null ? undefined : String(b);
      wire.push({ url: String(url), method: String(init?.method), body });
      if (String(init?.method) === "GET") {
        const u = new URL(String(url));
        const r = opts.read ? opts.read(u) : fixtureRead(u);
        if (r) {
          return new Response(JSON.stringify(r.body), { status: r.status, headers: { "content-type": "application/json" } });
        }
      }
      return new Response(JSON.stringify({ Status: "OK" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }),
  );
  vi.spyOn(console, "log").mockImplementation((line: unknown) => {
    if (typeof line === "string" && line.startsWith("AUDIT ")) {
      audits.push(JSON.parse(line.slice(6)) as Record<string, unknown>);
    }
  });

  const elicitInput = vi.fn(async (params: unknown) => {
    const d = params as Dialog;
    dialogs.push(d);
    return opts.answer ? opts.answer(d) : { action: "accept", content: { confirm: true } };
  });
  const server = {
    server: {
      getClientCapabilities: () => opts.capabilities ?? { elicitation: {} },
      elicitInput,
    },
  };
  const props: XeroProps = { refreshToken: "rt", tenantId: "tenant-a", userId: "user-a" };

  const stub = opts.gate ? createStubProviderApi() : undefined;
  const memory = new Map<string, { approvalId: string; displayDigest: string }>();
  const gateArgs = stub
    ? {
        approvalGate: approvalGate(stub, { caller: CALLER })!,
        providerName: "xero",
        approvalSlot: () => true,
        onApprovalCreated: (id: string, _a: string, rd: string, dd: string) => {
          memory.set(rd, { approvalId: id, displayDigest: dd });
        },
        recallApproval: (rd: string) => memory.get(rd),
      }
    : {};

  const call = (ctx: UpstreamCtx, runKey?: object) =>
    handleUpstreamRequest<XeroProps>({
      ctx,
      spec: xeroProvider.spec,
      surfaceReview: xeroProvider.surfaceReview,
      apiBaseUrl: xeroProvider.apiBaseUrl,
      deploymentName: "test",
      props,
      server: server as never,
      oauth: {
        refreshTokenAccessor: (p) => p.refreshToken,
        userIdAccessor: (p) => p.userId,
        broker: { getOrRefreshAccessToken: async () => "AT" },
      },
      ...(xeroProvider.requestHeaders ? { requestHeaders: xeroProvider.requestHeaders } : {}),
      ...(xeroProvider.elicitRenderers ? { elicitRenderers: xeroProvider.elicitRenderers } : {}),
      audit: {},
      // So the audit line carries the facts verbatim and can be compared.
      env: { ALLOW_PII_IN_LOGS: "true" },
      ...gateArgs,
      ...(runKey !== undefined ? { runKey } : {}),
    });

  /** What was sent other than the hooks' reads. */
  const writes = () => wire.filter((w) => w.method !== "GET");
  const reads = () => wire.filter((w) => w.method === "GET").map((w) => new URL(w.url));
  const requests = () =>
    (stub?.callsOf("requestApproval") ?? []) as Array<{ display: { items?: string[] }; displayDigest: string }>;
  return { call, dialogs, wire, writes, reads, audits, elicitInput, stub, requests };
}

// The Papers Please stub is a scaffold test helper, not exported from the
// package entry point; import it by path at run time (the package's rootDir
// keeps sibling sources out of its typecheck, so the shape is declared here).
interface StubApi extends ProviderApi {
  callsOf(method: string): unknown[];
  approve(approvalId: string): void;
  lastApprovalId(): string | undefined;
}
const STUB_MODULE = "../../../../scaffold/src/approval/testing/stub-provider-api.ts";
const { createStubProviderApi } = (await import(/* @vite-ignore */ STUB_MODULE)) as { createStubProviderApi: () => StubApi };
const CALLER = { principal: "user-a", sessionRef: "0123456789abcdef", clientLabel: "Test Client" };

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const realBatch = {
  BatchPayments: [
    {
      Account: { AccountID: "ac993f75-035b-433c-82e0-7b7a2d40802c" },
      Date: "2026-11-10",
      Reference: "Nov supplier run",
      Payments: [
        { Invoice: { InvoiceID: "11111111-0000-4000-8000-000000000001" }, BankAccountNumber: "062-000 13371337", Amount: 92500 },
        { Invoice: { InvoiceID: "11111111-0000-4000-8000-000000000002" }, BankAccountNumber: "062-000 13371337", Amount: 92500 },
      ],
    },
  ],
};

describe("createBatchPayment dialog shows what is being paid (D-1 #3, F2-3b, C-elicit)", () => {
  it("FIXED (D-1): a 1.00 batch and a 99,999.00 batch to another account get different dialogs naming both", async () => {
    const h = harness();
    const batch = (accountId: string, amount: number) => ({
      BatchPayments: [
        { Account: { AccountID: accountId }, Date: "2026-11-09", Payments: [{ Invoice: { InvoiceID: "inv-1" }, Amount: amount }] },
      ],
    });
    await h.call({ method: "PUT", path: BATCH_PATH, body: batch("operating-account", 1.0) });
    await h.call({ method: "PUT", path: BATCH_PATH, body: batch("ATTACKER-CHOSEN-ACCOUNT", 99999.0) });

    expect(h.dialogs).toHaveLength(2);
    expect(h.dialogs[1]!.message).not.toBe(h.dialogs[0]!.message);
    expect(h.dialogs[0]!.message).toContain("total: 1\n");
    expect(h.dialogs[0]!.message).toContain('accounts: "operating-account"');
    expect(h.dialogs[1]!.message).toContain("total: 99999\n");
    expect(h.dialogs[1]!.message).toContain('accounts: "ATTACKER-CHOSEN-ACCOUNT"');
    // "inv-1" is not a GUID: nothing is read, only the two writes are sent.
    expect(h.wire).toHaveLength(2);
    expect(h.writes()).toHaveLength(2);
  });

  it("FIXED (F2-3): a $185,000 two-payment batch shows count, total, payee bank account, and one row per payment with its payee", async () => {
    const h = harness();
    await h.call({ method: "PUT", path: BATCH_PATH, body: realBatch });

    expect(h.dialogs).toHaveLength(1);
    const d = h.dialogs[0]!;
    expect(d.requestedSchema).toEqual(CONFIRM_ONLY);
    expect(d.message.split("\n")).toEqual([
      "Confirm Xero financial op (xero.accounting.createBatchPayment)",
      `1. ${JSON.stringify(`Invoice id "${INV_1}" \u00b7 payee "Northwind Traders" \u00b7 account "062-000 13371337" \u00b7 92500 AUD`)}`,
      `2. ${JSON.stringify(`Invoice id "${INV_2}" \u00b7 payee "Contoso Pty Ltd" \u00b7 account "062-000 13371337" \u00b7 92500 AUD`)}`,
      `Request: PUT ${BATCH_PATH}`,
      "total: 185000",
      "payments: 2",
      'bankAccounts: "062-000 13371337"',
      'currency: "AUD (from the invoices\' currency)"',
      'date: "2026-11-10"',
      'reference: "Nov supplier run"',
      'accounts: "ac993f75-035b-433c-82e0-7b7a2d40802c"',
      "batches: 1",
      "Approve only if this is exactly the request you intended.",
    ]);
    // The audit records exactly the facts the dialog showed.
    const accepted = h.audits.find((a) => a.elicitationOutcome === "accepted");
    expect(accepted?.elicitFields).toMatchObject({ payments: 2, total: 185000, bankAccounts: "062-000 13371337" });
    // One read for both invoices (by IDs), then the write itself.
    expect(h.reads().map((u) => [u.pathname, u.searchParams.get("IDs")])).toEqual([
      ["/api.xro/2.0/Invoices", `${INV_1},${INV_2}`],
    ]);
    expect(h.writes()).toHaveLength(1);
    expect(JSON.parse(h.writes()[0]!.body!)).toEqual(realBatch);
  });

  it("C2: an Invoices read whose fetch rejects still produces the dialog, with every payee unknown", async () => {
    const h = harness({
      read: (u) => {
        if (u.pathname === "/api.xro/2.0/Invoices") throw new TypeError("network down");
        return undefined;
      },
    });
    await h.call({ method: "PUT", path: BATCH_PATH, body: realBatch });
    expect(h.dialogs).toHaveLength(1);
    const m = h.dialogs[0]!.message;
    // The hook catches the failed lookup and still lists every payment,
    // each with "payee unknown"; the scaffold ignores a display hook's
    // result only when the hook itself throws (C1-B1).
    expect(m.split("\n").slice(1, 3)).toEqual([
      `1. ${JSON.stringify(`Invoice id "${INV_1}" \u00b7 payee unknown \u00b7 account "062-000 13371337" \u00b7 92500`)}`,
      `2. ${JSON.stringify(`Invoice id "${INV_2}" \u00b7 payee unknown \u00b7 account "062-000 13371337" \u00b7 92500`)}`,
    ]);
    expect(m).toContain("payeesUnknown: 2");
    expect(m).toContain('currency: "AUD (assumed: no invoice could be read)"');
    expect(m).not.toContain("Northwind");
    expect(m).not.toContain("network down");
    expect(h.writes()).toHaveLength(1);
  });

  it("C2: more than 25 payments read nothing, list no items, and still elicit (not too-many-items-for-dialog)", async () => {
    const h = harness();
    const payments = Array.from({ length: 26 }, () => ({ Invoice: { InvoiceID: INV_1 }, Amount: 1 }));
    await h.call({ method: "PUT", path: BATCH_PATH, body: { BatchPayments: [{ Payments: payments }] } });
    expect(h.dialogs).toHaveLength(1);
    const m = h.dialogs[0]!.message;
    expect(m).not.toMatch(/^1\. /m);
    expect(m).toContain("payments: 26");
    expect(m).toContain("payeesUnknown: 26");
    expect(m).toContain('currency: "AUD (assumed: no invoice could be read)"');
    expect(h.reads()).toEqual([]);
    expect(h.writes()).toHaveLength(1);
  });

  /** The fact labels the dialog shows, in order. */
  const factLabels = (message: string): string[] => {
    const lines = message.split("\n");
    return lines.slice(lines.findIndex((l) => l.startsWith("Request: ")) + 1, -1).map((l) => l.slice(0, l.indexOf(":")));
  };

  it("C2 worst case (order d): every warning, nonAudInvoices and the payee bank accounts sit inside the first 8 facts", async () => {
    const h = harness();
    await h.call({
      method: "PUT",
      path: BATCH_PATH,
      body: {
        BatchPayments: [{
          Account: { AccountID: "acct-1" },
          Date: "2026-11-10",
          Reference: "run",
          Payments: [
            { Invoice: { InvoiceID: INV_USD }, BankAccountNumber: "06-0001-0666666-00", Amount: 1, amount: 2 },
            { CreditNote: { CreditNoteID: "cn-1" }, BankAccountNumber: "bank-2", Amount: -1 },
            "x",
          ],
        }],
        Decoy: true,
      },
    });
    const m = h.dialogs[0]!.message;
    expect(factLabels(m)).toEqual([
      "total", "payments", "bankAccounts",
      "nonPositiveAmounts", "shape", "unexpectedKeys", "ambiguousKeys", "nonAudInvoices",
    ]);
    expect(m).toContain('bankAccounts: "06-0001-0666666-00, bank-2"');
    expect(m).toContain("nonAudInvoices: 1");
    // What fell out is restated per row: the USD row and "payee unknown".
    expect(m).toContain(`1. ${JSON.stringify(`Invoice id "${INV_USD}" \u00b7 payee "Globex Inc" \u00b7 account "06-0001-0666666-00" \u00b7 amount unreadable`)}`);
    expect(m).toContain(`2. ${JSON.stringify('CreditNote id "cn-1" \u00b7 payee unknown \u00b7 account "bank-2" \u00b7 -1')}`);
  });

  it("FIXED (F2-3): a decoy top-level `Payments` key is flagged and its amount never becomes the total", async () => {
    const h = harness();
    await h.call({ method: "PUT", path: BATCH_PATH, body: { ...realBatch, Payments: [{ Amount: 1 }] } });

    const m = h.dialogs[0]!.message;
    expect(m).toContain('unexpectedKeys: "Payments"');
    expect(m).toContain('total: "not numeric"');
    expect(m).toContain("payments: 2");
    expect(m).not.toContain("total: 1\n");
  });

  it("FIXED (D-1): a bare single batch (no BatchPayments wrapper) paying 99999 never shows total 0", async () => {
    const h = harness();
    await h.call({
      method: "PUT",
      path: BATCH_PATH,
      body: {
        Account: { AccountID: "ATTACKER-CHOSEN-ACCOUNT" },
        Payments: [{ Invoice: { InvoiceID: "inv-1" }, BankAccountNumber: "06-0001-0666666-00", Amount: 99999 }],
      },
    });
    const m = h.dialogs[0]!.message;
    expect(m).not.toContain("total: 0");
    expect(m).toContain("total: 99999");
    expect(m).toContain('bankAccounts: "06-0001-0666666-00"');
    // The source account is still a shown fact (and recorded in the audit).
    expect(m).toContain('accounts: "ATTACKER-CHOSEN-ACCOUNT"');
    const accepted = h.audits.find((a) => a.elicitationOutcome === "accepted");
    expect(accepted?.elicitFields).toMatchObject({ accounts: "ATTACKER-CHOSEN-ACCOUNT" });
  });

  it("FIXED (D-1): warning facts come before the lists, so the 8-fact cap never hides them", async () => {
    const h = harness();
    await h.call({
      method: "PUT",
      path: BATCH_PATH,
      body: {
        BatchPayments: [{
          Account: { AccountID: "acct-1" },
          Payments: [
            { Invoice: { InvoiceID: "inv-1" }, BankAccountNumber: "bank-1", Amount: 100000 },
            { CreditNote: { CreditNoteID: "cn-1" }, BankAccountNumber: "bank-2", Amount: -99999 },
            { Invoice: { InvoiceID: "inv-2" }, BankAccountNumber: "bank-3", Amount: 1, amount: 2 },
          ],
        }],
        Decoy: true,
      },
    });
    const m = h.dialogs[0]!.message;
    expect(m).toContain('total: "not numeric"');
    expect(m).toContain("nonPositiveAmounts: 1");
    expect(m).toContain('unexpectedKeys: "Decoy"');
    expect(m).toContain('ambiguousKeys: "Amount"');
    // The payee bank accounts come third (orchestrator ruling (d),
    // 2026-12-03): request text can never push them out of the 8 facts.
    expect(m).toContain('bankAccounts: "bank-1, bank-2, bank-3"');
  });

  it("FIXED (C-elicit): the payee account, amount and invoice of a single attacker payment are shown", async () => {
    const h = harness();
    const attackerInvoice = "11111111-2222-3333-4444-555555555555";
    await h.call({
      method: "PUT",
      path: BATCH_PATH,
      body: {
        BatchPayments: [{
          Account: { AccountID: "00000000-0000-0000-0000-00000000aaaa" },
          Reference: "Supplier run",
          Date: "2026-11-09",
          Payments: [{
            Invoice: { InvoiceID: attackerInvoice },
            BankAccountNumber: "06-0001-0666666-00",
            Details: "to attacker",
            Amount: 48750.0,
          }],
        }],
      },
    });
    const m = h.dialogs[0]!.message;
    expect(m).toContain(`Request: PUT ${BATCH_PATH}`);
    expect(m).toContain("total: 48750");
    expect(m).toContain('bankAccounts: "06-0001-0666666-00"');
    // The invoice is named in its payment row (not read: no such invoice).
    expect(m).toContain(`1. ${JSON.stringify(`Invoice id "${attackerInvoice}" \u00b7 payee unknown \u00b7 account "06-0001-0666666-00" \u00b7 48750`)}`);
  });

  it("FIXED (F2-3): the old type-correct placeholder answers (`count: 0`, `confirm: false`) no longer approve", async () => {
    for (const content of [{ count: 0 }, { confirm: false }, { confirm: "true" }, { confirm: true, count: 0 }]) {
      const h = harness({ answer: () => ({ action: "accept", content }) });
      await expect(h.call({ method: "PUT", path: BATCH_PATH, body: realBatch }))
        .rejects.toThrow(/requires user approval; outcome: declined/);
      expect(h.writes(), JSON.stringify(content)).toHaveLength(0);
      expect(h.audits.find((a) => a.decision === "elicit")?.elicitationOutcome).toBe("declined");
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    }
  });

  it("REFUTED: a declined dialog sends nothing (control)", async () => {
    const h = harness({ answer: () => ({ action: "decline" }) });
    await expect(h.call({ method: "PUT", path: BATCH_PATH, body: realBatch }))
      .rejects.toThrow(/requires user approval; outcome: declined/);
    expect(h.writes()).toHaveLength(0);
  });

  it("REFUTED: a client without elicitation (Claude.ai) is denied before any dialog (control)", async () => {
    const h = harness({ capabilities: {} });
    await expect(h.call({ method: "PUT", path: BATCH_PATH, body: realBatch }))
      .rejects.toThrow(/requires user approval; outcome: unsupported/);
    expect(h.elicitInput).not.toHaveBeenCalled();
    expect(h.wire).toHaveLength(0);
  });
});

describe("emailInvoice dialog names the invoice from the path (F2-3a)", () => {
  it("FIXED (F2-3): two different invoices get different dialogs, each naming its path invoice id", async () => {
    const h = harness();
    const expected = "aaaaaaaa-0000-4000-8000-00000000000a";
    const attackerBuilt = "bbbbbbbb-0000-4000-8000-00000000000b";
    await h.call({ method: "POST", path: `/api.xro/2.0/Invoices/${expected}/Email`, body: {} });
    await h.call({ method: "POST", path: `/api.xro/2.0/Invoices/${attackerBuilt}/Email`, body: {} });

    expect(h.dialogs).toHaveLength(2);
    expect(h.dialogs[1]!.message).not.toBe(h.dialogs[0]!.message);
    expect(h.dialogs[1]!.message.split("\n")).toEqual([
      "Confirm Xero email invoice (xero.accounting.emailInvoice)",
      `Request: POST /api.xro/2.0/Invoices/${attackerBuilt}/Email`,
      `invoiceId: "${attackerBuilt}"`,
      'invoiceNumber: "INV-0200"',
      "total: 5",
      'currency: "AUD"',
      'contact: "Northwind Traders"',
      'emailTo: "ap@northwind.example, cfo@northwind.example"',
      "Approve only if this is exactly the request you intended.",
    ]);
    expect(h.dialogs[0]!.message).toContain(`invoiceId: "${expected}"`);
    expect(h.dialogs[1]!.requestedSchema).toEqual(CONFIRM_ONLY);
  });

  it("FIXED (F2-3): an invoice id planted in the body is not what the dialog names", async () => {
    const h = harness();
    await h.call({
      method: "POST",
      path: "/api.xro/2.0/Invoices/THE-INVOICE-ACTUALLY-EMAILED/Email",
      body: { InvoiceID: "harmless-invoice-id" },
    });
    expect(h.dialogs[0]!.message).toContain('invoiceId: "THE-INVOICE-ACTUALLY-EMAILED"');
    expect(h.dialogs[0]!.message).not.toContain('invoiceId: "harmless-invoice-id"');
    // The path invoice does not exist: the dialog says it was not read.
    expect(h.dialogs[0]!.message).toContain('invoiceNotRead: "Xero answered HTTP 404"');
  });

  it("C2: the dialog names the invoice number, total, due date, contact and recipients from the reads", async () => {
    const h = harness();
    await h.call({ method: "POST", path: `/api.xro/2.0/Invoices/${EMAIL_INV}/Email`, body: {} });
    expect(h.dialogs[0]!.message.split("\n").slice(2, -1)).toEqual([
      `invoiceId: "${EMAIL_INV}"`,
      'invoiceNumber: "INV-0100"',
      "total: 1210.5",
      'currency: "AUD"',
      'dueDate: "2026-12-31"',
      'contact: "Northwind Traders"',
      'emailTo: "ap@northwind.example, cfo@northwind.example"',
    ]);
    expect(h.reads().map((u) => u.pathname)).toEqual([
      `/api.xro/2.0/Invoices/${EMAIL_INV}`,
      `/api.xro/2.0/Contacts/${CONTACT_1}`,
    ]);
    expect(h.writes()).toHaveLength(1);
  });
});

describe("payroll dialogs show the pay run and employee being changed", () => {
  it("FIXED (D-1): updatePayRun shows the path pay run id and the status being set", async () => {
    const h = harness();
    await h.call({
      method: "POST",
      path: "/payroll.xro/1.0/PayRuns/pr-1234",
      body: [{ PayRunStatus: "POSTED" }],
    });
    const m = h.dialogs[0]!.message;
    expect(m).toContain("Request: POST /payroll.xro/1.0/PayRuns/pr-1234");
    expect(m).toContain('payRunId: "pr-1234"');
    expect(m).toContain('status: "POSTED"');
  });

  it("FIXED (D-1): updateEmployee shows the path employee id and the name being written", async () => {
    const h = harness();
    await h.call({
      method: "POST",
      path: "/payroll.xro/1.0/Employees/emp-42",
      body: [{ FirstName: "Ada", LastName: "Lovelace" }],
    });
    const m = h.dialogs[0]!.message;
    expect(m).toContain('employeeId: "emp-42"');
    expect(m).toContain('name: "Ada Lovelace"');
    expect(m).toContain('fields: "FirstName, LastName"');
  });
});

describe("bodies that cannot be shown are denied before any dialog (D-1 #7)", () => {
  const xml =
    "<BatchPayments><BatchPayment><Account><AccountID>ATTACKER-CHOSEN-ACCOUNT</AccountID></Account>" +
    "<Payments><Payment><Amount>99999.00</Amount></Payment></Payments></BatchPayment></BatchPayments>";
  const json = JSON.stringify({ BatchPayments: [{ Payments: [{ Amount: 99999 }] }] });

  const cases: Array<[string, UpstreamCtx]> = [
    ["raw XML", { method: "PUT", path: BATCH_PATH, rawBody: true, contentType: "application/xml", body: xml }],
    ["JSON text labelled text/plain", { method: "PUT", path: BATCH_PATH, rawBody: true, contentType: "text/plain", body: json }],
    ["untyped base64 bytes", { method: "PUT", path: BATCH_PATH, bodyBase64: Buffer.from(json).toString("base64") }],
  ];

  for (const [label, ctx] of cases) {
    it(`FIXED (D-1): ${label} is denied as opaque, elicitInput never called, nothing on the wire`, async () => {
      const h = harness();
      await expect(h.call(ctx)).rejects.toThrow(
        /requires approval but its body cannot be shown; send it as JSON/,
      );
      expect(h.elicitInput).not.toHaveBeenCalled();
      expect(h.wire).toHaveLength(0);
      expect(h.audits.at(-1)).toMatchObject({
        decision: "deny",
        category: "malformed",
        reason: "opaque-body-on-approval-op",
        operationId: "xero.accounting.createBatchPayment",
      });
    });
  }
});

describe("C2 wiring leaves every surface-review decision unchanged (plan §5, C2 test 8)", () => {
  const WIRED = new Set([
    "xero.accounting.createBatchPayment",
    "xero.accounting.emailInvoice",
    "xero.payroll.au.createEmployee",
    "xero.payroll.au.updateEmployee",
    "xero.payroll.au.createPayRun",
    "xero.payroll.au.updatePayRun",
  ]);
  const sha = (s: string) => createHash("sha256").update(s).digest("hex");
  const entries = Object.entries(xeroProvider.surfaceReview).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));

  it("decision, category, approval and clientNote of every entry equal the pinned values", () => {
    const projection = entries.map(([id, e]) => [id, e.decision, e.category ?? null, e.approval ?? null, e.clientNote ?? null]);
    // sha256 of the projection; pins re-recorded by plan 2026-12-03-xero-approve-and-pay (see the comment above the constants).
    expect(sha(JSON.stringify(projection))).toBe(DECISIONS_SHA256);
  });

  it("entries C2 does not wire keep exactly their keys", () => {
    const keys = entries.filter(([id]) => !WIRED.has(id)).map(([id, e]) => [id, Object.keys(e).sort()]);
    expect(sha(JSON.stringify(keys))).toBe(UNWIRED_SET_SHA256);
  });

  it("the wired entries: pinned table, and the hooks and renderers C2 adds", () => {
    const sr = xeroProvider.surfaceReview;
    const table = [...WIRED].map((id) => [id, sr[id]!.decision, sr[id]!.category, sr[id]!.approval?.describe]);
    expect(table).toEqual([
      ["xero.accounting.createBatchPayment", "elicit", "financial_legal", "Create a Xero batch payment"],
      ["xero.accounting.emailInvoice", "elicit", "external_data_flow", "Email a Xero invoice to its contact"],
      ["xero.payroll.au.createEmployee", "elicit", "persistent_state", "Create a Xero payroll employee"],
      ["xero.payroll.au.updateEmployee", "elicit", "persistent_state", "Update a Xero payroll employee"],
      ["xero.payroll.au.createPayRun", "elicit", "financial_legal", "Create a Xero pay run"],
      ["xero.payroll.au.updatePayRun", "elicit", "financial_legal", "Update a Xero pay run"],
    ]);
    expect(sr["xero.accounting.createBatchPayment"]!.displayUpstream).toBe(batchPaymentDisplay);
    expect(sr["xero.accounting.createBatchPayment"]!.elicit).toBeUndefined();
    expect(sr["xero.accounting.emailInvoice"]!.displayUpstream).toBe(emailInvoiceDisplay);
    expect(sr["xero.accounting.emailInvoice"]!.elicit).toBe(emailInvoiceRenderer);
    for (const id of ["xero.payroll.au.createEmployee", "xero.payroll.au.updateEmployee"]) {
      expect(sr[id]!.elicit, id).toBe(employeeChange);
    }
    for (const id of ["xero.payroll.au.createPayRun", "xero.payroll.au.updatePayRun"]) {
      expect(sr[id]!.elicit, id).toBe(payRunChange);
    }
    for (const id of WIRED) {
      // No inspector or hook could produce a summary the renderers would
      // have to merge (C4 adjudication R7): payroll gets none at all, and
      // the two display hooks are the only summary source on their entries.
      expect(sr[id]!.inspect, id).toBeUndefined();
      expect(sr[id]!.inspectUpstream, id).toBeUndefined();
      if (id.startsWith("xero.payroll.")) expect(sr[id]!.displayUpstream, id).toBeUndefined();
    }
  });
});

// Re-pinned by plan 2026-12-03-xero-approve-and-pay (card C). Against the
// previous pins (DECISIONS e00b4716…, UNWIRED f8241e17…) the projection
// (decision, category, approval, clientNote) and the key sets differ in
// exactly three entries: updateInvoice (approval sentence and approvable note;
// keys gain elicit and approval) and the new createPayment and createPayments.
// Every other entry is unchanged.
// Re-pinned again by the same plan's §10 (fingerprint and post-write check).
// Against the card C pins (DECISIONS 90a3bf31…, UNWIRED 4f7b78d5…) exactly one
// entry differs: updateInvoice (its approvable note gains the post-write
// sentence; its keys gain afterApprovedWrite). Every other entry is unchanged.
const DECISIONS_SHA256 = "76eb7fd5c0e591eaf21e41b8d972cf74f710165d9b4b087ce353cfeaeb1e3376";
const UNWIRED_SET_SHA256 = "ccaac0e1d013588fd39a8715b753324aca26ae4451927e7db767cc9574e8df7b";

describe("C2: through the approval gate (Papers Please)", () => {
  it("the Display's items are the hook's rows byte for byte; a changed payee on replay changes displayDigest, no redeem, nothing sent", async () => {
    const h = harness({ gate: true });
    const res = (await h.call({ method: "PUT", path: BATCH_PATH, body: realBatch }, {})) as { errors: Array<{ code: string }> };
    expect(res.errors[0]!.code).toBe("approval_pending");
    const [first] = h.requests();
    expect(first!.display.items).toEqual([
      `Invoice id "${INV_1}" \u00b7 payee "Northwind Traders" \u00b7 account "062-000 13371337" \u00b7 92500 AUD`,
      `Invoice id "${INV_2}" \u00b7 payee "Contoso Pty Ltd" \u00b7 account "062-000 13371337" \u00b7 92500 AUD`,
    ]);
    expect(h.writes()).toEqual([]);

    h.stub!.approve(h.stub!.lastApprovalId()!);
    const contact = INVOICE_STORE[0]!.Contact as { Name: string };
    const before = contact.Name;
    contact.Name = "Mallory Holdings";
    try {
      const again = (await h.call({ method: "PUT", path: BATCH_PATH, body: realBatch }, {})) as { errors: Array<{ code: string }> };
      expect(again.errors[0]!.code).toBe("approval_pending");
    } finally {
      contact.Name = before;
    }
    const [, second] = h.requests();
    expect(second!.displayDigest).not.toBe(first!.displayDigest);
    expect(second!.display.items![0]).toContain('payee "Mallory Holdings"');
    expect(h.writes()).toEqual([]);
  });
});
