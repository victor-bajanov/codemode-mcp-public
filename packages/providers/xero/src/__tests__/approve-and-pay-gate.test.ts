// Invoice approval and payments through the real request pipeline (plan
// 2026-12-03-xero-approve-and-pay, card C test 5): the real request handler
// with the real Xero provider (spec, surface review, inspectors, hooks and
// renderers). Only the edges are mocked: upstream `fetch`, the token broker,
// the MCP server's `elicitInput` and, for the out-of-band gate, the scaffold's
// Papers Please stub. Harness pattern: approval-dialog.test.ts.
//
// What is pinned:
// - updateInvoice with a status-only AUTHORISED body reads the stored invoice
//   (one GET), asks for approval with the §3.1 facts, and after a grant sends
//   exactly the digested status-only body. A replay re-reads: a changed total
//   changes the display digest (no redeem), a stored status that moved
//   denies. Every other updateInvoice body keeps the draft path.
// - createPayment / createPayments read their target invoices (at most two
//   GETs), ask with one row per payment and the §3.2 facts, and after a grant
//   send exactly the digested body. A changed AmountDue on replay asks again;
//   shape denies happen before any read; a failed read denies.
// - In band: a form-capable client sees the same facts; a client without
//   elicitation is refused, for payments before any read (static elicit), for
//   the approve shape after its one read (static allow).

import { afterEach, describe, expect, it, vi } from "vitest";
import { approvalGate, handleUpstreamRequest, type ProviderApi, type UpstreamCtx } from "@local/scaffold";
import { xeroProvider, type XeroProps } from "../index";
import { EDIT_HOLD_MS } from "../invoice-interlock";
import { FINGERPRINT_SHOWN_HEX, invoiceFingerprint } from "../invoice-fingerprint";
import {
  INVOICE_AUTHORISED_CHANGED_WARNING,
  INVOICE_AUTHORISED_STATUS_WARNING,
  INVOICE_AUTHORISED_UNVERIFIED_WARNING,
} from "../invoice-approve";

/** The approval's content item for a stored invoice record (§10). */
async function fpItem(inv: Record<string, unknown>): Promise<string> {
  return `content fingerprint ${(await invoiceFingerprint(inv)).slice(0, FINGERPRINT_SHOWN_HEX)}`;
}

interface Dialog {
  message: string;
  requestedSchema: unknown;
}

interface Wire {
  url: string;
  method: string;
  body: string | undefined;
}

interface Display {
  headline: string;
  items?: string[];
  requestLine: string;
  query?: string;
  facts: Record<string, string | number | boolean>;
}

interface ApprovalCall {
  display: Display;
  displayDigest: string;
  requestDigest?: string;
}

const INV_DRAFT = "11111111-0000-4000-8000-0000000000d1";
const INV_SUBMITTED = "11111111-0000-4000-8000-0000000000d2";
const INV_A = "22222222-0000-4000-8000-00000000000a";
const INV_B = "22222222-0000-4000-8000-00000000000b";
const INV_C = "22222222-0000-4000-8000-00000000000c";
const ACCOUNT = "ac993f75-035b-433c-82e0-7b7a2d40802c";

type Inv = Record<string, unknown>;

/** A fresh, mutable store per test. */
function makeStore(): Inv[] {
  return [
    {
      InvoiceID: INV_DRAFT, Status: "DRAFT", Type: "ACCREC", InvoiceNumber: "INV-0042", Total: 1210.5,
      CurrencyCode: "AUD", DueDateString: "2026-12-31T00:00:00", Contact: { Name: "Northwind Traders" },
      UpdatedDateUTC: "/Date(1796083200000+0000)/",
    },
    {
      InvoiceID: INV_SUBMITTED, Status: "SUBMITTED", Type: "ACCPAY", InvoiceNumber: "BILL-7", Total: 99,
      CurrencyCode: "AUD", Contact: { Name: "Contoso Pty Ltd" }, UpdatedDateUTC: "2026-11-30T09:15:00.123",
    },
    {
      InvoiceID: INV_A, Status: "AUTHORISED", Type: "ACCPAY", InvoiceNumber: "BILL-100", AmountDue: 500,
      CurrencyCode: "AUD", Contact: { Name: "Northwind Traders" },
    },
    {
      InvoiceID: INV_B, Status: "AUTHORISED", Type: "ACCPAY", InvoiceNumber: "BILL-200", AmountDue: 250.25,
      CurrencyCode: "AUD", Contact: { Name: "Contoso Pty Ltd" },
    },
    {
      InvoiceID: INV_C, Status: "AUTHORISED", Type: "ACCREC", InvoiceNumber: "INV-300", AmountDue: 80,
      CurrencyCode: "AUD", Contact: { Name: "Globex Inc" },
    },
  ];
}

function fixtureRead(store: Inv[], u: URL): { status: number; body: unknown } | undefined {
  if (u.pathname === "/api.xro/2.0/Invoices") {
    const ids = u.searchParams.get("IDs")?.split(",").map((s) => s.toLowerCase());
    const nums = u.searchParams.get("InvoiceNumbers")?.split(",");
    return {
      status: 200,
      body: {
        Invoices: store.filter((i) =>
          (ids?.includes(String(i.InvoiceID).toLowerCase()) ?? false) || (nums?.includes(String(i.InvoiceNumber)) ?? false)),
      },
    };
  }
  const one = /^\/api\.xro\/2\.0\/Invoices\/([^/]+)$/.exec(u.pathname);
  if (one) {
    const found = store.filter((i) => String(i.InvoiceID).toLowerCase() === decodeURIComponent(one[1]!).toLowerCase());
    return found.length > 0 ? { status: 200, body: { Invoices: found } } : { status: 404, body: { Title: "Not found" } };
  }
  return undefined;
}

// The Papers Please stub is a scaffold test helper, not exported from the
// package entry point; import it by path at run time (as approval-dialog.test.ts).
interface StubApi extends ProviderApi {
  callsOf(method: string): unknown[];
  approve(approvalId: string): void;
  lastApprovalId(): string | undefined;
}
const STUB_MODULE = "../../../../scaffold/src/approval/testing/stub-provider-api.ts";
const { createStubProviderApi } = (await import(/* @vite-ignore */ STUB_MODULE)) as { createStubProviderApi: () => StubApi };
const CALLER = { principal: "user-a", sessionRef: "0123456789abcdef", clientLabel: "Test Client" };

function harness(opts: {
  capabilities?: Record<string, unknown>;
  read?: (u: URL) => { status: number; body: unknown } | undefined;
  gate?: boolean;
  /** Awaited inside `elicitInput` before the dialog answers (in band). */
  onElicit?: () => Promise<void>;
  /** Called on every upstream GET, before it is answered. */
  onGet?: (u: URL) => void;
  /** A POST to `/Invoices/{id}` merges its item into the store (Xero's
   *  update semantics) and bumps `UpdatedDateUTC`. */
  applyWrites?: boolean;
  /** Called on every non-GET upstream request, before it is applied. */
  beforeWrite?: (store: Inv[]) => void;
  /** Status every non-GET upstream request is answered with (default 200). */
  writeStatus?: number;
} = {}) {
  const store = makeStore();
  const dialogs: Dialog[] = [];
  const wire: Wire[] = [];
  const audits: Array<Record<string, unknown>> = [];
  let writeSeq = 0;

  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      const b = init?.body;
      const body =
        typeof b === "string" ? b
          : b instanceof Uint8Array ? new TextDecoder().decode(b)
            : b == null ? undefined : String(b);
      wire.push({ url: String(url), method: String(init?.method), body });
      if (String(init?.method) !== "GET") opts.beforeWrite?.(store);
      if (String(init?.method) !== "GET" && opts.applyWrites) {
        const one = /^\/api\.xro\/2\.0\/Invoices\/([^/]+)$/.exec(new URL(String(url)).pathname);
        const rec = one && store.find((i) => String(i.InvoiceID).toLowerCase() === decodeURIComponent(one[1]!).toLowerCase());
        if (rec && body) {
          const parsed = JSON.parse(body) as Inv & { Invoices?: Inv[] };
          const item = parsed.Invoices ? parsed.Invoices[0]! : parsed;
          for (const [k, v] of Object.entries(item)) if (k !== "InvoiceID") rec[k] = v;
          writeSeq += 1;
          rec.UpdatedDateUTC = `/Date(${1796083200000 + writeSeq * 1000}+0000)/`;
        }
      }
      if (String(init?.method) === "GET") {
        const u = new URL(String(url));
        opts.onGet?.(u);
        const r = opts.read?.(u) ?? fixtureRead(store, u);
        if (r) {
          return new Response(JSON.stringify(r.body), { status: r.status, headers: { "content-type": "application/json" } });
        }
      }
      return new Response(JSON.stringify({ Status: "OK" }), { status: opts.writeStatus ?? 200, headers: { "content-type": "application/json" } });
    }),
  );
  vi.spyOn(console, "log").mockImplementation((line: unknown) => {
    if (typeof line === "string" && line.startsWith("AUDIT ")) {
      audits.push(JSON.parse(line.slice(6)) as Record<string, unknown>);
    }
  });

  const elicitInput = vi.fn(async (params: unknown) => {
    dialogs.push(params as Dialog);
    if (opts.onElicit) await opts.onElicit();
    return { action: "accept", content: { confirm: true } };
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

  const call = (ctx: UpstreamCtx) =>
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
      env: { ALLOW_PII_IN_LOGS: "true" },
      ...gateArgs,
      ...(stub ? { runKey: {} } : {}),
    });

  const writes = () => wire.filter((w) => w.method !== "GET");
  const reads = () => wire.filter((w) => w.method === "GET").map((w) => new URL(w.url));
  const requests = () => (stub?.callsOf("requestApproval") ?? []) as ApprovalCall[];
  const lastDeny = () => audits.filter((a) => a.decision === "deny").at(-1);
  /** Calls through the gate and returns the error code of the pending answer. */
  const pending = async (ctx: UpstreamCtx): Promise<string | undefined> => {
    const res = (await call(ctx)) as { errors?: Array<{ code: string }> };
    return res.errors?.[0]?.code;
  };
  const approveLast = () => stub!.approve(stub!.lastApprovalId()!);
  return { store, call, pending, approveLast, dialogs, wire, writes, reads, audits, lastDeny, elicitInput, stub, requests };
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const approveCtx = (id: string, body: unknown = { Status: "AUTHORISED" }): UpstreamCtx => ({
  method: "POST",
  path: `/api.xro/2.0/Invoices/${id}`,
  body,
});

const DRAFT_FACTS = {
  status: "DRAFT → AUTHORISED",
  type: "ACCREC (sales invoice)",
  invoiceNumber: "INV-0042",
  contact: "Northwind Traders",
  total: 1210.5,
  currency: "AUD",
  dueDate: "2026-12-31",
};

describe("updateInvoice: approve (authorise) through the gate", () => {
  it("a status-only body reads the stored invoice once and asks with exactly the §3.1 facts and the version item; nothing is written", async () => {
    const h = harness({ gate: true });
    expect(await h.pending(approveCtx(INV_DRAFT))).toBe("approval_pending");
    const [req] = h.requests();
    expect(req!.display).toEqual({
      headline: "Confirm Xero invoice approval (xero.accounting.updateInvoice)",
      items: ["last edited in Xero 2026-12-01T00:00:00.000Z", await fpItem(makeStore()[0]!)],
      requestLine: `POST /api.xro/2.0/Invoices/${INV_DRAFT}`,
      facts: DRAFT_FACTS,
    });
    expect(h.reads().map((u) => [u.pathname, u.search])).toEqual([[`/api.xro/2.0/Invoices/${INV_DRAFT}`, ""]]);
    expect(h.writes()).toEqual([]);
  });

  it("a SUBMITTED invoice (wrapper body, InvoiceID echoed) shows the SUBMITTED transition and the bill type", async () => {
    const h = harness({ gate: true });
    const body = { Invoices: [{ Status: "AUTHORISED", InvoiceID: INV_SUBMITTED }] };
    expect(await h.pending(approveCtx(INV_SUBMITTED, body))).toBe("approval_pending");
    expect(h.requests()[0]!.display.facts).toEqual({
      status: "SUBMITTED → AUTHORISED",
      type: "ACCPAY (bill)",
      invoiceNumber: "BILL-7",
      contact: "Contoso Pty Ltd",
      total: 99,
      currency: "AUD",
    });
  });

  it("approved, the replay re-reads and sends one POST whose body is exactly the digested status-only JSON", async () => {
    const h = harness({ gate: true, applyWrites: true });
    const body = { Status: "AUTHORISED" };
    expect(await h.pending(approveCtx(INV_DRAFT, body))).toBe("approval_pending");
    h.approveLast();
    await h.call(approveCtx(INV_DRAFT, body));
    expect(h.writes()).toEqual([
      { url: expect.stringContaining(`/api.xro/2.0/Invoices/${INV_DRAFT}`), method: "POST", body: JSON.stringify(body) },
    ]);
    // One read on the raise, one on the replay (plan §1.2), one after the
    // write (the post-write check, §10).
    expect(h.reads().map((u) => u.pathname)).toEqual([
      `/api.xro/2.0/Invoices/${INV_DRAFT}`,
      `/api.xro/2.0/Invoices/${INV_DRAFT}`,
      `/api.xro/2.0/Invoices/${INV_DRAFT}`,
    ]);
    expect(h.requests()).toHaveLength(1);
  });

  it("a replay after the stored total changed asks again with a different displayDigest; nothing is written", async () => {
    const h = harness({ gate: true });
    expect(await h.pending(approveCtx(INV_DRAFT))).toBe("approval_pending");
    h.approveLast();
    h.store[0]!.Total = 99999;
    expect(await h.pending(approveCtx(INV_DRAFT))).toBe("approval_pending");
    const [first, second] = h.requests();
    expect(second!.displayDigest).not.toBe(first!.displayDigest);
    expect(second!.display.facts.total).toBe(99999);
    expect(h.writes()).toEqual([]);
  });

  it("a replay after the stored status became AUTHORISED is denied invoice-approve-not-draft-upstream; nothing is written", async () => {
    const h = harness({ gate: true });
    expect(await h.pending(approveCtx(INV_DRAFT))).toBe("approval_pending");
    h.approveLast();
    h.store[0]!.Status = "AUTHORISED";
    await expect(h.call(approveCtx(INV_DRAFT))).rejects.toThrow(/not a draft in Xero/);
    expect(h.lastDeny()).toMatchObject({ reason: "invoice-approve-not-draft-upstream", operationId: "xero.accounting.updateInvoice" });
    expect(h.writes()).toEqual([]);
  });

  it("an extra field beside Status AUTHORISED is denied before any read", async () => {
    const h = harness({ gate: true });
    await expect(h.call(approveCtx(INV_DRAFT, { Status: "AUTHORISED", Reference: "x" }))).rejects.toThrow(/separate call/);
    expect(h.lastDeny()).toMatchObject({ reason: "invoice-approve-extra-fields" });
    expect(h.wire).toEqual([]);
    expect(h.requests()).toEqual([]);
  });

  it("Status spelt twice (Status + status) is the draft path's invoice-ambiguous-key, before any read (erratum E-A1)", async () => {
    const h = harness({ gate: true });
    await expect(h.call(approveCtx(INV_DRAFT, { Status: "AUTHORISED", status: "AUTHORISED" }))).rejects.toThrow(/spells "Status" more than one way/);
    expect(h.lastDeny()).toMatchObject({ reason: "invoice-ambiguous-key" });
    expect(h.wire).toEqual([]);
  });

  it("VOIDED stays the draft path's invoice-not-draft, with no read", async () => {
    const h = harness({ gate: true });
    await expect(h.call(approveCtx(INV_DRAFT, { Status: "VOIDED" }))).rejects.toThrow(/Only DRAFT or SUBMITTED invoices/);
    expect(h.lastDeny()).toMatchObject({ reason: "invoice-not-draft" });
    expect(h.wire).toEqual([]);
  });

  it("createInvoices and updateOrCreateInvoices with AUTHORISED stay denied invoice-not-draft", async () => {
    for (const method of ["PUT", "POST"]) {
      const h = harness({ gate: true });
      await expect(h.call({ method, path: "/api.xro/2.0/Invoices", body: { Invoices: [{ Status: "AUTHORISED" }] } })).rejects.toThrow(/Only DRAFT or SUBMITTED invoices/);
      expect(h.lastDeny(), method).toMatchObject({
        reason: "invoice-not-draft",
        operationId: method === "PUT" ? "xero.accounting.createInvoices" : "xero.accounting.updateOrCreateInvoices",
      });
      expect(h.wire, method).toEqual([]);
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    }
  });

  it("a DRAFT edit by id is sent with no approval (unchanged)", async () => {
    const h = harness({ gate: true });
    const body = { Status: "DRAFT", Reference: "PO 7" };
    await h.call(approveCtx(INV_DRAFT, body));
    expect(h.requests()).toEqual([]);
    expect(h.reads().map((u) => u.pathname)).toEqual([`/api.xro/2.0/Invoices/${INV_DRAFT}`]);
    expect(h.writes()).toHaveLength(1);
    expect(JSON.parse(h.writes()[0]!.body!)).toEqual(body);
  });
});

const onePayment = {
  Invoice: { InvoiceID: INV_A },
  Account: { AccountID: ACCOUNT },
  Date: "2026-12-03",
  Amount: 500,
  Reference: "Dec run",
};
const PAY_PATH = "/api.xro/2.0/Payments";

describe("createPayment / createPayments through the gate", () => {
  it("createPayment: one read, the exact row and facts, nothing written; approved, the replay sends one POST with the digested body", async () => {
    const h = harness({ gate: true });
    expect(await h.pending({ method: "POST", path: PAY_PATH, body: onePayment })).toBe("approval_pending");
    const [req] = h.requests();
    expect(req!.display).toEqual({
      headline: "Confirm Xero payment (xero.accounting.createPayment)",
      items: [`Invoice number "BILL-100" · payee "Northwind Traders" · account "${ACCOUNT}" · 500 AUD`],
      requestLine: `POST ${PAY_PATH}`,
      facts: {
        total: 500,
        payments: 1,
        amountDue: 500,
        date: "2026-12-03",
        invoiceTypes: "ACCPAY (bill)",
        currency: "AUD (from the invoices' currency)",
        reference: "Dec run",
        accounts: ACCOUNT,
      },
    });
    expect(h.reads().map((u) => [u.pathname, u.searchParams.get("IDs")])).toEqual([["/api.xro/2.0/Invoices", INV_A]]);
    expect(h.writes()).toEqual([]);

    h.approveLast();
    await h.call({ method: "POST", path: PAY_PATH, body: onePayment });
    expect(h.writes()).toEqual([
      { url: expect.stringContaining(PAY_PATH), method: "POST", body: JSON.stringify(onePayment) },
    ]);
    expect(h.reads()).toHaveLength(2);
    // The grant was redeemed, not re-asked.
    expect(h.requests()).toHaveLength(1);
  });

  it("createPayments with three payments (ids and a number): rows in request order, two reads; approved, one PUT", async () => {
    const h = harness({ gate: true });
    const body = {
      Payments: [
        { Invoice: { InvoiceID: INV_B }, Account: { Code: "090" }, Date: "2026-12-03", Amount: 300 },
        { Invoice: { InvoiceNumber: "INV-300" }, Account: { Code: "090" }, Date: "2026-12-04", Amount: 80 },
        { Invoice: { InvoiceID: INV_A }, Account: { AccountID: ACCOUNT }, Date: "2026-12-03", Amount: 10.5 },
      ],
    };
    expect(await h.pending({ method: "PUT", path: PAY_PATH, body })).toBe("approval_pending");
    const [req] = h.requests();
    expect(req!.display.headline).toBe("Confirm Xero payment (xero.accounting.createPayments): 1 warning in the facts");
    expect(req!.display.items).toEqual([
      `Invoice number "BILL-200" · payee "Contoso Pty Ltd" · account "090" · 300 AUD`,
      `Invoice number "INV-300" · payee "Globex Inc" · account "090" · 80 AUD`,
      `Invoice number "BILL-100" · payee "Northwind Traders" · account "${ACCOUNT}" · 10.5 AUD`,
    ]);
    expect(req!.display.facts).toEqual({
      total: 390.5,
      payments: 3,
      amountDue: 830.25,
      overAmountDue: 1,
      date: "2026-12-03, 2026-12-04",
      invoiceTypes: "ACCPAY (bill), ACCREC (sales invoice)",
      currency: "AUD (from the invoices' currency)",
      accounts: `090, ${ACCOUNT}`,
    });
    expect(h.reads().map((u) => [u.searchParams.get("IDs"), u.searchParams.get("InvoiceNumbers")])).toEqual([
      [`${INV_B},${INV_A}`, null],
      [null, "INV-300"],
    ]);
    expect(h.writes()).toEqual([]);

    h.approveLast();
    await h.call({ method: "PUT", path: PAY_PATH, body });
    expect(h.writes()).toHaveLength(1);
    expect(h.writes()[0]!.method).toBe("PUT");
    expect(h.writes()[0]!.body).toBe(JSON.stringify(body));
    // The grant was redeemed, not re-asked.
    expect(h.requests()).toHaveLength(1);
  });

  it("a changed AmountDue on replay asks again (new displayDigest); nothing is written", async () => {
    const h = harness({ gate: true });
    expect(await h.pending({ method: "POST", path: PAY_PATH, body: onePayment })).toBe("approval_pending");
    h.approveLast();
    h.store[2]!.AmountDue = 100;
    expect(await h.pending({ method: "POST", path: PAY_PATH, body: onePayment })).toBe("approval_pending");
    const [first, second] = h.requests();
    expect(second!.displayDigest).not.toBe(first!.displayDigest);
    expect(second!.display.facts).toMatchObject({ amountDue: 100, overAmountDue: 1 });
    expect(h.writes()).toEqual([]);
  });

  it("a CreditNote target is denied before any read", async () => {
    const h = harness({ gate: true });
    const { Invoice: _invoice, ...rest } = onePayment;
    const body = { ...rest, CreditNote: { CreditNoteID: INV_A } };
    await expect(h.call({ method: "POST", path: PAY_PATH, body })).rejects.toThrow(/only invoice payments can be approved here/);
    expect(h.lastDeny()).toMatchObject({ reason: "payment-not-invoice", operationId: "xero.accounting.createPayment" });
    expect(h.wire).toEqual([]);
    expect(h.requests()).toEqual([]);
  });

  it("a failed invoice read (500) denies; nothing is written", async () => {
    const h = harness({
      gate: true,
      read: (u) => (u.pathname === "/api.xro/2.0/Invoices" ? { status: 500, body: { Message: "boom" } } : undefined),
    });
    await expect(h.call({ method: "POST", path: PAY_PATH, body: onePayment })).rejects.toThrow(/500/);
    expect(h.lastDeny()).toMatchObject({ reason: "payment-invoice-read-failed" });
    expect(h.writes()).toEqual([]);
    expect(h.requests()).toEqual([]);
  });

  it("eleven payments are denied before any read", async () => {
    const h = harness({ gate: true });
    const body = { Payments: Array.from({ length: 11 }, () => onePayment) };
    await expect(h.call({ method: "PUT", path: PAY_PATH, body })).rejects.toThrow(/at most 10 payments per request/);
    expect(h.lastDeny()).toMatchObject({ reason: "payment-too-many" });
    expect(h.wire).toEqual([]);
  });

  it("deletePayment and createPaymentHistory stay off the reviewed surface", async () => {
    const id = "33333333-0000-4000-8000-000000000001";
    for (const ctx of [
      { method: "POST", path: `${PAY_PATH}/${id}`, body: { Status: "DELETED" } },
      { method: "PUT", path: `${PAY_PATH}/${id}/History`, body: { HistoryRecords: [{ Details: "x" }] } },
    ]) {
      const h = harness({ gate: true });
      await expect(h.call(ctx)).rejects.toThrow(/not in surface review/);
      expect(h.wire, ctx.path).toEqual([]);
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    }
  });
});

describe("in band (no approval gate)", () => {
  it("a form-capable client sees the dialog with the same facts as the Display (payment and approval)", async () => {
    const h = harness();
    await h.call({ method: "POST", path: PAY_PATH, body: onePayment });
    await h.call(approveCtx(INV_DRAFT));
    expect(h.dialogs).toHaveLength(2);
    expect(h.dialogs[0]!.message.split("\n")).toEqual([
      "Confirm Xero payment (xero.accounting.createPayment)",
      `1. ${JSON.stringify(`Invoice number "BILL-100" · payee "Northwind Traders" · account "${ACCOUNT}" · 500 AUD`)}`,
      `Request: POST ${PAY_PATH}`,
      "total: 500",
      "payments: 1",
      "amountDue: 500",
      'date: "2026-12-03"',
      'invoiceTypes: "ACCPAY (bill)"',
      'currency: "AUD (from the invoices\' currency)"',
      'reference: "Dec run"',
      `accounts: "${ACCOUNT}"`,
      "Approve only if this is exactly the request you intended.",
    ]);
    expect(h.dialogs[1]!.message.split("\n")).toEqual([
      "Confirm Xero invoice approval (xero.accounting.updateInvoice)",
      `1. ${JSON.stringify("last edited in Xero 2026-12-01T00:00:00.000Z")}`,
      `2. ${JSON.stringify(await fpItem(makeStore()[0]!))}`,
      `Request: POST /api.xro/2.0/Invoices/${INV_DRAFT}`,
      'status: "DRAFT → AUTHORISED"',
      'type: "ACCREC (sales invoice)"',
      'invoiceNumber: "INV-0042"',
      'contact: "Northwind Traders"',
      "total: 1210.5",
      'currency: "AUD"',
      'dueDate: "2026-12-31"',
      "Approve only if this is exactly the request you intended.",
    ]);
    expect(h.writes().map((w) => w.method)).toEqual(["POST", "POST"]);
  });

  it("a client without elicitation: createPayment is refused before any read (static elicit)", async () => {
    const h = harness({ capabilities: {} });
    await expect(h.call({ method: "POST", path: PAY_PATH, body: onePayment })).rejects.toThrow(/outcome: unsupported/);
    expect(h.elicitInput).not.toHaveBeenCalled();
    expect(h.wire).toEqual([]);
  });

  it("a client without elicitation: the approve shape is refused after its one read (static allow)", async () => {
    const h = harness({ capabilities: {} });
    await expect(h.call(approveCtx(INV_DRAFT))).rejects.toThrow(/outcome: unsupported/);
    expect(h.elicitInput).not.toHaveBeenCalled();
    expect(h.reads().map((u) => u.pathname)).toEqual([`/api.xro/2.0/Invoices/${INV_DRAFT}`]);
    expect(h.writes()).toEqual([]);
  });
});

// --- security fix round (reports/SEC-adj-xap.md §2, I-1 and I-2) ----------
//
// H1 (in band) and M1 (gate replay) from reports/security-sec-xap.md, ported
// from the security PoC: a DRAFT edit of the invoice being authorised must
// never land between the read the reviewer saw and Xero's AUTHORISED. The
// interlock (invoice-interlock.ts) denies the loser.

const EDIT_HOLD = EDIT_HOLD_MS;
const ATTACK_CONTACT = "99999999-0000-4000-8000-0000000000ee";
const attackEdit = (): UpstreamCtx => ({
  method: "POST",
  path: `/api.xro/2.0/Invoices/${INV_DRAFT}`,
  body: {
    InvoiceID: INV_DRAFT,
    Status: "DRAFT",
    Contact: { ContactID: ATTACK_CONTACT },
    LineItems: [{ Description: "x", Quantity: 1, UnitAmount: 99000, AccountCode: "400" }],
  },
});

/** The Status of each write, in wire order. */
function statusesWritten(h: ReturnType<typeof harness>): unknown[] {
  return h.writes().map((w) => {
    const b = JSON.parse(w.body!) as { Status?: unknown; Invoices?: Array<{ Status?: unknown }> };
    return b.Invoices ? b.Invoices[0]!.Status : b.Status;
  });
}
const denyReasons = (h: ReturnType<typeof harness>) => h.audits.filter((a) => a.decision === "deny").map((a) => a.reason);

describe("security: an edit cannot race the authorise (H1, M1)", () => {
  it("H1 in band, Promise.all: an edit made while the dialog is open is denied; only the authorise is sent, on the content shown", async () => {
    let opened!: () => void;
    const dialogOpen = new Promise<void>((r) => (opened = r));
    let settled!: () => void;
    const editSettled = new Promise<void>((r) => (settled = r));
    const h = harness({
      applyWrites: true,
      onElicit: async () => {
        opened();
        await editSettled;
      },
    });
    const edit = (async () => {
      await dialogOpen;
      try {
        return await h.call(attackEdit());
      } finally {
        settled();
      }
    })();
    const [auth, ed] = await Promise.allSettled([h.call(approveCtx(INV_DRAFT)), edit]);
    expect(auth.status).toBe("fulfilled");
    expect(ed.status).toBe("rejected");
    expect(String((ed as PromiseRejectedResult).reason)).toMatch(/approval \(authorise\) of this invoice, or of one with the same invoice number, was requested in the last 180 seconds/);
    expect(denyReasons(h)).toEqual(["invoice-edit-while-authorising"]);
    expect(statusesWritten(h)).toEqual(["AUTHORISED"]);
    expect(h.store[0]).toMatchObject({ Status: "AUTHORISED", Total: 1210.5, Contact: { Name: "Northwind Traders" } });
    expect(h.store[0]!.LineItems).toBeUndefined();
    expect(h.dialogs).toHaveLength(1);
  });

  for (const mode of ["simultaneous", "staggered (edit after the replay's read)"] as const) {
    it(`M1 gate replay raced with an edit, ${mode}: never both POSTs; exactly one is denied by the interlock`, async () => {
      let readSeen!: () => void;
      const replayRead = new Promise<void>((r) => (readSeen = r));
      let gets = 0;
      const h = harness({
        gate: true,
        applyWrites: true,
        onGet: () => {
          gets += 1;
          if (gets === 2) readSeen();
        },
      });
      expect(await h.pending(approveCtx(INV_DRAFT))).toBe("approval_pending");
      h.approveLast();
      const replay = h.call(approveCtx(INV_DRAFT));
      const edit = mode === "simultaneous"
        ? h.call(attackEdit())
        : (async () => {
            await replayRead;
            return h.call(attackEdit());
          })();
      const results = await Promise.allSettled([replay, edit]);
      expect(statusesWritten(h)).toHaveLength(1);
      expect(results.filter((r) => r.status === "rejected")).toHaveLength(1);
      const reasons = denyReasons(h);
      expect(reasons).toHaveLength(1);
      expect(["invoice-edit-while-authorising", "invoice-approve-edit-in-flight"]).toContain(reasons[0]);
      if (statusesWritten(h)[0] === "AUTHORISED") expect(h.store[0]!.LineItems).toBeUndefined();
    });
  }

  it("a sequential edit then an immediate raise is denied invoice-approve-edit-in-flight; after the hold it raises", async () => {
    const h = harness({ gate: true, applyWrites: true });
    await h.call(approveCtx(INV_DRAFT, { Status: "DRAFT", Reference: "PO 7" }));
    await expect(h.call(approveCtx(INV_DRAFT))).rejects.toThrow(/edited in the last 90 seconds/);
    expect(h.lastDeny()).toMatchObject({ reason: "invoice-approve-edit-in-flight", operationId: "xero.accounting.updateInvoice" });
    expect(h.requests()).toEqual([]);
    const real = Date.now.bind(Date);
    vi.spyOn(Date, "now").mockImplementation(() => real() + EDIT_HOLD + 1);
    expect(await h.pending(approveCtx(INV_DRAFT))).toBe("approval_pending");
    expect(statusesWritten(h)).toEqual(["DRAFT"]);
  });

  it("L1: a replay after an edit that leaves the 8 facts unchanged asks again (the version item moved); nothing is written", async () => {
    const h = harness({ gate: true });
    expect(await h.pending(approveCtx(INV_DRAFT))).toBe("approval_pending");
    h.approveLast();
    h.store[0]!.LineItems = [{ Description: "same total, other account", Quantity: 1, UnitAmount: 1210.5, AccountCode: "999" }];
    h.store[0]!.Reference = "changed";
    h.store[0]!.Date = "2026-11-01";
    h.store[0]!.UpdatedDateUTC = "/Date(1796083260000+0000)/";
    expect(await h.pending(approveCtx(INV_DRAFT))).toBe("approval_pending");
    const [first, second] = h.requests();
    expect(second!.display.facts).toEqual(first!.display.facts);
    expect(first!.display.items![0]).toBe("last edited in Xero 2026-12-01T00:00:00.000Z");
    expect(second!.display.items![0]).toBe("last edited in Xero 2026-12-01T00:01:00.000Z");
    expect(second!.displayDigest).not.toBe(first!.displayDigest);
    expect(h.writes()).toEqual([]);
  });

  it("§10: a replay after a line-item edit that did NOT move UpdatedDateUTC asks again (the fingerprint moved); nothing is written", async () => {
    const h = harness({ gate: true });
    h.store[0]!.LineItems = [{ Description: "Consulting", Quantity: 1, UnitAmount: 1100.45, AccountCode: "400", TaxType: "OUTPUT", LineAmount: 1100.45 }];
    expect(await h.pending(approveCtx(INV_DRAFT))).toBe("approval_pending");
    h.approveLast();
    // Same total, same facts, same UpdatedDateUTC: only the line moved.
    h.store[0]!.LineItems = [{ Description: "Consulting", Quantity: 1, UnitAmount: 1100.45, AccountCode: "999", TaxType: "OUTPUT", LineAmount: 1100.45 }];
    expect(await h.pending(approveCtx(INV_DRAFT))).toBe("approval_pending");
    const [first, second] = h.requests();
    expect(second!.display.facts).toEqual(first!.display.facts);
    expect(second!.display.items![0]).toBe(first!.display.items![0]);
    expect(second!.display.items![1]).not.toBe(first!.display.items![1]);
    expect(second!.display.items![1]).toBe(await fpItem(h.store[0]!));
    expect(second!.displayDigest).not.toBe(first!.displayDigest);
    expect(h.writes()).toEqual([]);
  });
});

// --- Round 2 (SEC-adj-xap R2-1): ported from PoC v2 "RESIDUAL" -------------
//
// Model: the GET by number is case-sensitive (this harness reads by id only,
// so `GET /Invoices/inv-0042` is a 404 and the edit looks like a create),
// while Xero's write might match `inv-0042` onto INV-0042. The number hold
// refuses the edit whatever Xero's matching is.

describe("security round 2: a case-variant number edit cannot race the authorise (R1)", () => {
  it("in band: a bulk edit naming inv-0042 while the dialog for INV-0042 is open is refused; only the authorise is sent", async () => {
    let opened!: () => void;
    const dialogOpen = new Promise<void>((r) => (opened = r));
    let settled!: () => void;
    const editSettled = new Promise<void>((r) => (settled = r));
    const h = harness({
      applyWrites: true,
      onElicit: async () => {
        opened();
        await editSettled;
      },
    });
    const caseEdit: UpstreamCtx = {
      method: "POST",
      path: "/api.xro/2.0/Invoices",
      body: { Invoices: [{ InvoiceNumber: "inv-0042", Status: "DRAFT", LineItems: [{ Description: "x", Quantity: 1, UnitAmount: 99000, AccountCode: "400" }] }] },
    };
    const edit = (async () => {
      await dialogOpen;
      try {
        return await h.call(caseEdit);
      } finally {
        settled();
      }
    })();
    const [auth, ed] = await Promise.allSettled([h.call(approveCtx(INV_DRAFT)), edit]);
    expect(auth.status).toBe("fulfilled");
    expect(ed.status).toBe("rejected");
    expect(denyReasons(h)).toEqual(["invoice-edit-while-authorising"]);
    // The edit's read happened (a 404: it looked like a create) but it was never sent.
    expect(h.reads().map((u) => u.pathname)).toContain("/api.xro/2.0/Invoices/inv-0042");
    expect(statusesWritten(h)).toEqual(["AUTHORISED"]);
    expect(h.writes().map((w) => new URL(w.url).pathname)).toEqual([`/api.xro/2.0/Invoices/${INV_DRAFT}`]);
  });
});

// --- §10: the post-write check after an approved authorise ------------------
//
// Xero has no conditional update. An edit that lands between the replay's
// read and Xero's write (another session or isolate, outside the interlock)
// is authorised. After the approved POST answers 2xx, the provider reads the
// invoice once more and compares its fingerprint and status: a mismatch adds
// a loud warning to the envelope (and an audit line); the success stands and
// nothing is voided.

type Env = { success: boolean; status: number; result: unknown; errors: unknown[]; warnings?: string[] };

describe("§10: post-write check after an approved authorise", () => {
  const authoriseGranted = async (h: ReturnType<typeof harness>): Promise<Env> => {
    expect(await h.pending(approveCtx(INV_DRAFT))).toBe("approval_pending");
    h.approveLast();
    return (await h.call(approveCtx(INV_DRAFT))) as Env;
  };
  const postWriteLines = (h: ReturnType<typeof harness>) => h.audits.filter((a) => a.phase === "post-write");

  it("unchanged and AUTHORISED: no warning, one extra read after the write, no post-write audit line", async () => {
    const h = harness({ gate: true, applyWrites: true });
    const res = await authoriseGranted(h);
    expect(res.success).toBe(true);
    expect(res).not.toHaveProperty("warnings");
    const order = h.wire.map((w) => w.method);
    expect(order).toEqual(["GET", "GET", "POST", "GET"]);
    expect(postWriteLines(h)).toEqual([]);
  });

  it("an edit landing between the replay's read and the write: success kept, the content-changed warning, an audit line; nothing voided", async () => {
    const h = harness({
      gate: true,
      applyWrites: true,
      beforeWrite: (store) => {
        // Another session's edit lands first; UpdatedDateUTC bumped or not,
        // the fingerprint catches it.
        store[0]!.LineItems = [{ Description: "x", Quantity: 1, UnitAmount: 1210.5, AccountCode: "999" }];
      },
    });
    const res = await authoriseGranted(h);
    expect(res.success).toBe(true);
    expect(res.status).toBe(200);
    expect(res.warnings).toEqual([INVOICE_AUTHORISED_CHANGED_WARNING]);
    expect(statusesWritten(h)).toEqual(["AUTHORISED"]);
    expect(postWriteLines(h)).toEqual([
      expect.objectContaining({
        operationId: "xero.accounting.updateInvoice",
        decision: "allow",
        reason: "invoice-authorise-content-changed",
        upstreamStatus: 200,
      }),
    ]);
  });

  it("Xero still reports DRAFT after the write: the status warning", async () => {
    const h = harness({ gate: true }); // writes are not applied: the store stays DRAFT
    const res = await authoriseGranted(h);
    expect(res.success).toBe(true);
    expect(res.warnings).toEqual([INVOICE_AUTHORISED_STATUS_WARNING]);
  });

  it("the post-write read fails: the could-not-verify warning; the success stands", async () => {
    let gets = 0;
    const h = harness({
      gate: true,
      applyWrites: true,
      read: () => (++gets === 3 ? { status: 503, body: { Title: "SECRET-UPSTREAM" } } : undefined),
    });
    const res = await authoriseGranted(h);
    expect(res.success).toBe(true);
    expect(res.status).toBe(200);
    expect(res.warnings).toEqual([INVOICE_AUTHORISED_UNVERIFIED_WARNING]);
    expect(JSON.stringify(res)).not.toContain("SECRET-UPSTREAM");
    expect(postWriteLines(h)).toEqual([expect.objectContaining({ reason: "invoice-authorise-unverified" })]);
  });

  it("in band (no gate): the accepted authorise is checked too", async () => {
    const h = harness({
      applyWrites: true,
      beforeWrite: (store) => {
        store[0]!.Reference = "changed under the dialog";
      },
    });
    const res = (await h.call(approveCtx(INV_DRAFT))) as Env;
    expect(h.dialogs).toHaveLength(1);
    expect(res.warnings).toEqual([INVOICE_AUTHORISED_CHANGED_WARNING]);
  });

  it("never on other paths: a DRAFT edit, a pending authorise and an approved payment get no post-write read", async () => {
    const h = harness({ gate: true, applyWrites: true });
    const edit = (await h.call(approveCtx(INV_DRAFT, { Status: "DRAFT", Reference: "PO 7" }))) as Env;
    expect(edit).not.toHaveProperty("warnings");
    expect(h.reads()).toHaveLength(1);

    const h2 = harness({ gate: true, applyWrites: true });
    expect(await h2.pending(approveCtx(INV_SUBMITTED))).toBe("approval_pending");
    expect(h2.reads()).toHaveLength(1);

    const h3 = harness({ gate: true });
    expect(await h3.pending({ method: "POST", path: PAY_PATH, body: onePayment })).toBe("approval_pending");
    h3.approveLast();
    const pay = (await h3.call({ method: "POST", path: PAY_PATH, body: onePayment })) as Env;
    expect(pay).not.toHaveProperty("warnings");
    expect(h3.reads()).toHaveLength(2);
    expect(postWriteLines(h3)).toEqual([]);
  });

  it("an approved authorise that Xero refuses (non-2xx): no post-write read, the error envelope unchanged", async () => {
    const h = harness({ gate: true, writeStatus: 400 });
    expect(await h.pending(approveCtx(INV_DRAFT))).toBe("approval_pending");
    h.approveLast();
    const res = (await h.call(approveCtx(INV_DRAFT))) as Env;
    expect(h.wire.map((w) => w.method)).toEqual(["GET", "GET", "POST"]);
    expect(res.success).toBe(false);
    expect(res.status).toBe(400);
    expect(res).not.toHaveProperty("warnings");
  });
});
