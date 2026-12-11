// createPayment / createPayments approval (plan 2026-12-03-xero-approve-and-pay
// §2.2, §3.2, §3.3, card B).
//
// - `readPayments(body, shape)` reads the body the way Xero does (keys match
//   case-insensitively; a key spelt twice, or a non-ASCII key, is refused) and
//   accepts only invoice payments of a fixed, small shape: Invoice (by GUID id
//   or by number), Account (by GUID id or code), Date, Amount, and optionally
//   Reference, Status "AUTHORISED" and IsReconciled null/false. Anything else
//   is a deny with fixed text (it may name the payment's position, never the
//   request's or Xero's text).
// - `inspectPaymentCreate` / `inspectPaymentsCreate` are the sync inspectors:
//   the reader's deny, else allow (the entries are statically `elicit`).
// - `inspectPaymentTargets` / `inspectPaymentsTargets` are the `inspectUpstream`
//   hooks: they read every target invoice (at most two batched GETs) and fail
//   closed on any failed, unreadable, missing or ambiguous read; otherwise they
//   elicit with the §3.2 summary and one `paymentItem` row per payment.
// - `paymentRenderer` shows the hook's facts in plan order, each only with its
//   expected type, and counts the warnings in the headline.

import type { ElicitRenderer, FormFields, InspectRequest, InspectResult, Primitive, UpstreamLookup } from "@local/shared";
import { cleanDialogText } from "@local/scaffold";
import { XERO_EXPECTED_CURRENCY, currencyText, invoicesOf, paymentItem, type ReadInvoice } from "./batch-payment.js";
import { cutAccount, list } from "./elicit-renderers.js";
import { normId } from "./inspectors/drafts.js";
import { ASCII_ONLY, ambiguousKeyDeny, fold, getCaseInsensitive, isRecord, isTruthyFlag } from "./inspectors/keys.js";

/** Most payments one createPayments request may carry (a reviewer checks every row). */
export const MAX_PAYMENTS = 10;

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ACCOUNT_CODE = /^[A-Za-z0-9]{1,10}$/;
const ISO_DATE = /^(\d{4})-(\d{2})-(\d{2})$/;
const AMOUNT_LIMIT = 1e12;
/** Xero's InvoiceNumber field limit (UTF-16 units). */
const INVOICE_NUMBER_MAX = 255;
/** Control, format, line and paragraph separator characters: never in an InvoiceNumber. */
const NUMBER_HIDDEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;

/** Payment keys this server accepts, in the order the deny message lists them. */
const ALLOWED_KEYS = ["Invoice", "Account", "Date", "Amount", "Reference", "Status", "IsReconciled"] as const;
const ALLOWED = new Set<string>(ALLOWED_KEYS.map(fold));
/** Keys naming a payment target other than an invoice. */
const NOT_INVOICE = new Set(["CreditNote", "Prepayment", "Overpayment", "CreditNoteNumber"].map(fold));

export interface PaymentIn {
  target: { by: "id" | "number"; ref: string };
  account: { by: "AccountID" | "Code"; ref: string };
  date: string;
  amount: number;
  reference?: string;
}

export type PaymentsRead = { ok: true; payments: PaymentIn[] } | { ok: false; result: InspectResult };

type Shape = "single" | "list";

function deny(reason: string, category: "malformed" | "financial_legal", message: string): InspectResult {
  return { decision: "deny", category, reason, message };
}

/** Key names a payment body may spell; an ambiguous key is named in the deny
 *  only as one of these (fixed text), never as the request spelt it. */
const KNOWN_KEYS = new Map(
  [...ALLOWED_KEYS, "InvoiceID", "InvoiceNumber", "AccountID", "Code", "Payments"].map((k) => [fold(k), k]),
);

/** The deny for `key` spelt twice or as a non-ASCII key. */
function ambiguous(key: string): InspectResult {
  const known = KNOWN_KEYS.get(fold(key));
  if (known !== undefined) return ambiguousKeyDeny("payment-ambiguous-key", "a payment", known);
  return deny(
    "payment-ambiguous-key",
    "malformed",
    "Refusing a payment payload with a key spelt more than one way (keys differing only by letter case) or with " +
      "non-ASCII characters. Xero matches property names case-insensitively, so which value it would apply is " +
      "unclear. Send each key exactly once, in ASCII.",
  );
}

/** The first key of `obj` that is non-ASCII or shares its fold with an earlier one. */
function ambiguousKeyOf(obj: Record<string, unknown>): string | undefined {
  const seen = new Set<string>();
  for (const k of Object.keys(obj)) {
    if (!ASCII_ONLY.test(k)) return k;
    const f = fold(k);
    if (seen.has(f)) return k;
    seen.add(f);
  }
  return undefined;
}

/** The single key of `obj` when it is one of `keys` (case-insensitively);
 *  undefined when `obj` has no key, more than one, or another key. */
function onlyKeyOf<K extends string>(obj: Record<string, unknown>, keys: readonly K[]): { key: K; value: unknown } | undefined {
  const ks = Object.keys(obj);
  if (ks.length !== 1) return undefined;
  const key = keys.find((k) => fold(k) === fold(ks[0]!));
  return key === undefined ? undefined : { key, value: obj[ks[0]!] };
}

function realDate(s: string): boolean {
  const m = ISO_DATE.exec(s);
  if (!m) return false;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const t = new Date(Date.UTC(y, mo - 1, d));
  return t.getUTCFullYear() === y && t.getUTCMonth() === mo - 1 && t.getUTCDate() === d;
}

const AMOUNT_TEXT = /^(0|[1-9]\d*)(\.\d{1,2})?$/;
/** Finite, > 0, < 1e12, and its shortest decimal form has at most 2 decimals:
 *  what is shown (String(a)) is what is marshalled and what Xero records. */
function goodAmount(a: unknown): a is number {
  return typeof a === "number" && Number.isFinite(a) && a > 0 && a < AMOUNT_LIMIT && AMOUNT_TEXT.test(String(a));
}

type PaymentRead = { ok: true; payment: PaymentIn } | { ok: false; result: InspectResult };

/** One payment, or the deny for it. `at` names it in messages ("the payment", "payment 3"). */
function readPayment(p: unknown, at: string): PaymentRead {
  const fail = (result: InspectResult): PaymentRead => ({ ok: false, result });
  if (!isRecord(p)) return fail(deny("payment-no-payload", "malformed", `Refusing ${at}: each payment must be a JSON object.`));
  const amb = ambiguousKeyOf(p);
  if (amb !== undefined) return fail(ambiguous(amb));
  const keys = Object.keys(p).map(fold);
  if (keys.some((k) => NOT_INVOICE.has(k))) {
    return fail(
      deny(
        "payment-not-invoice",
        "financial_legal",
        `Refusing ${at}: only invoice payments can be approved here; credit-note, prepayment and overpayment payments are refused.`,
      ),
    );
  }
  if (keys.some((k) => !ALLOWED.has(k))) {
    return fail(
      deny(
        "payment-unknown-key",
        "malformed",
        `Refusing ${at}: it carries a key this server does not accept. A payment may carry only ${ALLOWED_KEYS.join(", ")}.`,
      ),
    );
  }
  // Every key is ASCII, spelt once and allowed: each lookup below is unambiguous.
  const get = (k: string) => getCaseInsensitive(p, k);

  const inv = get("Invoice");
  if (!inv.present) return fail(deny("payment-no-invoice", "malformed", `Refusing ${at}: it names no Invoice.`));
  const badInvoice = deny(
    "payment-bad-invoice",
    "malformed",
    `Refusing ${at}: Invoice must be an object with exactly one of InvoiceID (a GUID) or InvoiceNumber ` +
      "(not empty or blank, at most 255 characters, no surrounding spaces, no comma, no control or format characters).",
  );
  if (!isRecord(inv.value)) return fail(badInvoice);
  const invAmb = ambiguousKeyOf(inv.value);
  if (invAmb !== undefined) return fail(ambiguous(invAmb));
  const invKey = onlyKeyOf(inv.value, ["InvoiceID", "InvoiceNumber"] as const);
  if (invKey === undefined || typeof invKey.value !== "string") return fail(badInvoice);
  const ref = invKey.value;
  const badNumber = () =>
    ref === "" ||
    ref.length > INVOICE_NUMBER_MAX ||
    ref.trim() !== ref ||
    ref.includes(",") ||
    NUMBER_HIDDEN.test(ref) ||
    // filler-only (e.g. U+3164): not trimmed, but nothing once cleaned (L3)
    visiblyBlank(ref);
  if (invKey.key === "InvoiceID" ? !GUID.test(ref) : badNumber()) {
    return fail(badInvoice);
  }

  const acct = get("Account");
  const badAccount = deny(
    "payment-bad-account",
    "malformed",
    `Refusing ${at}: Account must be an object with exactly one of AccountID (a GUID) or Code (1 to 10 letters or digits).`,
  );
  if (!acct.present || !isRecord(acct.value)) return fail(badAccount);
  const acctAmb = ambiguousKeyOf(acct.value);
  if (acctAmb !== undefined) return fail(ambiguous(acctAmb));
  const acctKey = onlyKeyOf(acct.value, ["AccountID", "Code"] as const);
  if (acctKey === undefined || typeof acctKey.value !== "string") return fail(badAccount);
  if (!(acctKey.key === "AccountID" ? GUID : ACCOUNT_CODE).test(acctKey.value)) return fail(badAccount);

  const date = get("Date").value;
  if (typeof date !== "string" || !realDate(date)) {
    return fail(deny("payment-bad-date", "malformed", `Refusing ${at}: Date must be a real calendar date written YYYY-MM-DD.`));
  }

  const amount = get("Amount").value;
  if (!goodAmount(amount)) {
    return fail(
      deny(
        "payment-bad-amount",
        "malformed",
        `Refusing ${at}: Amount must be a number greater than 0 and less than 1000000000000, with at most 2 decimal places.`,
      ),
    );
  }

  const reference = get("Reference");
  if (reference.present && typeof reference.value !== "string") {
    return fail(deny("payment-bad-reference", "malformed", `Refusing ${at}: Reference must be a string when present.`));
  }

  const status = get("Status");
  if (status.present && status.value !== "AUTHORISED") {
    return fail(deny("payment-bad-status", "financial_legal", `Refusing ${at}: Status, when present, must be exactly "AUTHORISED".`));
  }

  const reconciled = get("IsReconciled");
  if (reconciled.present && isTruthyFlag(reconciled.value)) {
    return fail(
      deny(
        "payment-reconciled",
        "financial_legal",
        `Refusing ${at}: a payment cannot be recorded as reconciled here. Leave IsReconciled out, or send false or null.`,
      ),
    );
  }

  const payment: PaymentIn = {
    target: { by: invKey.key === "InvoiceID" ? "id" : "number", ref },
    account: { by: acctKey.key, ref: acctKey.value },
    date,
    amount,
  };
  if (typeof reference.value === "string") payment.reference = reference.value;
  return { ok: true, payment };
}

/** The payments of a createPayment ("single": one flat payment) or
 *  createPayments ("list": `{ Payments: [...] }`, 1 to MAX_PAYMENTS) body,
 *  or the deny. Pure. */
export function readPayments(body: unknown, shape: Shape): PaymentsRead {
  const fail = (result: InspectResult): PaymentsRead => ({ ok: false, result });
  const noPayload = deny(
    "payment-no-payload",
    "malformed",
    shape === "single"
      ? "Refusing createPayment: the body must be one payment object."
      : `Refusing createPayments: the body must be { "Payments": [ ... ] } with 1 to ${MAX_PAYMENTS} payment objects.`,
  );
  if (!isRecord(body)) return fail(noPayload);

  let raw: unknown[];
  if (shape === "single") {
    if (getCaseInsensitive(body, "Payments").present) {
      return fail(
        deny(
          "payment-use-createpayments",
          "malformed",
          "Refusing createPayment: it takes one flat payment object. Send a Payments list with createPayments.",
        ),
      );
    }
    if (Object.keys(body).length === 0) return fail(noPayload);
    raw = [body];
  } else {
    const nonAscii = Object.keys(body).find((k) => !ASCII_ONLY.test(k));
    if (nonAscii !== undefined) return fail(ambiguous(nonAscii));
    const wrapper = getCaseInsensitive(body, "Payments");
    if (!wrapper.present) return fail(noPayload);
    if (wrapper.ambiguous) return fail(ambiguous("Payments"));
    if (Object.keys(body).length > 1) {
      return fail(
        deny(
          "payment-unexpected-key",
          "malformed",
          "Refusing createPayments: the body must carry only the Payments list, nothing beside it.",
        ),
      );
    }
    if (!Array.isArray(wrapper.value) || wrapper.value.length === 0) return fail(noPayload);
    if (wrapper.value.length > MAX_PAYMENTS) {
      return fail(
        deny(
          "payment-too-many",
          "malformed",
          `Refusing createPayments: at most ${MAX_PAYMENTS} payments per request. Split the payments across requests.`,
        ),
      );
    }
    raw = wrapper.value;
  }

  const payments: PaymentIn[] = [];
  for (const [i, p] of raw.entries()) {
    const r = readPayment(p, shape === "single" ? "the payment" : `payment ${i + 1}`);
    if (!r.ok) return fail(r.result);
    payments.push(r.payment);
  }

  const seen = new Set<string>();
  for (const { target } of payments) {
    const k = target.by === "id" ? `id:${normId(target.ref)}` : `number:${fold(target.ref)}`;
    if (seen.has(k)) return fail(repeated());
    seen.add(k);
  }
  return { ok: true, payments };
}

function repeated(): InspectResult {
  return deny(
    "payment-invoice-repeated",
    "financial_legal",
    "Refusing the payments: two of them name the same invoice. Pay each invoice once per request.",
  );
}

function inspectShape(req: InspectRequest, shape: Shape): InspectResult {
  const r = readPayments(req.body, shape);
  return r.ok ? { decision: "allow" } : r.result;
}

/** Sync inspector for createPayment (one flat payment). */
export function inspectPaymentCreate(req: InspectRequest): InspectResult {
  return inspectShape(req, "single");
}

/** Sync inspector for createPayments (`{ Payments: [...] }`). */
export function inspectPaymentsCreate(req: InspectRequest): InspectResult {
  return inspectShape(req, "list");
}

// --- the hook ------------------------------------------------------------------

const INVOICES_PATH = "/api.xro/2.0/Invoices";
/** An answer this long may be a page of a longer list: its matches are not trusted. */
const MAX_READ_RECORDS = 100;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;
const INVOICE_TYPES: ReadonlyArray<[string | undefined, string]> = [
  ["ACCPAY", "ACCPAY (bill)"],
  ["ACCREC", "ACCREC (sales invoice)"],
  [undefined, "unknown"],
];

function visiblyBlank(s: string): boolean {
  return cleanDialogText(s.replace(LONE_SURROGATE, " ")).trim() === "";
}

/** Fixed denies of the hook. Never carry upstream text or a caught error's. */
const readFailed = (status: number): InspectResult =>
  deny(
    "payment-invoice-read-failed",
    "malformed",
    `Refusing the payment: reading its invoice from Xero failed (HTTP ${status}). Nothing was recorded; try again later.`,
  );
const unreadable = (): InspectResult =>
  deny(
    "payment-invoice-unreadable",
    "malformed",
    "Refusing the payment: Xero's answer for its invoice could not be read (unexpected shape, too many records, " +
      "or no amount due). Nothing was recorded.",
  );
const notFound = (at: string): InspectResult =>
  deny("payment-invoice-not-found", "malformed", `Refusing ${at}: Xero has no invoice with that InvoiceID or InvoiceNumber.`);
const numberAmbiguous = (at: string): InspectResult =>
  deny(
    "payment-invoice-number-ambiguous",
    "financial_legal",
    `Refusing ${at}: more than one Xero invoice has that InvoiceNumber. Name that invoice by InvoiceID.`,
  );

/** One batched Invoices read: the records, or the deny. Throws propagate. */
async function readInvoiceList(
  lookup: UpstreamLookup,
  query: Record<string, string>,
): Promise<{ ok: true; invoices: Record<string, unknown>[] } | { ok: false; result: InspectResult }> {
  const res = await lookup.get(INVOICES_PATH, query);
  if (res.status < 200 || res.status > 299) return { ok: false, result: readFailed(res.status) };
  if (!isRecord(res.body) || !Array.isArray(res.body["Invoices"])) return { ok: false, result: unreadable() };
  if (res.body["Invoices"].length >= MAX_READ_RECORDS) return { ok: false, result: unreadable() };
  return { ok: true, invoices: invoicesOf(res) };
}

interface Resolved {
  pay: PaymentIn;
  inv: Record<string, unknown>;
  id: string;
  due: number;
}

function cents(n: number): number {
  return Math.round(n * 100);
}

/** The §3.2 summary and items for resolved payments, in request order. */
function approval(resolved: Resolved[]): InspectResult {
  const items: string[] = [];
  const read: ReadInvoice[] = [];
  let totalCents = 0;
  let dueCents = 0;
  let over = 0;
  let notAuthorised = 0;
  let nonAud = 0;
  let payeesUnknown = 0;
  const types = new Set<string>();
  for (const { pay, inv, due } of resolved) {
    const contact = inv["Contact"];
    const name = isRecord(contact) ? contact["Name"] : undefined;
    const payee = typeof name === "string" && !visiblyBlank(name) ? name : undefined;
    const cur = inv["CurrencyCode"];
    const currency = typeof cur === "string" ? cur : undefined;
    read.push({ payee, currency });
    const num = inv["InvoiceNumber"];
    const target =
      typeof num === "string" && !visiblyBlank(num)
        ? { kind: "Invoice" as const, by: "number" as const, ref: num }
        : { kind: "Invoice" as const, by: pay.target.by, ref: pay.target.ref };
    items.push(
      paymentItem({
        target,
        payee: payee ?? null,
        account: { kind: "named", number: pay.account.ref },
        amount: pay.amount,
        currency: currency ?? null,
      }, { foldMiddleDot: true }),
    );
    totalCents += cents(pay.amount);
    dueCents += cents(due);
    if (cents(pay.amount) > cents(due)) over += 1;
    if (inv["Status"] !== "AUTHORISED") notAuthorised += 1;
    if (currency !== XERO_EXPECTED_CURRENCY) nonAud += 1;
    if (payee === undefined) payeesUnknown += 1;
    const type = inv["Type"];
    types.add((INVOICE_TYPES.find(([t]) => t !== undefined && t === type) ?? INVOICE_TYPES[2]!)[1]);
  }

  const summary: Record<string, Primitive> = {
    total: totalCents / 100,
    payments: resolved.length,
    amountDue: dueCents / 100,
  };
  if (over > 0) summary["overAmountDue"] = over;
  if (notAuthorised > 0) summary["notAuthorised"] = notAuthorised;
  if (nonAud > 0) summary["nonAudInvoices"] = nonAud;
  if (payeesUnknown > 0) summary["payeesUnknown"] = payeesUnknown;
  summary["date"] = [...new Set(resolved.map((r) => r.pay.date))].join(", ");
  summary["invoiceTypes"] = INVOICE_TYPES.map(([, label]) => label).filter((l) => types.has(l)).join(", ");
  summary["currency"] = currencyText(read, resolved.length);
  const references = resolved
    .map((r) => (r.pay.reference === undefined ? "" : cleanDialogText(r.pay.reference.replace(LONE_SURROGATE, " ")).trim()))
    .filter((v) => v !== "");
  const reference = list(references, cutAccount);
  if (reference !== undefined) summary["reference"] = reference;
  const accounts = list(resolved.map((r) => r.pay.account.ref));
  if (accounts !== undefined) summary["accounts"] = accounts;

  return { decision: "elicit", category: "financial_legal", reason: "payment-approval", summary, items };
}

/** The `inspectUpstream` hook for one body shape: reads every target invoice
 *  (at most `GET /Invoices?IDs=` then `GET /Invoices?InvoiceNumbers=`), fails
 *  closed on a failed, unreadable, missing, ambiguous or repeated target, and
 *  otherwise elicits with the §3.2 summary and items. A lookup throw is not
 *  caught: the scaffold denies the write. */
function paymentTargetsHook(shape: Shape): (req: InspectRequest, lookup: UpstreamLookup) => Promise<InspectResult> {
  return async (req, lookup) => {
    const r = readPayments(req.body, shape);
    if (!r.ok) return r.result;
    const { payments } = r;
    const at = (i: number) => (shape === "single" ? "the payment" : `payment ${i + 1}`);

    const ids = payments.filter((p) => p.target.by === "id").map((p) => p.target.ref);
    const numbers = payments.filter((p) => p.target.by === "number").map((p) => p.target.ref);
    let byId: Record<string, unknown>[] = [];
    let byNumber: Record<string, unknown>[] = [];
    if (ids.length > 0) {
      const read = await readInvoiceList(lookup, { IDs: ids.join(",") });
      if (!read.ok) return read.result;
      byId = read.invoices;
    }
    if (numbers.length > 0) {
      const read = await readInvoiceList(lookup, { InvoiceNumbers: numbers.join(",") });
      if (!read.ok) return read.result;
      byNumber = read.invoices;
    }

    const resolved: Resolved[] = [];
    for (const [i, pay] of payments.entries()) {
      const { by, ref } = pay.target;
      const matches =
        by === "id"
          ? byId.filter((inv) => typeof inv["InvoiceID"] === "string" && normId(inv["InvoiceID"]) === normId(ref))
          : byNumber.filter((inv) => typeof inv["InvoiceNumber"] === "string" && fold(inv["InvoiceNumber"]) === fold(ref));
      if (matches.length === 0) return notFound(at(i));
      if (matches.length > 1) return by === "id" ? repeated() : numberAmbiguous(at(i));
      const inv = matches[0]!;
      const id = inv["InvoiceID"];
      const due = inv["AmountDue"];
      if (typeof id !== "string" || typeof due !== "number" || !Number.isFinite(due)) return unreadable();
      resolved.push({ pay, inv, id: normId(id), due });
    }
    if (new Set(resolved.map((x) => x.id)).size !== resolved.length) return repeated();
    return approval(resolved);
  };
}

/** `inspectUpstream` for createPayment (one flat payment). */
export const inspectPaymentTargets = paymentTargetsHook("single");
/** `inspectUpstream` for createPayments (`{ Payments: [...] }`). */
export const inspectPaymentsTargets = paymentTargetsHook("list");

// --- the renderer ----------------------------------------------------------------

/** Warning counts, shown only as positive finite numbers and summed into the headline. */
const WARNING_KEYS = ["overAmountDue", "notAuthorised", "nonAudInvoices", "payeesUnknown"] as const;
const NUMBER_KEYS = ["total", "payments", "amountDue"] as const;
const TEXT_KEYS = ["date", "invoiceTypes", "currency", "reference", "accounts"] as const;
/** Summary keys the hook produces; a summary with none of them is no read. */
const HOOK_KEYS = [...NUMBER_KEYS, ...WARNING_KEYS, ...TEXT_KEYS];

/** Per-op renderer for createPayment and createPayments (§3.2). Shows only the
 *  hook's facts, each only with its expected type, warnings before the
 *  informational facts, so every warning stays in the 8-fact window. Fixed
 *  text and numbers only in the headline. */
export const paymentRenderer: ElicitRenderer = (input) => {
  const base = `Confirm Xero payment (${input.operationId})`;
  const s = input.inspectorSummary ?? {};
  const own = (k: string): Primitive | undefined => (Object.hasOwn(s, k) ? s[k] : undefined);
  if (!HOOK_KEYS.some((k) => Object.hasOwn(s, k))) return { headline: base, facts: { invoicesNotRead: "not read" } };

  const facts: FormFields = {};
  for (const k of NUMBER_KEYS) {
    const v = own(k);
    if (typeof v === "number" && Number.isFinite(v)) facts[k] = v;
  }
  let warnings = 0;
  for (const k of WARNING_KEYS) {
    const v = own(k);
    if (typeof v === "number" && Number.isFinite(v) && v > 0) {
      facts[k] = v;
      warnings += v;
    }
  }
  for (const k of TEXT_KEYS) {
    const v = own(k);
    if (typeof v === "string") facts[k] = v;
  }
  const headline = warnings > 0 ? `${base}: ${warnings} warning${warnings === 1 ? "" : "s"} in the facts` : base;
  return { headline, facts };
};
