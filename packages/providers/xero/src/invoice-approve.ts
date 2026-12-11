// Invoice approval (plan 2026-12-03-xero-approve-and-pay §2.1, §3.1, card A).
//
// updateInvoice stays a static `allow` for every DRAFT/SUBMITTED edit. A body
// that asks to authorise the invoice (any item with an unambiguous `Status`
// that upper-cases to AUTHORISED) is an approval request and never reaches
// the draft path: it is either the accept shape, a status-only body on the
// by-id endpoint, which is escalated to `elicit`, or a deny. Everything else
// keeps `inspectInvoiceDraft` / `inspectStoredInvoice` byte for byte.
//
// Accept shape: the flat object or `{ Invoices: [item] }` (any casing, one
// item), the item's keys being `Status` (exactly "AUTHORISED") and optionally
// `InvoiceID` (equal to the path id), the path id a GUID.
//
// The hook reads the stored invoice (one GET of the path id), requires it to
// be DRAFT or SUBMITTED, and returns its facts for the dialog. It runs again
// on replay before the grant is redeemed (plan §1.2), so a status that moved
// denies. What the Display digest binds: the facts (status, the two warnings,
// type, number, contact name, total, currency, due date) plus two items,
// `last edited in Xero <UpdatedDateUTC>` (SEC-adj-xap I-2) and `content
// fingerprint <32 hex>` (plan §10, invoice-fingerprint.ts), so any edit of the
// stored invoice (line items, tracking, accounts, dates, reference) changes
// the digest and no grant is redeemed, whether or not it moved UpdatedDateUTC.
// An approval that elicits marks the invoice as authorising and an invoice
// edited moments ago cannot be authorised (invoice-interlock.ts, I-1), so an
// edit cannot race the authorise within one session. Across sessions the race
// is detected after the fact: after the approved authorise,
// `afterInvoiceAuthorise` reads the invoice once more and warns on a changed
// fingerprint, a status other than AUTHORISED or a failed read (plan §10). Messages, reasons
// and warnings are fixed text: no request or upstream string, only the HTTP
// status number.

import {
  encodeLookupPath,
  type AfterApprovedWriteResult,
  type ApprovedWrite,
  type ElicitRenderer,
  type FormFields,
  type InspectRequest,
  type InspectResult,
  type Primitive,
  type SurfaceReviewCategory,
  type UpstreamLookup,
  type UpstreamLookupResult,
} from "@local/shared";
import { XERO_EXPECTED_CURRENCY } from "./batch-payment.js";
import { dueDate, onlyRecord } from "./email-invoice.js";
import { inspectInvoiceDraft, normId, readItems } from "./inspectors/drafts.js";
import { ambiguousKeyDeny, ASCII_ONLY, fold, getCaseInsensitive, isRecord } from "./inspectors/keys.js";
import { inspectStoredInvoice } from "./inspectors/stored-status.js";
import { FINGERPRINT_SHOWN_HEX, invoiceFingerprint } from "./invoice-fingerprint.js";
import { checkAndMarkAuthorising } from "./invoice-interlock.js";

const INVOICE_TEMPLATE = "/api.xro/2.0/Invoices/{InvoiceID}";
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CURRENCY = /^[A-Z]{3}$/;
const AUTHORISED = "AUTHORISED";
const STATUS = "Status";
const ID_FIELD = "InvoiceID";
const ALLOWED_KEYS = new Set([fold(STATUS), fold(ID_FIELD)]);
const NOT_READ = "not read";

/** Stored status → the shown transition (fixed text, never upstream text). */
const TRANSITIONS: Readonly<Record<string, string>> = {
  DRAFT: "DRAFT → AUTHORISED",
  SUBMITTED: "SUBMITTED → AUTHORISED",
};

const TYPES: Readonly<Record<string, string>> = {
  ACCREC: "ACCREC (sales invoice)",
  ACCPAY: "ACCPAY (bill)",
};

function deny(category: SurfaceReviewCategory, reason: string, message: string): InspectResult {
  return { decision: "deny", category, reason, message };
}

const ELICIT: InspectResult = { decision: "elicit", category: "financial_legal", reason: "invoice-approve" };

const EXTRA_FIELDS = deny(
  "irreversible",
  "invoice-approve-extra-fields",
  'To approve (authorise) an invoice, send only Status "AUTHORISED", optionally with the same InvoiceID as the path. ' +
    'Any other field is refused beside it: edit the draft in one call (Status "DRAFT" or "SUBMITTED"), then authorise it ' +
    "in a separate call with a status-only body.",
);
const MULTIPLE_ITEMS = deny(
  "malformed",
  "invoice-approve-multiple-items",
  'Authorising takes exactly one invoice: the one in the path. Send one item with only Status "AUTHORISED".',
);
const BAD_ID = deny(
  "malformed",
  "invoice-approve-bad-id",
  "To authorise an invoice, the path must carry its Xero InvoiceID (a GUID).",
);
const ID_MISMATCH = deny(
  "malformed",
  "invoice-approve-id-mismatch",
  "The body's InvoiceID must match the invoice in the path; send the same id or omit it.",
);
const STATUS_SPELLING = deny(
  "malformed",
  "invoice-approve-status-spelling",
  'Send Status exactly as "AUTHORISED" to authorise an invoice.',
);
const ambiguous = (key: string): InspectResult => ambiguousKeyDeny("invoice-approve-ambiguous-key", "an invoice", key);

const NOT_FOUND = deny("malformed", "invoice-approve-not-found", "The invoice to authorise was not found in Xero.");
const readFailed = (status: number): InspectResult =>
  deny(
    "malformed",
    "invoice-approve-read-failed",
    `Reading the invoice before authorising it failed (upstream status ${status}), so the request was refused.`,
  );
const UNREADABLE = deny(
  "malformed",
  "invoice-approve-read-unreadable",
  "Reading the invoice before authorising it returned an answer that could not be read, so the request was refused.",
);
const NOT_DRAFT_UPSTREAM = deny(
  "irreversible",
  "invoice-approve-not-draft-upstream",
  "Only a DRAFT or SUBMITTED invoice can be authorised here; this invoice is not a draft in Xero " +
    "(authorised, paid, voided and deleted invoices cannot be changed through this API).",
);

export type ApproveRequest =
  | { kind: "none" }
  | { kind: "accept"; pathId: string }
  | { kind: "deny"; result: InspectResult };

/** Whether `req` asks to authorise the invoice, and if so whether it is the
 *  accept shape. Pure: the sync inspector and the hook each call it. */
export function approveRequest(req: InspectRequest): ApproveRequest {
  const read = readItems(req.body, "Invoices");
  if (!read.ok) return { kind: "none" };
  const isApproval = read.items.some((item) => {
    const s = getCaseInsensitive(item, STATUS);
    return !s.ambiguous && typeof s.value === "string" && s.value.toUpperCase() === AUTHORISED;
  });
  if (!isApproval) return { kind: "none" };

  const refuse = (result: InspectResult): ApproveRequest => ({ kind: "deny", result });
  if (read.items.length !== 1) return refuse(MULTIPLE_ITEMS);
  const item = read.items[0]!;

  // A non-ASCII key that folds onto Status or InvoiceID is a lookalike: which
  // value Xero applies is unclear. Any other key, ASCII or not, is an extra
  // field (named by a fixed constant, never by the request's spelling).
  for (const key of Object.keys(item)) {
    const folded = fold(key);
    if (!ASCII_ONLY.test(key) && ALLOWED_KEYS.has(folded)) {
      return refuse(ambiguous(folded === fold(STATUS) ? STATUS : ID_FIELD));
    }
  }
  const idKey = getCaseInsensitive(item, ID_FIELD);
  if (idKey.ambiguous) return refuse(ambiguous(ID_FIELD));
  if (Object.keys(item).some((k) => !ALLOWED_KEYS.has(fold(k)))) return refuse(EXTRA_FIELDS);

  if (getCaseInsensitive(item, STATUS).value !== AUTHORISED) return refuse(STATUS_SPELLING);

  const pathId = req.pathParams?.[ID_FIELD];
  if (typeof pathId !== "string" || !GUID.test(pathId)) return refuse(BAD_ID);
  if (idKey.present) {
    if (typeof idKey.value !== "string" || normId(idKey.value) !== normId(pathId)) return refuse(ID_MISMATCH);
  }
  return { kind: "accept", pathId };
}

/** Sync inspector for updateInvoice: approval requests are elicited or
 *  denied here; every other request is `inspectInvoiceDraft`'s. */
export function inspectInvoiceUpdate(req: InspectRequest): InspectResult {
  const a = approveRequest(req);
  if (a.kind === "none") return inspectInvoiceDraft(req);
  return a.kind === "accept" ? ELICIT : a.result;
}

/** `inspectUpstream` for updateInvoice: an approval request reads the stored
 *  invoice and returns its facts; every other request is
 *  `inspectStoredInvoice`'s. Lookup throws are left to the scaffold (deny). */
export async function inspectStoredInvoiceUpdate(req: InspectRequest, lookup: UpstreamLookup): Promise<InspectResult> {
  const a = approveRequest(req);
  if (a.kind === "none") return inspectStoredInvoice(req, lookup);
  // Defensive: the sync inspector already denied any other approval shape.
  if (a.kind !== "accept") return BAD_ID;

  const res = await lookup.get(encodeLookupPath(INVOICE_TEMPLATE, { InvoiceID: a.pathId }));
  if (res.status === 404) return NOT_FOUND;
  if (res.status < 200 || res.status > 299) return readFailed(res.status);
  const inv = onlyRecord(res.body, "Invoices", ID_FIELD, a.pathId);
  const status = inv?.["Status"];
  if (inv === undefined || typeof status !== "string") return UNREADABLE;
  const transition = Object.hasOwn(TRANSITIONS, status.toUpperCase()) ? TRANSITIONS[status.toUpperCase()] : undefined;
  if (transition === undefined) return NOT_DRAFT_UPSTREAM;

  // The content version binds every field the facts do not (line items,
  // accounts, dates, reference): an edit moves it, hence the display digest.
  const version = versionText(inv["UpdatedDateUTC"]);
  if (version === undefined) return UNREADABLE;

  const summary: Record<string, Primitive> = { status: transition };
  const cur = inv["CurrencyCode"];
  if (cur !== XERO_EXPECTED_CURRENCY) summary["nonAudInvoice"] = true;
  const contact = isRecord(inv["Contact"]) ? inv["Contact"] : undefined;
  const name = contact?.["Name"];
  const hasName = typeof name === "string" && name.trim() !== "";
  if (hasName && unusualName(name)) summary["contactNameUnusual"] = true;
  const type = inv["Type"];
  summary["type"] = typeof type === "string" && Object.hasOwn(TYPES, type) ? TYPES[type]! : "unknown";
  const num = inv["InvoiceNumber"];
  // A blank number is still shown, as emailInvoice does.
  if (typeof num === "string") summary["invoiceNumber"] = num;
  if (hasName) summary["contact"] = name;
  const total = inv["Total"];
  if (typeof total === "number" && Number.isFinite(total)) summary["total"] = total;
  if (typeof cur === "string" && CURRENCY.test(cur)) summary["currency"] = cur;
  const due = dueDate(inv);
  if (due !== undefined) summary["dueDate"] = due;
  // The whole-invoice fingerprint (§10) binds every content field directly,
  // whether or not an edit moved `UpdatedDateUTC`. Awaited here, before the
  // interlock's check-and-mark below (which must have no await after it).
  const items = [`last edited in Xero ${version}`, await fingerprintItem(inv)];

  // Interlock (SEC-adj-xap I-1): no await between this check-and-mark and
  // the return, so a concurrent edit of this invoice either already holds it
  // (this approval is refused) or will be refused while it is authorising.
  const held = checkAndMarkAuthorising(a.pathId, typeof num === "string" && num !== "" ? num : undefined);
  if (held) return held;
  return { ...ELICIT, summary, items };
}

const FINGERPRINT_ITEM = "content fingerprint ";

/** The Display item that binds the stored invoice's whole content (§10). */
async function fingerprintItem(inv: Readonly<Record<string, unknown>>): Promise<string> {
  return FINGERPRINT_ITEM + (await invoiceFingerprint(inv)).slice(0, FINGERPRINT_SHOWN_HEX);
}

// --- §10: the post-write check -------------------------------------------
//
// Xero has no conditional update: an edit landing between the replay's read
// and Xero's write is authorised unseen (E2; the interlock covers only this
// session). After the approved authorise answered 2xx, the scaffold calls
// this hook (`afterApprovedWrite`, only on that path): one more GET of the
// invoice, its fingerprint recomputed and compared with the one the user
// approved (the Display's content item), and its status checked. It detects
// the race after the fact; it never voids anything. Warnings are fixed text.

export const INVOICE_AUTHORISED_CHANGED_WARNING =
  "WARNING: the invoice read after authorising differs from the one the user approved (it may have been edited " +
  "concurrently, or Xero changed fields when authorising). Tell the user to review the invoice in Xero and void it " +
  "there if needed. It was not voided automatically.";
export const INVOICE_AUTHORISED_STATUS_WARNING =
  "WARNING: after the authorise, Xero does not report this invoice as AUTHORISED, so what was authorised could not be " +
  "confirmed. Tell the user to review the invoice in Xero and void it there if needed. It was not voided automatically.";
export const INVOICE_AUTHORISED_UNVERIFIED_WARNING =
  "WARNING: the authorise was sent and Xero accepted it, but the invoice could not be read back and compared with the " +
  "one the user approved (could not verify). Tell the user to check in Xero that the authorised invoice is the one " +
  "they approved, and void it there if needed. It was not voided automatically.";

const UNVERIFIED: AfterApprovedWriteResult = {
  warnings: [INVOICE_AUTHORISED_UNVERIFIED_WARNING],
  reason: "invoice-authorise-unverified",
};

/** `afterApprovedWrite` for updateInvoice: after an approved authorise, read
 *  the invoice once and compare. `undefined` when it matches (or the request
 *  was not an authorise). Never throws. */
export async function afterInvoiceAuthorise(
  req: InspectRequest,
  approved: ApprovedWrite,
  lookup: UpstreamLookup,
): Promise<AfterApprovedWriteResult | undefined> {
  const a = approveRequest(req);
  if (a.kind !== "accept") return undefined;
  const shown = approved.items?.find((i) => i.startsWith(FINGERPRINT_ITEM));
  if (shown === undefined) return UNVERIFIED;
  let res: UpstreamLookupResult;
  try {
    res = await lookup.get(encodeLookupPath(INVOICE_TEMPLATE, { InvoiceID: a.pathId }));
  } catch {
    return UNVERIFIED;
  }
  if (res.status < 200 || res.status > 299) return UNVERIFIED;
  const inv = onlyRecord(res.body, "Invoices", ID_FIELD, a.pathId);
  if (inv === undefined) return UNVERIFIED;

  const warnings: string[] = [];
  let reason: string | undefined;
  if ((await fingerprintItem(inv)) !== shown) {
    warnings.push(INVOICE_AUTHORISED_CHANGED_WARNING);
    reason = "invoice-authorise-content-changed";
  }
  if (inv["Status"] !== AUTHORISED) {
    warnings.push(INVOICE_AUTHORISED_STATUS_WARNING);
    reason ??= "invoice-authorise-status-unconfirmed";
  }
  return warnings.length > 0 ? { warnings, reason: reason! } : undefined;
}

const MS_VERSION = /^\/Date\((\d{1,15})([+-]\d{4})?\)\/$/;
const ISO_VERSION = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z?$/;

/** The stored `UpdatedDateUTC` as shown: `/Date(ms±hhmm)/` as an ISO time,
 *  an ISO string as is; anything else is undefined (the hook fails closed). */
function versionText(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const m = MS_VERSION.exec(v);
  if (m) return new Date(Number(m[1])).toISOString();
  return ISO_VERSION.test(v) ? v : undefined;
}

/** A contact name that may pose as another once the dialog collapses
 *  whitespace and fillers (M4a): any non-ASCII or control character, any
 *  whitespace other than a single U+0020, or surrounding whitespace. */
function unusualName(name: string): boolean {
  return !ASCII_ONLY.test(name) || /\p{Cc}/u.test(name) || /[^\S ]/.test(name) || name.includes("  ") || name !== name.trim();
}

/** Summary keys the hook produces, in display order; a summary with none of
 *  them is no read (the battery probe). */
const STRING_FACTS = ["status", "type", "invoiceNumber", "contact"] as const;

/** Per-op renderer for `xero.accounting.updateInvoice` (plan §3.1): the
 *  hook's facts in fixed order, each only with its expected type. */
export const invoiceApproveRenderer: ElicitRenderer = (input) => {
  const headline = `Confirm Xero invoice approval (${input.operationId})`;
  const s = input.inspectorSummary ?? {};
  const get = (k: string): Primitive | undefined => (Object.hasOwn(s, k) ? s[k] : undefined);
  const str = (k: string): string | undefined => {
    const v = get(k);
    return typeof v === "string" ? v : undefined;
  };
  const keys = [...STRING_FACTS, "nonAudInvoice", "contactNameUnusual", "total", "currency", "dueDate"];
  if (!keys.some((k) => Object.hasOwn(s, k))) return { headline, facts: { invoiceNotRead: NOT_READ } };

  // Warnings first (slots 2-3), so with both a 9th, informational fact
  // (dueDate) is the one past the 8-fact window.
  const facts: FormFields = {};
  const status = str("status");
  if (status !== undefined) facts["status"] = status;
  if (get("nonAudInvoice") === true) facts["nonAudInvoice"] = true;
  if (get("contactNameUnusual") === true) facts["contactNameUnusual"] = true;
  for (const k of ["type", "invoiceNumber", "contact"] as const) {
    const v = str(k);
    if (v !== undefined) facts[k] = v;
  }
  const total = get("total");
  if (typeof total === "number" && Number.isFinite(total)) facts["total"] = total;
  for (const k of ["currency", "dueDate"] as const) {
    const v = str(k);
    if (v !== undefined) facts[k] = v;
  }
  return { headline, facts };
};
