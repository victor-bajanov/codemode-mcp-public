// emailInvoice approval (plan 2026-12-03-xero-approval-cards §2.4, card C3).
//
// `emailInvoiceDisplay` is the entry's display-only upstream hook: it reads
// the invoice named by the path, then its contact, and returns shown facts
// only. It never decides anything; the scaffold ignores it when it throws.
// `emailInvoiceRenderer` is the per-op elicit renderer that lays those facts
// out in a fixed order:
//
//   invoiceId (path)
//   one of invoiceNotRead | contactNotRead | noEmailAddress, or none
//   invoiceNumber, total, currency, dueDate, contact, emailTo
//
// `invoiceNotRead` excludes every fact after it; `contactNotRead` excludes
// `emailTo`. At most 8 facts by construction. Upstream strings (number,
// contact name, addresses) are shown only as fact values, which the scaffold
// sanitises and cuts; warning texts are fixed here.

import {
  encodeLookupPath,
  type ElicitRenderer,
  type FormFields,
  type InspectRequest,
  type Primitive,
  type UpstreamLookup,
  type UpstreamLookupResult,
} from "@local/shared";
import { cleanDialogText } from "@local/scaffold";
import { normId } from "./inspectors/drafts.js";
import { isRecord } from "./inspectors/keys.js";

const INVOICE_TEMPLATE = "/api.xro/2.0/Invoices/{InvoiceID}";
const CONTACT_TEMPLATE = "/api.xro/2.0/Contacts/{ContactID}";
const LIST_MAX = 3;
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CURRENCY = /^[A-Z]{3}$/;
const ISO_DAY = /^\d{4}-\d{2}-\d{2}/;
const MS_DATE = /^\/Date\((-?\d+)([+-]\d{4})?\)\/$/;

const NOT_READ = "not read";
const UNREADABLE = "the answer could not be read";

/** What the hook adds to the approval (structurally the scaffold's
 *  `DisplayUpstreamResult`). */
export interface EmailInvoiceDisplayResult {
  summary?: Record<string, Primitive>;
  items?: readonly string[];
}

/** Most UTF-16 units of one shown address: 3 cut addresses (56 + `…`), two
 *  `, ` and ` (+NNN)` stay under the scaffold's 200-unit fact value, so a
 *  long address cannot cut later recipients or the count. */
const ADDRESS_MAX = 56;

/** `s` cut to `ADDRESS_MAX` UTF-16 units without splitting a surrogate pair,
 *  with `…` when cut. */
function cutAddress(s: string): string {
  if (s.length <= ADDRESS_MAX) return s;
  let end = ADDRESS_MAX;
  const last = s.charCodeAt(end - 1);
  if (last >= 0xd800 && last <= 0xdbff) end -= 1;
  return `${s.slice(0, end)}…`;
}

/** First `LIST_MAX` distinct values, comma-joined, with ` (+N)` for the rest.
 *  Residual: a value that itself contains `, ` or ` (+9)` reads as extra
 *  recipients; values are untrusted and shown literally, so this is accepted. */
function list(values: Iterable<string>, cut: (s: string) => string = (s) => s): string | undefined {
  // Dedupe on the uncut values, then cut only the shown ones: two distinct
  // addresses with a common prefix stay two, and (+N) never under-counts.
  const distinct = [...new Set(values)];
  if (distinct.length === 0) return undefined;
  const shown = distinct.slice(0, LIST_MAX).map(cut).join(", ");
  return distinct.length > LIST_MAX ? `${shown} (+${distinct.length - LIST_MAX})` : shown;
}

function httpFailure(res: UpstreamLookupResult): string | undefined {
  return res.status >= 200 && res.status <= 299 ? undefined : `Xero answered HTTP ${res.status}`;
}

/** The single record under `key` whose `idKey` equals `id` (GUID compare). */
export function onlyRecord(body: unknown, key: string, idKey: string, id: string): Record<string, unknown> | undefined {
  const arr = isRecord(body) ? body[key] : undefined;
  if (!Array.isArray(arr) || arr.length !== 1) return undefined;
  const rec: unknown = arr[0];
  if (!isRecord(rec)) return undefined;
  const got = rec[idKey];
  return typeof got === "string" && normId(got) === normId(id) ? rec : undefined;
}

/** `YYYY-MM-DD` from `DueDateString`, else from `/Date(ms±hhmm)/` in `DueDate`. */
export function dueDate(inv: Record<string, unknown>): string | undefined {
  const s = inv["DueDateString"];
  if (typeof s === "string" && ISO_DAY.test(s)) return s.slice(0, 10);
  const d = inv["DueDate"];
  const m = typeof d === "string" ? MS_DATE.exec(d) : null;
  if (!m) return undefined;
  const ms = Number(m[1]);
  if (!Number.isSafeInteger(ms)) return undefined;
  const date = new Date(ms);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString().slice(0, 10);
}

/** Cleaned, non-blank, uncut addresses: the contact's own, then each contact
 *  person included in emails (`list` dedupes them and cuts the shown ones). */
function recipients(contact: Record<string, unknown>): string[] {
  const raw: unknown[] = [contact["EmailAddress"]];
  const persons = contact["ContactPersons"];
  if (Array.isArray(persons)) {
    for (const p of persons) {
      if (isRecord(p) && p["IncludeInEmails"] === true) raw.push(p["EmailAddress"]);
    }
  }
  const out: string[] = [];
  for (const v of raw) {
    if (typeof v !== "string") continue;
    const cleaned = cleanDialogText(v).trim();
    if (cleaned !== "") out.push(cleaned);
  }
  return out;
}

/** Display-only hook: reads `GET /Invoices/{InvoiceID}`, then
 *  `GET /Contacts/{ContactID}` when the invoice names a GUID contact. A
 *  failed or unexpected answer becomes a fixed warning fact; a throw (no
 *  path id, a refused lookup) is left to the scaffold, which ignores it. */
export async function emailInvoiceDisplay(req: InspectRequest, lookup: UpstreamLookup): Promise<EmailInvoiceDisplayResult> {
  const id = req.pathParams?.["InvoiceID"] ?? "";
  const res = await lookup.get(encodeLookupPath(INVOICE_TEMPLATE, { InvoiceID: id }));
  const failed = httpFailure(res);
  if (failed !== undefined) return { summary: { invoiceNotRead: failed } };
  const inv = onlyRecord(res.body, "Invoices", "InvoiceID", id);
  if (!inv) return { summary: { invoiceNotRead: UNREADABLE } };

  const summary: Record<string, Primitive> = {};
  const num = inv["InvoiceNumber"];
  // A blank number is still shown (the page renders it as "(empty)"), so a
  // read invoice always carries `invoiceNumber` when Xero sent a string.
  if (typeof num === "string") summary["invoiceNumber"] = num;
  const total = inv["Total"];
  if (typeof total === "number" && Number.isFinite(total)) summary["total"] = total;
  const cur = inv["CurrencyCode"];
  if (typeof cur === "string" && CURRENCY.test(cur)) summary["currency"] = cur;
  const due = dueDate(inv);
  if (due !== undefined) summary["dueDate"] = due;
  const invContact = isRecord(inv["Contact"]) ? inv["Contact"] : undefined;
  const name = invContact?.["Name"];
  if (typeof name === "string" && name.trim() !== "") summary["contact"] = name;

  const contactId = invContact?.["ContactID"];
  if (typeof contactId !== "string" || !GUID.test(contactId)) {
    summary["contactNotRead"] = NOT_READ;
    return { summary };
  }
  const cres = await lookup.get(encodeLookupPath(CONTACT_TEMPLATE, { ContactID: contactId }));
  const cfailed = httpFailure(cres);
  const contact = cfailed === undefined ? onlyRecord(cres.body, "Contacts", "ContactID", contactId) : undefined;
  if (!contact) {
    summary["contactNotRead"] = cfailed ?? UNREADABLE;
    return { summary };
  }
  const to = list(recipients(contact), cutAddress);
  if (to === undefined) summary["noEmailAddress"] = true;
  else summary["emailTo"] = to;
  return { summary };
}

/** Summary keys the hook can produce; a summary with none of them is no read. */
const HOOK_KEYS = [
  "invoiceNotRead",
  "contactNotRead",
  "noEmailAddress",
  "invoiceNumber",
  "total",
  "currency",
  "dueDate",
  "contact",
  "emailTo",
] as const;

/** Per-op renderer for `xero.accounting.emailInvoice`. Shows only its own
 *  facts, each only with its expected type, in plan order. */
export const emailInvoiceRenderer: ElicitRenderer = (input) => {
  const headline = `Confirm Xero email invoice (${input.operationId})`;
  const facts: FormFields = {};
  const id = input.pathParams["InvoiceID"];
  if (id !== undefined) facts["invoiceId"] = id;

  const s = input.inspectorSummary ?? {};
  const str = (k: string): string | undefined => {
    const v = Object.hasOwn(s, k) ? s[k] : undefined;
    return typeof v === "string" ? v : undefined;
  };
  const read = HOOK_KEYS.some((k) => Object.hasOwn(s, k));
  const invoiceNotRead = read ? str("invoiceNotRead") : NOT_READ;
  if (invoiceNotRead !== undefined) {
    facts["invoiceNotRead"] = invoiceNotRead;
    return { headline, facts };
  }

  const contactNotRead = str("contactNotRead");
  if (contactNotRead !== undefined) facts["contactNotRead"] = contactNotRead;
  else if (s["noEmailAddress"] === true) facts["noEmailAddress"] = true;

  const invoiceNumber = str("invoiceNumber");
  if (invoiceNumber !== undefined) facts["invoiceNumber"] = invoiceNumber;
  const total = s["total"];
  if (typeof total === "number" && Number.isFinite(total)) facts["total"] = total;
  for (const k of ["currency", "dueDate", "contact"] as const) {
    const v = str(k);
    if (v !== undefined) facts[k] = v;
  }
  const emailTo = str("emailTo");
  if (emailTo !== undefined && contactNotRead === undefined) facts["emailTo"] = emailTo;
  return { headline, facts };
};
