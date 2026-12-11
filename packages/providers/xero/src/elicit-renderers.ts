// Xero approval-dialog renderers (D-1). Each returns a headline and the
// resolved facts the dialog SHOWS (never inputs; the form is confirm-only and
// the scaffold adds the `Request: METHOD path` and `Query:` lines itself).
//
// Rules every renderer keeps:
// - Targets (invoice, employee, pay run) come from the decoded path
//   parameters, never from the body: the path is what goes on the wire.
// - Bodies are read the way Xero reads them: property names match
//   case-insensitively (inspectors/keys.ts). A key spelled twice, or only as a
//   non-ASCII lookalike, is unreadable: its value is left out (a total that
//   depends on it becomes "not numeric") and the key is listed under
//   `ambiguousKeys`.
// - Top-level body keys other than the expected collection are listed under
//   `unexpectedKeys`, so a decoy beside the real payload is visible (F2-3).
// - Inspector summary primitives are appended after the renderer's own facts
//   and never override them (wave 2/3 inspectors add their facts this way).

import type { ElicitRenderer, ElicitRendererInput, FormFields, Primitive } from "@local/shared";
import { fold, getCaseInsensitive } from "./inspectors/keys.js";
import { cleanDialogText } from "@local/scaffold";
import { ASSUMED_CURRENCY, MAX_ITEMS, readBatchPayments } from "./batch-payment.js";

const LIST_MAX = 3;

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/** Body reader that records every key it could not read unambiguously. */
class Reader {
  readonly ambiguous = new Set<string>();

  get(obj: unknown, key: string): unknown {
    if (!isRecord(obj)) return undefined;
    const r = getCaseInsensitive(obj, key);
    if (r.ambiguous) {
      this.ambiguous.add(key);
      return undefined;
    }
    return r.value;
  }

  /** The first of `keys` present on `obj`, as display text. Lower-priority
   *  keys are consulted only while higher ones are absent: an ambiguous or
   *  non-primitive higher key yields `undefined`, never a fall-through. */
  label(obj: unknown, ...keys: string[]): string | undefined {
    if (!isRecord(obj)) return undefined;
    for (const k of keys) {
      const r = getCaseInsensitive(obj, k);
      if (!r.present) continue;
      if (r.ambiguous) {
        this.ambiguous.add(k);
        return undefined;
      }
      return typeof r.value === "string" || typeof r.value === "number" ? String(r.value) : undefined;
    }
    return undefined;
  }
}

/** First `LIST_MAX` distinct values, comma-joined, with ` (+N)` for the rest.
 *  Distinct before `cut`, so two values with a common prefix stay two and
 *  (+N) never under-counts. */
export function list(values: Iterable<string>, cut: (s: string) => string = (s) => s): string | undefined {
  const distinct = [...new Set(values)];
  if (distinct.length === 0) return undefined;
  const shown = distinct.slice(0, LIST_MAX).map(cut).join(", ");
  return distinct.length > LIST_MAX ? `${shown} (+${distinct.length - LIST_MAX})` : shown;
}

/** Most UTF-16 units of one listed bank account: 3 cut accounts (56 + `…`),
 *  two `, ` and ` (+NNNNNNN)` stay under the scaffold's 200-unit fact value,
 *  so one long account cannot cut later accounts or the count (finding S1;
 *  as email-invoice.ts cuts addresses). Each payment's row shows its own
 *  account whole, or "account too long". */
const BANK_ACCOUNT_SHOWN_MAX = 56;

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

/** The bank accounts as the fact lists them: each cleaned and trimmed first
 *  (as a row's account is), so padding cannot fill the cut and hide the
 *  digits (S1 review F2); then distinct, dropping any that clean to nothing. */
function shownAccounts(raw: readonly string[]): string[] {
  return [...new Set(raw.map((v) => cleanDialogText(v.replace(LONE_SURROGATE, " ")).trim()).filter((v) => v !== ""))];
}

/** How many accounts the bankAccounts fact does not show in full: those
 *  behind " (+N)" and the listed ones it cuts (S1 review F1). */
function accountsNotShown(accounts: readonly string[]): number {
  return Math.max(0, accounts.length - LIST_MAX) + accounts.slice(0, LIST_MAX).filter((a) => a.length > BANK_ACCOUNT_SHOWN_MAX).length;
}

/** `s` cut to `BANK_ACCOUNT_SHOWN_MAX` UTF-16 units without splitting a
 *  surrogate pair, with `…` when cut. */
export function cutAccount(s: string): string {
  if (s.length <= BANK_ACCOUNT_SHOWN_MAX) return s;
  let end = BANK_ACCOUNT_SHOWN_MAX;
  const last = s.charCodeAt(end - 1);
  if (last >= 0xd800 && last <= 0xdbff) end -= 1;
  return `${s.slice(0, end)}…`;
}

function setIfDefined(facts: FormFields, key: string, v: Primitive | undefined): void {
  if (v !== undefined) facts[key] = v;
}

/** Locate the collection Xero will read: the body itself when it is an array
 *  (the payroll spec shape), else the `wrapper` property (case-insensitive).
 *  Other top-level keys are reported as unexpected. */
function collection(
  body: unknown,
  wrapper: string,
  reader: Reader,
): { items: unknown[]; unexpected: string[] } {
  if (Array.isArray(body)) return { items: body, unexpected: [] };
  if (!isRecord(body)) return { items: [], unexpected: [] };
  const unexpected = Object.keys(body).filter((k) => fold(k) !== fold(wrapper));
  const v = reader.get(body, wrapper);
  return { items: Array.isArray(v) ? v : [], unexpected };
}

function finish(
  facts: FormFields,
  unexpected: string[],
  reader: Reader,
  summary: ElicitRendererInput["inspectorSummary"],
): FormFields {
  setIfDefined(facts, "unexpectedKeys", list(unexpected));
  setIfDefined(facts, "ambiguousKeys", list(reader.ambiguous));
  if (summary) {
    for (const [k, v] of Object.entries(summary)) {
      if (Object.hasOwn(facts, k)) continue;
      if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") facts[k] = v;
    }
  }
  return facts;
}

function roundAmount(n: number): number {
  return Math.round(n * 10_000) / 10_000;
}

// --- external_data_flow ---------------------------------------------------

const externalDataFlow: ElicitRenderer = (input) => {
  const facts: FormFields = {};
  setIfDefined(facts, "invoiceId", input.pathParams["InvoiceID"]);
  return {
    headline: `Confirm Xero email invoice (${input.operationId})`,
    facts: finish(facts, [], new Reader(), input.inspectorSummary),
  };
};

// --- financial_legal ------------------------------------------------------

/** createBatchPayment (plan §2.4, order (d) per the orchestrator's ruling of
 *  2026-12-03). The body is read by `readBatchPayments`, shared with the
 *  display hook. Any shape the reader cannot read as Xero would makes
 *  `total` "not numeric" and says why in `shape`: a dialog must never show a
 *  total of 0 for a body that pays money. (A payment whose named target has
 *  an unreadable id is also a `shape` reason, but it hides no money, so the
 *  total stays numeric.) Facts, in order (the Display keeps the first 8):
 *
 *    total, payments, bankAccounts, bankAccountsNotShown,
 *    nonPositiveAmounts, shape, unexpectedKeys, ambiguousKeys, nonAudInvoices,
 *    payeesUnknown, currency, date, reference, accounts, batches, targets
 *
 *  Everything the request can drive that matters for safety (the payee bank
 *  accounts, every warning, a non-AUD invoice) fits in the first 8 even in
 *  the worst case. With reads, nonAudInvoices takes slot 8; without them (no
 *  hook, hook ignored, more than 25 payments) payeesUnknown does, unless
 *  bankAccountsNotShown is there (S1 review F1: only without items, when the
 *  bankAccounts fact hides or cuts an account); then payeesUnknown is 9th and
 *  equals `payments`, and the page derives its warning from `payments`. What can
 *  fall out is informational, or restated per row when there are items
 *  (each row's currency and "payee unknown").
 *
 *  `currency`, `payeesUnknown` and `nonAudInvoices` come from the hook's
 *  summary (`batchPaymentDisplay`). Without a string `currency` there (no
 *  hook, hook ignored), the currency is assumed and every payee is unknown.
 *  No other summary key is shown. */
function batchPaymentFacts(input: ElicitRendererInput): FormFields {
  const r = readBatchPayments(input.body);
  const payments = r.payments.length;
  const s = input.inspectorSummary ?? {};
  const own = (k: string): Primitive | undefined => (Object.hasOwn(s, k) ? s[k] : undefined);
  const count = (k: string): number => {
    const v = own(k);
    return typeof v === "number" && Number.isInteger(v) && v > 0 ? v : 0;
  };
  const hookCurrency = own("currency");
  const fromHook = typeof hookCurrency === "string";
  const payeesUnknown = fromHook ? count("payeesUnknown") : payments;
  const nonAud = fromHook ? count("nonAudInvoices") : 0;

  const facts: FormFields = {
    total: r.numeric ? roundAmount(r.total) : "not numeric",
    payments,
  };
  const accounts = shownAccounts(r.bankAccounts);
  setIfDefined(facts, "bankAccounts", list(accounts, cutAccount));
  // No rows (more than 25 payments, or no hook): the fact is the only place the
  // accounts appear, so say how many it does not show in full (S1 review F1).
  // With rows, each row shows its own account.
  const notShown = payments > MAX_ITEMS || !fromHook ? accountsNotShown(accounts) : 0;
  if (notShown > 0) facts.bankAccountsNotShown = notShown;
  if (r.nonPositive > 0) facts.nonPositiveAmounts = r.nonPositive;
  setIfDefined(facts, "shape", list(r.shape));
  setIfDefined(facts, "unexpectedKeys", list(r.unexpected));
  setIfDefined(facts, "ambiguousKeys", list(r.ambiguous));
  if (nonAud > 0) facts.nonAudInvoices = nonAud;
  if (payeesUnknown > 0) facts.payeesUnknown = payeesUnknown;
  if (payments > 0) facts.currency = fromHook ? hookCurrency : ASSUMED_CURRENCY;
  setIfDefined(facts, "date", list(r.dates));
  setIfDefined(facts, "reference", list(r.references));
  setIfDefined(facts, "accounts", list(r.accounts));
  facts.batches = r.batches;
  setIfDefined(facts, "targets", list(r.targets));
  return facts;
}

/** createPayRun / updatePayRun: a top-level array of PayRun objects (the
 *  spec shape), or a `PayRuns` wrapper object. */
function payRunFacts(input: ElicitRendererInput): FormFields {
  const reader = new Reader();
  const facts: FormFields = {};
  setIfDefined(facts, "payRunId", input.pathParams["PayRunID"]);
  const { items, unexpected } = collection(input.body, "PayRuns", reader);
  facts.payRuns = items.length;
  const statuses: string[] = [];
  const periods: string[] = [];
  for (const run of items) {
    const s = reader.label(run, "PayRunStatus");
    if (s !== undefined) statuses.push(s);
    const start = reader.label(run, "PayRunPeriodStartDate");
    const end = reader.label(run, "PayRunPeriodEndDate");
    if (start !== undefined || end !== undefined) periods.push(`${start ?? "?"} to ${end ?? "?"}`);
  }
  setIfDefined(facts, "status", list(statuses));
  setIfDefined(facts, "period", list(periods));
  return finish(facts, unexpected, reader, input.inspectorSummary);
}

const BATCH_PAYMENT_OPS = new Set(["xero.accounting.createBatchPayment"]);
const PAY_RUN_OPS = new Set(["xero.payroll.au.createPayRun", "xero.payroll.au.updatePayRun"]);

const financialLegal: ElicitRenderer = (input) => {
  const headline = `Confirm Xero financial op (${input.operationId})`;
  if (BATCH_PAYMENT_OPS.has(input.operationId)) return { headline, facts: batchPaymentFacts(input) };
  if (PAY_RUN_OPS.has(input.operationId)) return { headline, facts: payRunFacts(input) };
  // Any other financial_legal operation: path targets and inspector facts.
  const facts: FormFields = { ...input.pathParams };
  return { headline, facts: finish(facts, [], new Reader(), input.inspectorSummary) };
};

// --- persistent_state -----------------------------------------------------

const SENSITIVE_EMPLOYEE_KEYS = new Set(
  ["BankAccounts", "TaxDeclaration", "SuperMemberships", "PayTemplate"].map(fold),
);

/** createEmployee / updateEmployee: a top-level array of Employee objects
 *  (the spec shape), or an `Employees` wrapper object. */
const persistentState: ElicitRenderer = (input) => {
  const reader = new Reader();
  const facts: FormFields = {};
  setIfDefined(facts, "employeeId", input.pathParams["EmployeeID"]);
  const { items, unexpected } = collection(input.body, "Employees", reader);
  facts.employees = items.length;
  const first = items[0];
  for (const key of ["FirstName", "LastName", "Email"]) {
    const v = reader.get(first, key);
    if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") facts[key] = v;
  }
  // Interim until wave 2/3 inspectors show old vs new values: every property
  // the first item writes, so e.g. a BankAccounts change is visible.
  // Sensitive properties (where pay goes, tax, super, pay template) first,
  // so the fact-value length cap never cuts them.
  if (isRecord(first)) {
    const keys = Object.keys(first);
    const sensitive = keys.filter((k) => SENSITIVE_EMPLOYEE_KEYS.has(fold(k)));
    const rest = keys.filter((k) => !SENSITIVE_EMPLOYEE_KEYS.has(fold(k)));
    setIfDefined(facts, "fields", [...sensitive, ...rest].join(", ") || undefined);
  }
  return {
    headline: `Confirm Xero employee mutation (${input.operationId})`,
    facts: finish(facts, unexpected, reader, input.inspectorSummary),
  };
};

// --- contact edits (per-op renderer) -------------------------------------

/** createContacts / updateOrCreateContacts (F2-1): the facts are the
 *  inspector's summary (contactId, name, then `old → new` per sensitive
 *  field) in its insertion order. A top-level key beside the `Contacts`
 *  wrapper is listed under `unexpectedKeys`; a flat contact body has none. */
export const contactChange: ElicitRenderer = (input) => {
  const reader = new Reader();
  let unexpected: string[] = [];
  const body = input.body;
  if (isRecord(body) && getCaseInsensitive(body, "Contacts").present) {
    unexpected = Object.keys(body).filter((k) => fold(k) !== fold("Contacts"));
  }
  return {
    headline: `Confirm Xero contact change (${input.operationId})`,
    facts: finish({}, unexpected, reader, input.inspectorSummary),
  };
};

export const xeroElicitRenderers: {
  external_data_flow: ElicitRenderer;
  financial_legal: ElicitRenderer;
  persistent_state: ElicitRenderer;
} = {
  external_data_flow: externalDataFlow,
  financial_legal: financialLegal,
  persistent_state: persistentState,
};
