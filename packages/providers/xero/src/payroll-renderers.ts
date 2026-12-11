// Per-op approval renderers for Xero AU payroll writes (plan §2.4, card C4).
//
// - employeeChange: createEmployee / updateEmployee.
// - payRunChange:   createPayRun / updatePayRun.
//
// They override the category defaults (`persistent_state`, `financial_legal`
// in elicit-renderers.ts) through the entry's per-op `elicit`. They read the
// request only: no upstream reads are spent on payroll (plan §6 F2, payroll
// writes return 403 as deployed), so "changed fields" means fields written,
// and a pay run's employee count and total are never shown.
//
// Rules, as in elicit-renderers.ts:
// - Targets (employee, pay run) come from the decoded path parameters, never
//   from the body.
// - Body keys match case-insensitively, the way Xero reads them. A key spelt
//   twice, or only as a non-ASCII lookalike, is unreadable: its value is left
//   out and the key is listed under `ambiguousKeys`.
// - Top-level keys beside the expected wrapper are listed under
//   `unexpectedKeys`.
// - Warning facts come before the request values, and each renderer emits at
//   most 8 facts by construction (the Display keeps only the first 8). No
//   inspector runs on these entries, so an inspector summary is not appended.

import type { ElicitRenderer, FormFields, Primitive } from "@local/shared";
import { fold, getCaseInsensitive, isRecord } from "./inspectors/keys.js";

const LIST_MAX = 3;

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

  /** `key` as display text: a string or number value, else undefined. */
  label(obj: unknown, key: string): string | undefined {
    const v = this.get(obj, key);
    return typeof v === "string" || typeof v === "number" ? String(v) : undefined;
  }

  /** `key` only when its value is a string. */
  string(obj: unknown, key: string): string | undefined {
    const v = this.get(obj, key);
    return typeof v === "string" ? v : undefined;
  }
}

/** First `LIST_MAX` distinct values, comma-joined, with ` (+N)` for the rest. */
function list(values: Iterable<string>): string | undefined {
  const distinct = [...new Set(values)];
  if (distinct.length === 0) return undefined;
  const shown = distinct.slice(0, LIST_MAX).join(", ");
  return distinct.length > LIST_MAX ? `${shown} (+${distinct.length - LIST_MAX})` : shown;
}

function setIfDefined(facts: FormFields, key: string, v: Primitive | undefined): void {
  if (v !== undefined) facts[key] = v;
}

/** The collection Xero will read: the body itself when it is an array (the
 *  payroll spec shape), else the `wrapper` property (case-insensitive): a list
 *  as is, a single object as one item (over-reports if Xero would refuse it),
 *  anything else as none. Other top-level keys are reported as unexpected. */
function collection(
  body: unknown,
  wrapper: string,
  reader: Reader,
): { items: unknown[]; unexpected: string[] } {
  if (Array.isArray(body)) return { items: body, unexpected: [] };
  if (!isRecord(body)) return { items: [], unexpected: [] };
  const unexpected = Object.keys(body).filter((k) => fold(k) !== fold(wrapper));
  const v = reader.get(body, wrapper);
  return { items: Array.isArray(v) ? v : isRecord(v) ? [v] : [], unexpected };
}

// --- employees ------------------------------------------------------------

/** The sensitive Employee properties (where pay goes, tax, super, pay
 *  template), in the order `sensitiveFields` shows them. */
const SENSITIVE_EMPLOYEE_FIELDS = ["BankAccounts", "TaxDeclaration", "SuperMemberships", "PayTemplate"] as const;
const SENSITIVE_FOLDED = new Set<string>(SENSITIVE_EMPLOYEE_FIELDS.map(fold));

/** createEmployee / updateEmployee: a top-level array of Employee objects, or
 *  an `Employees` wrapper. Facts, in order: employeeId, employees,
 *  sensitiveFields, unexpectedKeys, ambiguousKeys, name, email, fields.
 *  `sensitiveFields` covers every item (and a record body's own top-level
 *  keys); `name`, `email` and `fields` describe the first item only. */
export const employeeChange: ElicitRenderer = (input) => {
  const reader = new Reader();
  const { items, unexpected } = collection(input.body, "Employees", reader);
  const first = items[0];
  const keys = isRecord(first) ? Object.keys(first) : [];

  // sensitiveFields is the union over every record item, plus a record body's
  // own top-level keys (a flat or decoy-bearing body over-reports, never
  // hides). Canonical names only: the request's spelling never reaches it.
  const records = items.filter(isRecord);
  if (isRecord(input.body)) records.push(input.body);
  const carried = new Set(records.flatMap((r) => Object.keys(r).map(fold)));
  const sensitive = SENSITIVE_EMPLOYEE_FIELDS.filter((name) => carried.has(fold(name)));
  // A sensitive field spelt twice (or only as a lookalike) on any of them:
  // which value Xero applies is unclear, so it is flagged by its canonical name.
  for (const name of sensitive) for (const r of records) reader.get(r, name);

  // Read before the warnings are written, so an ambiguous name or email is
  // listed under ambiguousKeys.
  const nameParts = [reader.string(first, "FirstName"), reader.string(first, "LastName")]
    .filter((s): s is string => s !== undefined);
  const email = reader.label(first, "Email");

  const facts: FormFields = {};
  setIfDefined(facts, "employeeId", input.pathParams["EmployeeID"]);
  facts.employees = items.length;
  setIfDefined(facts, "sensitiveFields", sensitive.join(", ") || undefined);
  setIfDefined(facts, "unexpectedKeys", list(unexpected));
  setIfDefined(facts, "ambiguousKeys", list(reader.ambiguous));
  setIfDefined(facts, "name", nameParts.length > 0 ? nameParts.join(" ") : undefined);
  setIfDefined(facts, "email", email);
  // Every property the first item writes, sensitive ones first so the value
  // length cap never cuts them.
  const sensitiveKeys = keys.filter((k) => SENSITIVE_FOLDED.has(fold(k)));
  const restKeys = keys.filter((k) => !SENSITIVE_FOLDED.has(fold(k)));
  setIfDefined(facts, "fields", [...sensitiveKeys, ...restKeys].join(", ") || undefined);
  return { headline: `Confirm Xero employee mutation (${input.operationId})`, facts };
};

// --- pay runs -------------------------------------------------------------

/** createPayRun / updatePayRun: a top-level array of PayRun objects, or a
 *  `PayRuns` wrapper. Facts, in order: payRunId, payRuns, unexpectedKeys,
 *  ambiguousKeys, status, period, paymentDate, calendar. */
export const payRunChange: ElicitRenderer = (input) => {
  const reader = new Reader();
  const { items, unexpected } = collection(input.body, "PayRuns", reader);
  const statuses: string[] = [];
  const periods: string[] = [];
  const paymentDates: string[] = [];
  const calendars: string[] = [];
  for (const run of items) {
    const s = reader.label(run, "PayRunStatus");
    if (s !== undefined) statuses.push(s);
    const start = reader.label(run, "PayRunPeriodStartDate");
    const end = reader.label(run, "PayRunPeriodEndDate");
    if (start !== undefined || end !== undefined) periods.push(`${start ?? "?"} to ${end ?? "?"}`);
    const paid = reader.label(run, "PaymentDate");
    if (paid !== undefined) paymentDates.push(paid);
    const cal = reader.label(run, "PayrollCalendarID");
    if (cal !== undefined) calendars.push(cal);
  }

  const facts: FormFields = {};
  setIfDefined(facts, "payRunId", input.pathParams["PayRunID"]);
  facts.payRuns = items.length;
  setIfDefined(facts, "unexpectedKeys", list(unexpected));
  setIfDefined(facts, "ambiguousKeys", list(reader.ambiguous));
  setIfDefined(facts, "status", list(statuses));
  setIfDefined(facts, "period", list(periods));
  setIfDefined(facts, "paymentDate", list(paymentDates));
  setIfDefined(facts, "calendar", list(calendars));
  return { headline: `Confirm Xero financial op (${input.operationId})`, facts };
};
