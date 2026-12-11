// Invoice edit/authorise interlock (reports/SEC-adj-xap.md §1 and §2 I-1;
// security findings H1 and M1).
//
// A status-only authorise shows the stored invoice and Xero authorises
// whatever is stored when the POST lands. A DRAFT edit of the same invoice is
// a static allow, so without this interlock one that lands between the read
// the reviewer saw and the authorise (in band: while the dialog is open; with
// the gate: during the approved replay) is what gets authorised.
//
// The request handler runs inside one Durable Object per MCP session, so
// these module-level maps are shared by every call of that session
// (`Promise.all` in one execute, parallel executes). Hooks run on one JS
// thread and no `await` separates a check from its mark, so each
// check-and-mark is atomic. Two time-only holds, keyed by `normId`:
//
// - authorising: set when the approval hook returns `elicit`; every edit of
//   that invoice is denied while it lasts.
// - editing: set when an edit's stored-status hook allows; an authorise of
//   that invoice is denied while it lasts.
//
// Each hold is kept twice: by id and by `fold(InvoiceNumber)` (SEC-adj-xap
// R2-1). A number edit whose case-sensitive read finds nothing (a 404, so a
// create) is still held off an invoice being authorised that carries the same
// folded number, whatever Xero's write-side number matching turns out to be.
//
// Holds are set when a hook allows or elicits, before the scaffold's gate,
// client-capability check or dialog outcome, so a declined or refused
// approval still holds the invoice for the window (SEC-adj-xap U1; marking
// after the decision needs a scaffold callback, escalated with V1).
//
// Residuals (escalated): another session or isolate; an edit whose upstream
// fetch outlasts EDIT_HOLD_MS (the fetch has no timeout, V1). Messages are
// fixed text (no id, no number, no request or upstream string).

import type { InspectResult } from "@local/shared";
import { normId } from "./inspectors/drafts.js";
import { fold } from "./inspectors/keys.js";

/** How long an authorise holds off edits: the in-band dialog (60 s,
 *  `DEFAULT_ELICIT_TIMEOUT_MS`, packages/scaffold/src/elicit.ts:502) plus the
 *  host deadline (75 s, `DEFAULT_EXECUTE_HOST_TIMEOUT_MS`,
 *  packages/scaffold/src/execution-limits.ts:29), with room for the gated
 *  replay's redeem, token mint and fetch (SEC-adj-xap §1). */
export const AUTHORISE_HOLD_MS = 180_000;

/** How long an allowed edit holds off an authorise: hook → token mint →
 *  fetch for a static-allow write, which has no dialog in between. The 75 s
 *  host deadline (`DEFAULT_EXECUTE_HOST_TIMEOUT_MS`,
 *  packages/scaffold/src/execution-limits.ts:29) plus 15 s, so the hold
 *  outlasts every run-level limit (SEC-adj-xap R2-2). Not a strict bound: the
 *  scaffold's upstream fetch has no timeout (escalation V1). */
export const EDIT_HOLD_MS = 90_000;

const authorising = new Map<string, number>();
const editing = new Map<string, number>();
const authorisingNumbers = new Map<string, number>();
const editingNumbers = new Map<string, number>();
const ALL = [authorising, editing, authorisingNumbers, editingNumbers];

/** Folded, non-empty numbers (an empty one names nothing). */
function numberKeys(numbers: readonly string[]): string[] {
  return numbers.filter((n) => n !== "").map(fold);
}

const EDIT_IN_FLIGHT: InspectResult = {
  decision: "deny",
  category: "financial_legal",
  reason: "invoice-approve-edit-in-flight",
  message:
    `This invoice was edited in the last ${EDIT_HOLD_MS / 1000} seconds and that edit may still be in progress, ` +
    `so it cannot be authorised yet. Retry in about ${EDIT_HOLD_MS / 1000} seconds.`,
};

const WHILE_AUTHORISING: InspectResult = {
  decision: "deny",
  category: "financial_legal",
  reason: "invoice-edit-while-authorising",
  message:
    `An approval (authorise) of this invoice, or of one with the same invoice number, was requested in the last ` +
    `${AUTHORISE_HOLD_MS / 1000} seconds, so it cannot be ` +
    "edited until that window has passed, even if the approval was declined or refused. Edit it after the approval " +
    "finishes, or retry later.",
};

function prune(map: Map<string, number>, now: number): void {
  for (const [k, until] of map) if (until <= now) map.delete(k);
}

function held(map: Map<string, number>, key: string, now: number): boolean {
  const until = map.get(key);
  return until !== undefined && until > now;
}

/** Deny when the invoice (by id, or by its folded number when `number` is a
 *  non-empty string) was edited within EDIT_HOLD_MS; else mark both
 *  authorising for AUTHORISE_HOLD_MS (a replay re-marks) and return undefined. */
export function checkAndMarkAuthorising(id: string, number?: string): InspectResult | undefined {
  const now = Date.now();
  for (const m of ALL) prune(m, now);
  const key = normId(id);
  const nums = typeof number === "string" ? numberKeys([number]) : [];
  if (held(editing, key, now) || nums.some((n) => held(editingNumbers, n, now))) return EDIT_IN_FLIGHT;
  authorising.set(key, now + AUTHORISE_HOLD_MS);
  for (const n of nums) authorisingNumbers.set(n, now + AUTHORISE_HOLD_MS);
  return undefined;
}

/** All or nothing: deny when any id or folded number is being authorised
 *  (marking none); else mark every one editing for EDIT_HOLD_MS and return
 *  undefined. */
export function checkAndMarkEditing(ids: readonly string[], numbers: readonly string[] = []): InspectResult | undefined {
  const now = Date.now();
  for (const m of ALL) prune(m, now);
  const keys = ids.map(normId);
  const nums = numberKeys(numbers);
  if (keys.some((k) => held(authorising, k, now)) || nums.some((n) => held(authorisingNumbers, n, now))) {
    return WHILE_AUTHORISING;
  }
  const until = now + EDIT_HOLD_MS;
  for (const k of keys) editing.set(k, Math.max(editing.get(k) ?? 0, until));
  for (const n of nums) editingNumbers.set(n, Math.max(editingNumbers.get(n) ?? 0, until));
  return undefined;
}

/** Clears every hold (tests). */
export function resetInvoiceInterlock(): void {
  for (const m of ALL) m.clear();
}
