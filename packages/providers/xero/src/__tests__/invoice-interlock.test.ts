// Invoice edit/authorise interlock (reports/SEC-adj-xap.md §2 I-1; security
// findings H1 and M1). One session's calls share the module-level holds: an
// invoice being authorised cannot be edited, and an invoice edited moments
// ago cannot be authorised. The setup file resets the holds before each test.

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  AUTHORISE_HOLD_MS,
  EDIT_HOLD_MS,
  checkAndMarkAuthorising,
  checkAndMarkEditing,
  resetInvoiceInterlock,
} from "../invoice-interlock";

// Not exported from `@local/scaffold`'s entry point: import by path at run time.
const LIMITS_MODULE = "../../../../scaffold/src/execution-limits.ts";
const { DEFAULT_EXECUTE_HOST_TIMEOUT_MS } = (await import(/* @vite-ignore */ LIMITS_MODULE)) as {
  DEFAULT_EXECUTE_HOST_TIMEOUT_MS: number;
};
/** `DEFAULT_ELICIT_TIMEOUT_MS` in packages/scaffold/src/elicit.ts:502 (module-private). */
const ELICIT_TIMEOUT_MS = 60_000;

const A = "0b2c3d4e-1111-2222-3333-444455556666";
const B = "9a8b7c6d-aaaa-bbbb-cccc-ddddeeeeffff";

const EDIT_IN_FLIGHT = {
  decision: "deny",
  category: "financial_legal",
  reason: "invoice-approve-edit-in-flight",
  message:
    "This invoice was edited in the last 90 seconds and that edit may still be in progress, so it cannot be authorised yet. Retry in about 90 seconds.",
};
const WHILE_AUTHORISING = {
  decision: "deny",
  category: "financial_legal",
  reason: "invoice-edit-while-authorising",
  message:
    "An approval (authorise) of this invoice, or of one with the same invoice number, was requested in the last 180 seconds, so it cannot be edited until that window has passed, even if the approval was declined or refused. Edit it after the approval finishes, or retry later.",
};

let now = 1_800_000_000_000;
function clock(): void {
  vi.spyOn(Date, "now").mockImplementation(() => now);
}
afterEach(() => {
  vi.restoreAllMocks();
});

describe("hold lengths", () => {
  it("the authorising hold outlasts an in-band dialog plus the host deadline", () => {
    expect(DEFAULT_EXECUTE_HOST_TIMEOUT_MS).toBe(75_000);
    expect(AUTHORISE_HOLD_MS).toBe(180_000);
    expect(AUTHORISE_HOLD_MS).toBeGreaterThanOrEqual(ELICIT_TIMEOUT_MS + DEFAULT_EXECUTE_HOST_TIMEOUT_MS);
    expect(EDIT_HOLD_MS).toBe(90_000);
  });

  it("the editing hold outlasts the host deadline by 15 s (R2-2; not strict: the upstream fetch has no timeout)", () => {
    expect(EDIT_HOLD_MS).toBeGreaterThanOrEqual(DEFAULT_EXECUTE_HOST_TIMEOUT_MS + 15_000);
  });

  it("the deny messages state the hold lengths", () => {
    expect(EDIT_IN_FLIGHT.message).toMatch(new RegExp(`\\b${EDIT_HOLD_MS / 1000} seconds`));
    expect(EDIT_IN_FLIGHT.message).toMatch(new RegExp(`Retry in about ${EDIT_HOLD_MS / 1000} seconds\\.$`));
    expect(WHILE_AUTHORISING.message).toMatch(new RegExp(`\\b${AUTHORISE_HOLD_MS / 1000} seconds`));
  });
});

describe("checkAndMarkEditing / checkAndMarkAuthorising", () => {
  it("edit, then authorise within the hold → edit-in-flight; after the hold → marked", () => {
    clock();
    expect(checkAndMarkEditing([A])).toBeUndefined();
    now += EDIT_HOLD_MS - 1;
    expect(checkAndMarkAuthorising(A)).toEqual(EDIT_IN_FLIGHT);
    now += 1;
    expect(checkAndMarkAuthorising(A)).toBeUndefined();
  });

  it("authorise, then edit within the hold → edit-while-authorising; after the hold → marked", () => {
    clock();
    expect(checkAndMarkAuthorising(A)).toBeUndefined();
    now += AUTHORISE_HOLD_MS - 1;
    expect(checkAndMarkEditing([A])).toEqual(WHILE_AUTHORISING);
    now += 1;
    expect(checkAndMarkEditing([A])).toBeUndefined();
  });

  it("keys are normalised ids (trim, case)", () => {
    expect(checkAndMarkAuthorising(` ${A.toUpperCase()} `)).toBeUndefined();
    expect(checkAndMarkEditing([A])).toEqual(WHILE_AUTHORISING);
    resetInvoiceInterlock();
    expect(checkAndMarkEditing([A.toUpperCase()])).toBeUndefined();
    expect(checkAndMarkAuthorising(A)).toEqual(EDIT_IN_FLIGHT);
  });

  it("edits do not block edits; authorisations do not block authorisations (a replay re-marks)", () => {
    expect(checkAndMarkEditing([A])).toBeUndefined();
    expect(checkAndMarkEditing([A])).toBeUndefined();
    expect(checkAndMarkAuthorising(B)).toBeUndefined();
    expect(checkAndMarkAuthorising(B)).toBeUndefined();
  });

  it("a replay's re-mark extends the authorising hold", () => {
    clock();
    expect(checkAndMarkAuthorising(A)).toBeUndefined();
    now += AUTHORISE_HOLD_MS - 10;
    expect(checkAndMarkAuthorising(A)).toBeUndefined();
    now += 100;
    expect(checkAndMarkEditing([A])).toEqual(WHILE_AUTHORISING);
  });

  it("different invoices do not interfere", () => {
    expect(checkAndMarkAuthorising(A)).toBeUndefined();
    expect(checkAndMarkEditing([B])).toBeUndefined();
    expect(checkAndMarkAuthorising(A)).toBeUndefined();
  });

  it("a multi-target edit where one target is authorising is denied and marks none", () => {
    expect(checkAndMarkAuthorising(A)).toBeUndefined();
    expect(checkAndMarkEditing([B, A])).toEqual(WHILE_AUTHORISING);
    // B was not marked: it can still be authorised.
    expect(checkAndMarkAuthorising(B)).toBeUndefined();
  });

  it("a multi-target edit marks every target", () => {
    expect(checkAndMarkEditing([A, B])).toBeUndefined();
    expect(checkAndMarkAuthorising(A)).toEqual(EDIT_IN_FLIGHT);
    expect(checkAndMarkAuthorising(B)).toEqual(EDIT_IN_FLIGHT);
  });

  it("an empty edit list marks nothing and allows", () => {
    expect(checkAndMarkEditing([])).toBeUndefined();
    expect(checkAndMarkAuthorising(A)).toBeUndefined();
  });

  it("resetInvoiceInterlock clears both holds", () => {
    expect(checkAndMarkAuthorising(A)).toBeUndefined();
    expect(checkAndMarkEditing([B])).toBeUndefined();
    resetInvoiceInterlock();
    expect(checkAndMarkEditing([A])).toBeUndefined();
    resetInvoiceInterlock();
    expect(checkAndMarkAuthorising(B)).toBeUndefined();
  });

  it("deny messages and reasons carry no id or other request text", () => {
    const weird = "‮evil id";
    expect(checkAndMarkAuthorising(weird)).toBeUndefined();
    const r = checkAndMarkEditing([weird])!;
    expect(r).toEqual(WHILE_AUTHORISING);
    resetInvoiceInterlock();
    expect(checkAndMarkEditing([A])).toBeUndefined();
    const s = checkAndMarkAuthorising(A)!;
    expect(s.message).not.toContain(A);
    expect(s.reason).not.toContain(A);
  });
});

describe("the setup file resets the holds between tests", () => {
  it("first: marks A authorising", () => {
    expect(checkAndMarkAuthorising(A)).toBeUndefined();
  });
  it("second: A is editable (reset ran)", () => {
    expect(checkAndMarkEditing([A])).toBeUndefined();
  });
});

// --- Round 2 (SEC-adj-xap R2-1): holds keyed by fold(InvoiceNumber) -------

describe("number holds (R2-1)", () => {
  it("authorise BILL-1, then an edit naming bill-1 → edit-while-authorising, and nothing is marked", () => {
    expect(checkAndMarkAuthorising(A, "BILL-1")).toBeUndefined();
    expect(checkAndMarkEditing([B], ["bill-1"])).toEqual(WHILE_AUTHORISING);
    // All or nothing: B was not marked.
    expect(checkAndMarkAuthorising(B)).toBeUndefined();
  });

  it("an edit naming bill-1, then an authorise of the invoice numbered BILL-1 → edit-in-flight", () => {
    expect(checkAndMarkEditing([], ["bill-1"])).toBeUndefined();
    expect(checkAndMarkAuthorising(A, "BILL-1")).toEqual(EDIT_IN_FLIGHT);
    // Refused: neither the id nor the number was marked authorising.
    expect(checkAndMarkEditing([A], ["BILL-1"])).toBeUndefined();
  });

  it("numbers fold like keys (a non-ASCII lookalike folds onto ASCII)", () => {
    expect(checkAndMarkAuthorising(A, "INV-ſ1")).toBeUndefined(); // U+017F LATIN SMALL LETTER LONG S
    expect(checkAndMarkEditing([], ["inv-s1"])).toEqual(WHILE_AUTHORISING);
  });

  it("a different number does not interfere", () => {
    expect(checkAndMarkAuthorising(A, "BILL-1")).toBeUndefined();
    expect(checkAndMarkEditing([B], ["BILL-2"])).toBeUndefined();
    expect(checkAndMarkAuthorising(A, "BILL-1")).toBeUndefined();
  });

  it("empty numbers are ignored, and an authorise without a number keys by id only", () => {
    expect(checkAndMarkAuthorising(A, "")).toBeUndefined();
    expect(checkAndMarkEditing([B], [""])).toBeUndefined();
    expect(checkAndMarkAuthorising(A)).toBeUndefined();
    expect(checkAndMarkEditing([], ["anything"])).toBeUndefined();
  });

  it("number holds expire with the id holds", () => {
    clock();
    expect(checkAndMarkAuthorising(A, "BILL-1")).toBeUndefined();
    now += AUTHORISE_HOLD_MS;
    expect(checkAndMarkEditing([], ["bill-1"])).toBeUndefined();
    now += 1;
    expect(checkAndMarkAuthorising(B, "BILL-1")).toEqual(EDIT_IN_FLIGHT);
    now += EDIT_HOLD_MS;
    expect(checkAndMarkAuthorising(B, "BILL-1")).toBeUndefined();
  });

  it("resetInvoiceInterlock clears the number holds", () => {
    expect(checkAndMarkAuthorising(A, "BILL-1")).toBeUndefined();
    resetInvoiceInterlock();
    expect(checkAndMarkEditing([], ["bill-1"])).toBeUndefined();
    resetInvoiceInterlock();
    expect(checkAndMarkAuthorising(A, "BILL-1")).toBeUndefined();
  });

  it("deny messages carry no number", () => {
    expect(checkAndMarkAuthorising(A, "BILL-SECRET")).toBeUndefined();
    const r = checkAndMarkEditing([], ["bill-secret"])!;
    expect(r.message).not.toMatch(/secret/i);
    expect(r.reason).not.toMatch(/secret/i);
  });
});
