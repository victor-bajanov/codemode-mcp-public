import { describe, it, expect } from "vitest";
import type { SurfaceReviewEntry } from "@local/shared";
import {
  APPROVAL_RUN_STOPPED_CODE,
  APPROVAL_RUN_STOPPED_MESSAGE,
  isRead,
  runGuardFor,
} from "../run-guard";

const FIXED_MESSAGE =
  "Not sent: an earlier request in this run needs approval (or was declined), so later changes in this run are stopped. Requests already sent in this run may have changed state; do not repeat them without first checking the current state.";

describe("runGuardFor", () => {
  it("gives the same guard for the same key", () => {
    const key = {};
    const a = runGuardFor(key);
    expect(a).toBeDefined();
    expect(runGuardFor(key)).toBe(a);
  });

  it("isolates different keys", () => {
    const k1 = {};
    const k2 = {};
    const g1 = runGuardFor(k1)!;
    const g2 = runGuardFor(k2)!;
    expect(g1).not.toBe(g2);
    g1.stop();
    g1.beginSent({ operationId: "a.b", method: "POST" })(200);
    expect(g1.stopped).toBe(true);
    expect(g2.stopped).toBe(false);
    expect(g2.refusal().sentEarlier).toEqual([]);
  });

  it("gives no guard for an undefined key", () => {
    expect(runGuardFor(undefined)).toBeUndefined();
  });

  it("starts not stopped, and stop() stops it", () => {
    const g = runGuardFor({})!;
    expect(g.stopped).toBe(false);
    g.stop();
    expect(g.stopped).toBe(true);
    g.stop();
    expect(g.stopped).toBe(true);
  });
});

describe("RunGuard.beginSent / refusal", () => {
  it("keeps the order of recorded requests", () => {
    const g = runGuardFor({})!;
    g.beginSent({ operationId: "one", method: "POST" })(200);
    g.beginSent({ operationId: "two", method: "GET" })(404);
    g.beginSent({ operationId: "three", method: "DELETE" }); // never answered
    expect(g.refusal().sentEarlier).toEqual([
      { operationId: "one", method: "POST", status: 200 },
      { operationId: "two", method: "GET", status: 404 },
      { operationId: "three", method: "DELETE", status: 0 },
    ]);
  });

  it("returns the fixed envelope", () => {
    const g = runGuardFor({})!;
    g.beginSent({ operationId: "gmail.users.messages.modify", method: "POST" })(200);
    g.stop();
    expect(g.refusal()).toStrictEqual({
      success: false,
      status: 0,
      result: null,
      errors: [{ code: "approval_run_stopped", message: FIXED_MESSAGE }],
      sentEarlier: [{ operationId: "gmail.users.messages.modify", method: "POST", status: 200 }],
    });
  });

  it("exports the code and message constants", () => {
    expect(APPROVAL_RUN_STOPPED_CODE).toBe("approval_run_stopped");
    expect(APPROVAL_RUN_STOPPED_MESSAGE).toBe(FIXED_MESSAGE);
  });

  it("records only operationId, method and status", () => {
    const g = runGuardFor({})!;
    g.beginSent({
      operationId: "op",
      method: "POST",
      path: "/secret/123",
    } as unknown as { operationId: string; method: string })(201);
    expect(g.refusal().sentEarlier).toStrictEqual([{ operationId: "op", method: "POST", status: 201 }]);
  });

  it("copies its input, so a caller mutating it later does not change the record", () => {
    const g = runGuardFor({})!;
    const s = { operationId: "a", method: "POST" };
    g.beginSent(s)(200);
    s.operationId = "changed";
    s.method = "DELETE";
    expect(g.refusal().sentEarlier[0]).toStrictEqual({ operationId: "a", method: "POST", status: 200 });
  });

  it("does not mutate a refusal already returned", () => {
    const g = runGuardFor({})!;
    g.beginSent({ operationId: "a", method: "POST" })(200);
    const first = g.refusal();
    g.beginSent({ operationId: "b", method: "POST" })(200);
    expect(first.sentEarlier).toEqual([{ operationId: "a", method: "POST", status: 200 }]);
    expect(g.refusal().sentEarlier).toHaveLength(2);
  });

  it("does not let a caller mutate the guard through a returned refusal", () => {
    const g = runGuardFor({})!;
    g.beginSent({ operationId: "a", method: "POST" })(200);
    const first = g.refusal();
    first.sentEarlier.push({ operationId: "x", method: "GET", status: 1 });
    first.sentEarlier[0]!.status = 999;
    first.errors[0]!.message = "changed";
    const second = g.refusal();
    expect(second.sentEarlier).toStrictEqual([{ operationId: "a", method: "POST", status: 200 }]);
    expect(second.errors[0]!.message).toBe(FIXED_MESSAGE);
  });
});

describe("isRead", () => {
  it("is true for standard_read", () => {
    expect(isRead({ decision: "allow", category: "standard_read" } as SurfaceReviewEntry)).toBe(true);
  });

  it("is false for a missing category", () => {
    expect(isRead({ decision: "allow" } as SurfaceReviewEntry)).toBe(false);
  });

  it("is false for every other category", () => {
    for (const category of [
      "persistent_state",
      "external_data_flow",
      "capability_escalation",
      "credential_change",
      "financial_legal",
      "bulk_destructive",
      "irreversible",
      "standard_write",
      "malformed",
      "url_safety",
    ] as const) {
      expect(isRead({ decision: "allow", category } as SurfaceReviewEntry)).toBe(false);
    }
  });
});

describe("RunGuard.beginSent", () => {
  it("records at dispatch with status 0, in send order, and the updater sets the final status", () => {
    const g = runGuardFor({})!;
    const x = g.beginSent({ operationId: "x", method: "POST" });
    const y = g.beginSent({ operationId: "y", method: "PATCH" });
    const before = g.refusal();
    expect(before.sentEarlier).toEqual([
      { operationId: "x", method: "POST", status: 0 },
      { operationId: "y", method: "PATCH", status: 0 },
    ]);
    y(204); // answers out of order
    x(201);
    expect(g.refusal().sentEarlier).toEqual([
      { operationId: "x", method: "POST", status: 201 },
      { operationId: "y", method: "PATCH", status: 204 },
    ]);
    // A refusal taken before the update keeps its snapshot.
    expect(before.sentEarlier).toEqual([
      { operationId: "x", method: "POST", status: 0 },
      { operationId: "y", method: "PATCH", status: 0 },
    ]);
  });

  it("an entry never updated stays at status 0, exactly once", () => {
    const g = runGuardFor({})!;
    g.beginSent({ operationId: "x", method: "POST" });
    expect(g.refusal().sentEarlier).toEqual([{ operationId: "x", method: "POST", status: 0 }]);
  });
});
