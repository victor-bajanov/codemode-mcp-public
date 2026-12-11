// Card B (browser provider plan §4): the provider battery's checks on
// `approval.release`. A release is only well formed on a static `elicit`
// entry for a POST operation at tier 2 or above (Papers Please refuses a
// release below tier 2, and the gate refuses it as a configuration error).

import { describe, it, expect } from "vitest";
import type { InspectRequest, SurfaceReview, SurfaceReviewEntry } from "@local/shared";
import { approvalProblems } from "../testing";

const SPEC = {
  openapi: "3.0.0",
  info: { title: "Browser", version: "1" },
  paths: {
    "/credentials/{host}": {
      get: { operationId: "credentials.lookup", summary: "Look up the stored credential for a host" },
      put: { operationId: "credentials.put", summary: "Put a credential" },
    },
    "/credentials/{host}/release": {
      post: { operationId: "credentials.release", summary: "Release a stored credential" },
    },
  },
};

function provider(surfaceReview: SurfaceReview) {
  return { name: "browser", spec: SPEC, surfaceReview } as unknown as Parameters<typeof approvalProblems>[0];
}

const releaseOf = (req: InspectRequest) => {
  const b = req.body as { ref: string; version?: string };
  return { ref: b.ref, ...(b.version ? { version: b.version } : {}) };
};

/** The browser provider's `credentials.release` entry (plan §2.7). */
const browserEntry: SurfaceReviewEntry = {
  decision: "elicit",
  category: "capability_escalation",
  inspect: () => ({ decision: "elicit", category: "capability_escalation" }),
  approval: {
    tier: 2,
    minTier: 2,
    grant: "once",
    target: (req) => ({ kind: "host", value: req.pathParams!.host! }),
    describe: "Sign in to {target} in the browser with a stored credential (read-only)",
    release: releaseOf,
  },
};

const withApproval = (over: Partial<NonNullable<SurfaceReviewEntry["approval"]>>, entry = browserEntry): SurfaceReviewEntry => ({
  ...entry,
  approval: { ...entry.approval, ...over },
});

describe("approvalProblems: approval.release", () => {
  it("accepts the browser shape", async () => {
    expect(await approvalProblems(provider({ "credentials.release": browserEntry }))).toEqual([]);
  });

  it("accepts release with the default tier (2, minTier 2)", async () => {
    const { tier: _t, minTier: _m, ...rest } = browserEntry.approval!;
    expect(await approvalProblems(provider({ "credentials.release": { ...browserEntry, approval: rest } }))).toEqual([]);
  });

  it("does not call release (it reads the request body, which the battery does not have)", async () => {
    let called = false;
    const entry = withApproval({ release: () => { called = true; throw new Error("no body"); } });
    expect(await approvalProblems(provider({ "credentials.release": entry }))).toEqual([]);
    expect(called).toBe(false);
  });

  it("reports release on a non-elicit entry (an allow with inspect, and a deny)", async () => {
    const allow: SurfaceReviewEntry = { ...withApproval({}), decision: "allow" };
    expect(await approvalProblems(provider({ "credentials.release": allow }))).toContainEqual(
      expect.stringMatching(/^credentials\.release: approval\.release .*elicit/),
    );
    const deny: SurfaceReviewEntry = { decision: "deny", reasoning: "no", approval: { release: releaseOf } };
    expect(await approvalProblems(provider({ "credentials.release": deny }))).toContainEqual(
      expect.stringMatching(/^credentials\.release: approval\.release .*elicit/),
    );
  });

  it("reports release on a non-POST operation", async () => {
    const getEntry: SurfaceReviewEntry = {
      decision: "elicit",
      approval: { describe: "Look up {target}", target: (req) => ({ kind: "host", value: req.pathParams!.host! }), release: releaseOf },
    };
    expect(await approvalProblems(provider({ "credentials.lookup": getEntry }))).toContainEqual(
      expect.stringMatching(/^credentials\.lookup: approval\.release .*POST/),
    );
    expect(await approvalProblems(provider({ "credentials.put": { ...getEntry, approval: { ...getEntry.approval, describe: "Put {target}" } } })))
      .toContainEqual(expect.stringMatching(/^credentials\.put: approval\.release .*POST/));
  });

  it("reports release with a tier below 2", async () => {
    const { minTier: _m, ...noMinTier } = browserEntry.approval!;
    const cases: Array<[string, SurfaceReviewEntry]> = [
      ["tier 1, minTier 1", withApproval({ tier: 1, minTier: 1 })],
      ["tier 1, default minTier", { ...browserEntry, approval: { ...noMinTier, tier: 1 } }],
      ["tier 2, minTier 1", withApproval({ tier: 2, minTier: 1 })],
    ];
    for (const [over, entry] of cases) {
      const p = await approvalProblems(provider({ "credentials.release": entry }));
      expect(p, over).toContainEqual(expect.stringMatching(/^credentials\.release: approval\.release .*tier/));
    }
  });

  it("reports a release that is not a function", async () => {
    const p = await approvalProblems(provider({ "credentials.release": withApproval({ release: { ref: "x" } as never }) }));
    expect(p).toContainEqual(expect.stringMatching(/^credentials\.release: approval\.release is not a function/));
  });

  it("an entry without release is unchanged (release is not an unknown key; its absence is fine)", async () => {
    const { release: _r, ...rest } = browserEntry.approval!;
    expect(await approvalProblems(provider({ "credentials.release": { ...browserEntry, approval: rest } }))).toEqual([]);
  });
});
