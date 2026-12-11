// Card 7: the approval checks the provider battery runs (approvalProblems)
// and the wrangler APPROVALS binding checks the apps' config tests run
// (approvalsBindingProblems). Both are pure so their failures can be pinned.

import { describe, it, expect } from "vitest";
import type { SurfaceReview, SurfaceReviewEntry } from "@local/shared";
import { APPROVAL_CONTRACT } from "@papers-please/contract";
import { approvalProblems, approvalsBindingProblems } from "../testing";

const SPEC = {
  openapi: "3.0.0",
  info: { title: "T", version: "1" },
  paths: {
    "/things/{thingId}": {
      get: { operationId: "getThing", summary: "Get a thing" },
      delete: { operationId: "deleteThing" },
      post: { operationId: "postThing", summary: "Post a thing" },
    },
    "/things/{thingId}/send": {
      post: { operationId: "sendThing" },
    },
    "/things/batch": {
      post: { operationId: "batchThings", summary: "Batch things" },
    },
  },
};

function provider(surfaceReview: SurfaceReview, name = "p") {
  return { name, spec: SPEC, surfaceReview } as unknown as Parameters<typeof approvalProblems>[0];
}

const one = (id: string, e: SurfaceReviewEntry) => provider({ [id]: e });

describe("approvalProblems: approval field well formed", () => {
  it("accepts a static elicit entry with a describe, and one with only a spec summary", async () => {
    expect(
      await approvalProblems(
        provider({
          deleteThing: { decision: "elicit", approval: { describe: "Delete a thing" } },
          batchThings: { decision: "elicit" },
        }),
      ),
    ).toEqual([]);
  });

  it("refuses tier 3, citing Papers Please Q12", async () => {
    const p = await approvalProblems(one("deleteThing", { decision: "elicit", approval: { tier: 3, describe: "Delete a thing" } }));
    expect(p).toHaveLength(1);
    expect(p[0]).toMatch(/deleteThing/);
    expect(p[0]).toMatch(/tier 3/);
    expect(p[0]).toMatch(/Q12/);
  });

  it("refuses a tier outside 1..3 and a minTier outside 1..2", async () => {
    const bad = (approval: unknown) =>
      approvalProblems(one("deleteThing", { decision: "elicit", approval: { describe: "Delete a thing", ...(approval as object) } }));
    expect(await bad({ tier: 4 })).toEqual([expect.stringMatching(/deleteThing: approval\.tier/)]);
    expect(await bad({ tier: 0 })).toEqual([expect.stringMatching(/deleteThing: approval\.tier/)]);
    expect(await bad({ minTier: 3 })).toEqual([expect.stringMatching(/deleteThing: approval\.minTier/)]);
  });

  it("refuses minTier above tier", async () => {
    const p = await approvalProblems(one("deleteThing", { decision: "elicit", approval: { tier: 1, minTier: 2, describe: "Delete a thing" } }));
    expect(p).toEqual([expect.stringMatching(/deleteThing: approval\.minTier .*above.*tier/)]);
  });

  it("accepts minTier equal to or below tier", async () => {
    for (const a of [{ tier: 2, minTier: 1 }, { tier: 2, minTier: 2 }, { tier: 1, minTier: 1 }, { tier: 1 }] as const) {
      expect(await approvalProblems(one("deleteThing", { decision: "elicit", approval: { ...a, describe: "Delete a thing" } }))).toEqual([]);
    }
  });

  it("refuses any grant but \"once\" (a reusable grant, or anything else)", async () => {
    for (const grant of [{ maxReuseSeconds: 60 }, "twice", null, 1]) {
      const p = await approvalProblems(
        one("deleteThing", { decision: "elicit", approval: { grant, describe: "Delete a thing" } as never }),
      );
      expect(p, JSON.stringify(grant)).toEqual([expect.stringMatching(/deleteThing: approval\.grant .*"once"/)]);
    }
    expect(
      await approvalProblems(one("deleteThing", { decision: "elicit", approval: { grant: "once", describe: "Delete a thing" } })),
    ).toEqual([]);
  });

  it("refuses an approval that is not an object, and unknown approval keys", async () => {
    expect(await approvalProblems(one("deleteThing", { decision: "elicit", approval: "x" as never }))).toContainEqual(
      expect.stringMatching(/deleteThing: approval is not an object/),
    );
    expect(
      await approvalProblems(one("deleteThing", { decision: "elicit", approval: { describe: "Delete a thing", reusable: true } as never })),
    ).toEqual([expect.stringMatching(/deleteThing: approval has unknown key "reusable"/)]);
  });

  it("refuses a describe that is not a non-blank string", async () => {
    for (const describe of ["", "   ", 7]) {
      const p = await approvalProblems(one("deleteThing", { decision: "elicit", approval: { describe } as never }));
      expect(p, JSON.stringify(describe)).toContainEqual(expect.stringMatching(/deleteThing: approval\.describe/));
    }
  });

  it("refuses a describe Papers Please would show differently: control characters, over 160 units", async () => {
    const ctl = await approvalProblems(one("deleteThing", { decision: "elicit", approval: { describe: "Delete\u0007 a thing" } }));
    expect(ctl).toContainEqual(expect.stringMatching(/deleteThing: approval\.describe .*verbatim/));
    const bidi = await approvalProblems(one("deleteThing", { decision: "elicit", approval: { describe: "Delete ‮a thing" } }));
    expect(bidi).toContainEqual(expect.stringMatching(/deleteThing: approval\.describe .*verbatim/));
    const long = await approvalProblems(one("deleteThing", { decision: "elicit", approval: { describe: "D".repeat(161) } }));
    expect(long).toContainEqual(expect.stringMatching(/deleteThing: approval\.describe .*verbatim/));
    expect(
      await approvalProblems(one("deleteThing", { decision: "elicit", approval: { describe: "D".repeat(160) } })),
    ).toEqual([]);
  });

  it("refuses a target that is not a function", async () => {
    const p = await approvalProblems(one("deleteThing", { decision: "elicit", approval: { describe: "Delete a thing", target: "x" } as never }));
    expect(p).toEqual([expect.stringMatching(/deleteThing: approval\.target is not a function/)]);
  });
});

describe("approvalProblems: target reads path params only", () => {
  it("accepts a target that reads pathParams", async () => {
    const e: SurfaceReviewEntry = {
      decision: "elicit",
      approval: { describe: "Delete thing {target}", target: (req) => ({ kind: "thing", value: req.pathParams!.thingId! }) },
    };
    expect(await approvalProblems(one("deleteThing", e))).toEqual([]);
  });

  for (const field of ["body", "query", "contentType", "rawBody", "multipart", "staged", "assembledByteLength"]) {
    it(`refuses a target that reads ${field}`, async () => {
      const e: SurfaceReviewEntry = {
        decision: "elicit",
        approval: {
          describe: "Delete a thing",
          target: (req) => {
            void (req as Record<string, unknown>)[field];
            return { kind: "thing", value: "x" };
          },
        },
      };
      expect(await approvalProblems(one("deleteThing", e))).toEqual([
        expect.stringMatching(new RegExp(`deleteThing: approval\\.target read ${field}`)),
      ]);
    });
  }

  it("refuses a target that throws or returns a malformed result", async () => {
    const cases: Array<SurfaceReviewEntry["approval"]> = [
      { target: () => { throw new Error("boom"); } },
      { target: () => ({ kind: "Thing", value: "x" }) },
      { target: () => ({ kind: "thing", value: "" }) },
      { target: () => null as never },
    ];
    for (const a of cases) {
      const p = await approvalProblems(one("deleteThing", { decision: "elicit", approval: { describe: "Delete a thing", ...a } }));
      expect(p).toEqual([expect.stringMatching(/deleteThing: approval\.target/)]);
    }
  });
});

describe("approvalProblems: every gated operation has a real action sentence", () => {
  it("flags a static elicit entry with neither describe nor spec summary (the Requires approval: fallback)", async () => {
    expect(await approvalProblems(one("deleteThing", { decision: "elicit" }))).toEqual([
      expect.stringMatching(/deleteThing: .*Requires approval:/),
    ]);
  });

  it("flags an allow entry whose clientNote mentions approval (inspector escalation)", async () => {
    expect(
      await approvalProblems(one("sendThing", { decision: "allow", clientNote: "More than 25 recipients needs interactive approval." })),
    ).toEqual([expect.stringMatching(/sendThing: .*Requires approval:/)]);
    expect(
      await approvalProblems(
        one("sendThing", {
          decision: "allow",
          clientNote: "More than 25 recipients needs interactive approval.",
          approval: { describe: "Send a thing" },
        }),
      ),
    ).toEqual([]);
  });

  it("flags an allow entry whose inspector escalates to elicit on a probe", async () => {
    const e: SurfaceReviewEntry = { decision: "allow", inspect: () => ({ decision: "elicit", category: "irreversible" }) };
    expect(await approvalProblems(one("sendThing", e))).toEqual([expect.stringMatching(/sendThing: .*Requires approval:/)]);
  });

  it("ignores allow and deny entries that cannot reach approval", async () => {
    expect(
      await approvalProblems(
        provider({
          getThing: { decision: "allow" },
          sendThing: { decision: "deny", reasoning: "no" },
          postThing: { decision: "allow", clientNote: "Denied when the body is empty." },
        }),
      ),
    ).toEqual([]);
  });

  it("flags a capability over the contract bound", async () => {
    const p = await approvalProblems(provider({ deleteThing: { decision: "elicit", approval: { describe: "Delete a thing" } } }, "p".repeat(250)));
    expect(p).toEqual([expect.stringMatching(/deleteThing: capability .* 256/)]);
  });
});

// ---------------------------------------------------------------------------

const DEV_PROPS = { contract: APPROVAL_CONTRACT, deployment: "app-dev", provider: "app", tenant: "acme-dev" };
const PROD_PROPS = { contract: APPROVAL_CONTRACT, deployment: "app", provider: "app", tenant: "acme" };
const binding = (service: string, props: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({
  binding: "APPROVALS",
  service,
  entrypoint: "ProviderApi",
  props,
  ...extra,
});

function cfg(over: { top?: Record<string, unknown>; dev?: Record<string, unknown>; prod2?: Record<string, unknown> } = {}) {
  return {
    name: "app",
    vars: { DEPLOYMENT_NAME: "app" },
    ...(over.top ?? {}),
    env: {
      dev: { name: "app-dev", vars: { DEPLOYMENT_NAME: "app-dev" }, ...(over.dev ?? {}) },
      other: { name: "app-other", vars: { DEPLOYMENT_NAME: "app-other" }, ...(over.prod2 ?? {}) },
    },
  };
}

describe("approvalsBindingProblems", () => {
  const opts = { provider: "app" };

  it("is vacuous with no services", () => {
    expect(approvalsBindingProblems(cfg(), opts)).toEqual([]);
  });

  it("accepts a dev binding to approvals-dev and a prod binding elsewhere", () => {
    expect(
      approvalsBindingProblems(
        cfg({
          dev: { services: [binding("approvals-dev", DEV_PROPS)] },
          top: { services: [binding("approvals", PROD_PROPS)] },
        }),
        opts,
      ),
    ).toEqual([]);
  });

  it("ignores services that are not APPROVALS", () => {
    expect(
      approvalsBindingProblems(cfg({ dev: { services: [{ binding: "OTHER", service: "approvals-dev" }] } }), opts),
    ).toEqual([]);
  });

  it("requires entrypoint ProviderApi", () => {
    const p = approvalsBindingProblems(
      cfg({ dev: { services: [binding("approvals-dev", DEV_PROPS, { entrypoint: "UserApi" })] } }),
      opts,
    );
    expect(p).toEqual([expect.stringMatching(/env\.dev: .*entrypoint/)]);
  });

  it("env.dev must target approvals-dev with a -dev tenant", () => {
    expect(
      approvalsBindingProblems(cfg({ dev: { services: [binding("approvals", DEV_PROPS)] } }), opts),
    ).toEqual([expect.stringMatching(/env\.dev: .*approvals-dev/)]);
    expect(
      approvalsBindingProblems(cfg({ dev: { services: [binding("approvals-dev", { ...DEV_PROPS, tenant: "acme" })] } }), opts),
    ).toEqual([expect.stringMatching(/env\.dev: .*tenant.*-dev/)]);
  });

  it("outside env.dev, never approvals-dev nor a -dev tenant", () => {
    expect(
      approvalsBindingProblems(cfg({ top: { services: [binding("approvals-dev", PROD_PROPS)] } }), opts),
    ).toEqual([expect.stringMatching(/top level: .*approvals-dev/)]);
    expect(
      approvalsBindingProblems(
        cfg({ prod2: { services: [binding("approvals", { ...PROD_PROPS, deployment: "app-other", tenant: "acme-dev" })] } }),
        opts,
      ),
    ).toEqual([expect.stringMatching(/env\.other: .*tenant.*-dev/)]);
  });

  it("outside env.dev, the service must be exactly approvals (no other Worker, no -dev service)", () => {
    for (const service of ["approvals-staging", "approvals-prod", "Approvals", "other-dev", "approvals2"]) {
      expect(
        approvalsBindingProblems(cfg({ top: { services: [binding(service, PROD_PROPS)] } }), opts),
        service,
      ).toEqual([expect.stringMatching(/top level: .*must target approvals\b/)]);
      expect(
        approvalsBindingProblems(
          cfg({ prod2: { services: [binding(service, { ...PROD_PROPS, deployment: "app-other" })] } }),
          opts,
        ),
        service,
      ).toEqual([expect.stringMatching(/env\.other: .*must target approvals\b/)]);
    }
    expect(
      approvalsBindingProblems(
        cfg({ prod2: { services: [binding("approvals", { ...PROD_PROPS, deployment: "app-other" })] } }),
        opts,
      ),
    ).toEqual([]);
  });

  it("props.deployment must equal vars.DEPLOYMENT_NAME of the same environment", () => {
    expect(
      approvalsBindingProblems(cfg({ dev: { services: [binding("approvals-dev", { ...DEV_PROPS, deployment: "app" })] } }), opts),
    ).toEqual([expect.stringMatching(/env\.dev: .*deployment/)]);
  });

  it("props.provider must be the app's provider", () => {
    expect(
      approvalsBindingProblems(cfg({ dev: { services: [binding("approvals-dev", { ...DEV_PROPS, provider: "xero" })] } }), opts),
    ).toEqual([expect.stringMatching(/env\.dev: .*provider/)]);
  });

  it("props.contract must be APPROVAL_CONTRACT", () => {
    expect(
      approvalsBindingProblems(
        cfg({ dev: { services: [binding("approvals-dev", { ...DEV_PROPS, contract: APPROVAL_CONTRACT + 1 })] } }),
        opts,
      ),
    ).toEqual([expect.stringMatching(/env\.dev: .*contract/)]);
    expect(
      approvalsBindingProblems(
        cfg({ dev: { services: [binding("approvals-dev", { ...DEV_PROPS, contract: String(APPROVAL_CONTRACT) })] } }),
        opts,
      ),
    ).toEqual([expect.stringMatching(/env\.dev: .*contract/)]);
  });

  it("refuses a binding without props, and two APPROVALS bindings", () => {
    expect(
      approvalsBindingProblems(cfg({ dev: { services: [{ binding: "APPROVALS", service: "approvals-dev", entrypoint: "ProviderApi" }] } }), opts),
    ).toContainEqual(expect.stringMatching(/env\.dev: .*props/));
    expect(
      approvalsBindingProblems(
        cfg({ dev: { services: [binding("approvals-dev", DEV_PROPS), binding("approvals-dev", DEV_PROPS)] } }),
        opts,
      ),
    ).toEqual([expect.stringMatching(/env\.dev: .*more than one/)]);
  });

  it("refuses VAULT without APPROVALS", () => {
    expect(
      approvalsBindingProblems(
        cfg({ dev: { services: [{ binding: "VAULT", service: "approvals-dev", entrypoint: "VaultApi" }] } }),
        opts,
      ),
    ).toEqual([expect.stringMatching(/env\.dev: VAULT without APPROVALS/)]);
    expect(
      approvalsBindingProblems(
        cfg({
          dev: {
            services: [binding("approvals-dev", DEV_PROPS), { binding: "VAULT", service: "approvals-dev", entrypoint: "VaultApi" }],
          },
        }),
        opts,
      ),
    ).toEqual([]);
  });

  it("names no tenant slug in its messages", () => {
    const p = approvalsBindingProblems(
      cfg({ top: { services: [binding("approvals-dev", { ...PROD_PROPS, tenant: "secretco-dev" })] } }),
      opts,
    );
    expect(p.length).toBeGreaterThan(0);
    for (const m of p) expect(m).not.toContain("secretco");
  });
});
