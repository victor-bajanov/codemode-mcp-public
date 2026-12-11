// Papers Please phase 2, Card 5: the model-facing approval surface — the
// `approvals` docs section, the compact `execute` line and the `ACCESS:`
// wording for `elicit` operations. All three exist ONLY when the APPROVALS
// binding is present (`approvalsEnabled`); without it every builder's output
// is exactly what it was before the gate (also pinned byte for byte by the
// Card 1 parity goldens, approval-parity.test.ts).

import { describe, it, expect } from "vitest";
import { buildProviderDocs, DOC_SECTIONS } from "../descriptions/docs";
import { buildCompactExecuteDescription } from "../descriptions/compact";
import { ACCESS_CONVENTION_BLOCK, APPROVALS_BLOCK } from "../descriptions/fragments";
import {
  MENTIONS_APPROVAL,
  SURFACE_REVIEW_MARKER,
  annotateSpecWithSurfaceReview,
  type AnnotatableSpec,
} from "../annotate-spec";
import type { SurfaceReview } from "@local/shared";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { ApiProvider } from "../api-provider";

const UNSUPPORTED = 'cannot give it, and the call then fails with "requires user approval; outcome: unsupported"';
const OUT_OF_BAND_TAIL =
  "requires the user's approval, which may arrive out of band: the call returns `approval_pending`; " +
  "call `await_approval`, then send the same request again.";
// Without the binding: today's Availability block. With it: one tighter block
// that also carries the approvals pointer (it must fit the 200-char
// compactHint worst case under 1,800; see the budget tests below).
const COMPACT_ACCESS_OFF =
  "## Availability\n" +
  "A restricted op says so in its own `description` via an `ACCESS: ` line (plus a short " +
  '`[ACCESS: …]` tag in `summary` if one exists). No marker = plainly available. Docs: "access".\n\n';
const COMPACT_ACCESS_ON =
  "## Availability\n" +
  "Restricted ops have an `ACCESS: ` line in `description` (and `[ACCESS: …]` in any `summary`); " +
  'none = available. Docs: "access". `approval_pending`? Docs "approvals".\n\n';

const spec: AnnotatableSpec = {
  paths: {
    "/a": {
      post: { operationId: "staticElicit", summary: "Delete A", description: "Deletes A." },
      put: { operationId: "inspectedElicit", description: "Updates A." },
      patch: { operationId: "escalating", summary: "Patch A" },
      get: { operationId: "plainRead", summary: "Read A" },
      delete: { operationId: "denied" },
    },
  },
};

const review = {
  staticElicit: { decision: "elicit", category: "destructive", reason: "r", clientNote: "Irreversible." },
  inspectedElicit: {
    decision: "elicit",
    category: "write",
    reason: "r",
    inspect: () => ({ decision: "allow" }),
  },
  escalating: {
    decision: "allow",
    category: "write",
    reason: "r",
    inspect: () => ({ decision: "allow" }),
    clientNote: "More than 25 recipients needs approval.",
  },
  plainRead: { decision: "allow", category: "read", reason: "r" },
  denied: { decision: "deny", category: "destructive", reason: "r" },
} as unknown as SurfaceReview;

type Op = { operationId: string; description?: string; summary?: string };
/** The annotated operations, keyed by operationId. */
function ops(s: AnnotatableSpec): Record<string, Op> {
  return Object.fromEntries(
    Object.values(s.paths!["/a"] as unknown as Record<string, Op>).map((o) => [o.operationId, o]),
  );
}

// No optional provider fields: the bare minimum both builders accept.
const provider = {};

describe("annotateSpecWithSurfaceReview with approvalsEnabled", () => {
  it("defaults to today's wording (no opts, or approvalsEnabled: false)", () => {
    const base = annotateSpecWithSurfaceReview(spec, review);
    expect(annotateSpecWithSurfaceReview(spec, review, {})).toEqual(base);
    expect(annotateSpecWithSurfaceReview(spec, review, { approvalsEnabled: false })).toEqual(base);
    expect(ops(base).staticElicit!.description).toContain(UNSUPPORTED);
    expect(JSON.stringify(base)).not.toContain("approval_pending");
  });

  it("static elicit says the approval may arrive out of band, never the unsupported clause", () => {
    const d = ops(annotateSpecWithSurfaceReview(spec, review, { approvalsEnabled: true })).staticElicit!.description!;
    expect(d).toBe(`Deletes A.\n\n${SURFACE_REVIEW_MARKER}${OUT_OF_BAND_TAIL} Irreversible.`);
    expect(d).not.toContain("unsupported");
  });

  it("inspected elicit keeps the inspection clause, then the out-of-band tail", () => {
    const d = ops(annotateSpecWithSurfaceReview(spec, review, { approvalsEnabled: true })).inspectedElicit!
      .description!;
    expect(d).toBe(
      `Updates A.\n\n${SURFACE_REVIEW_MARKER}each request is inspected at call time and may be refused ` +
        `before any approval is sought; otherwise it ${OUT_OF_BAND_TAIL}`,
    );
  });

  it("an inspector that may escalate to approval gets the out-of-band caveat", () => {
    const o = ops(annotateSpecWithSurfaceReview(spec, review, { approvalsEnabled: true })).escalating!;
    expect(o.description).toBe(
      `${SURFACE_REVIEW_MARKER}allowed, but each request is inspected at call time and may be refused. ` +
        "More than 25 recipients needs approval. Where approval is required, it may arrive out of band: " +
        "the call returns `approval_pending`; call `await_approval`, then send the same request again.",
    );
    expect(o.summary).toBe("Patch A [ACCESS: conditional + approval]");
  });

  it("non-approval annotations and summary labels are unchanged by the flag", () => {
    const off = ops(annotateSpecWithSurfaceReview(spec, review));
    const on = ops(annotateSpecWithSurfaceReview(spec, review, { approvalsEnabled: true }));
    expect(on.plainRead).toEqual(off.plainRead);
    expect(on.denied).toEqual(off.denied);
    expect(on.staticElicit!.summary).toBe(off.staticElicit!.summary);
    expect(on.inspectedElicit!.summary).toBe(off.inspectedElicit!.summary);
  });

  it("re-annotating converges either way (no stale wording survives)", () => {
    const off = annotateSpecWithSurfaceReview(spec, review);
    const on = annotateSpecWithSurfaceReview(spec, review, { approvalsEnabled: true });
    expect(annotateSpecWithSurfaceReview(off, review, { approvalsEnabled: true })).toEqual(on);
    expect(annotateSpecWithSurfaceReview(on, review)).toEqual(off);
  });

  it("exports MENTIONS_APPROVAL", () => {
    expect(MENTIONS_APPROVAL.test("needs approval")).toBe(true);
    expect(MENTIONS_APPROVAL.test("Approvals pending")).toBe(true);
    expect(MENTIONS_APPROVAL.test("approved")).toBe(false);
  });
});

describe("buildProviderDocs with approvalsEnabled", () => {
  const annotated = annotateSpecWithSurfaceReview(spec, review);

  it("DOC_SECTIONS has `approvals` directly after `access`", () => {
    expect(DOC_SECTIONS.indexOf("approvals")).toBe(DOC_SECTIONS.indexOf("access") + 1);
  });

  it("without the flag there is no approvals section and output equals the default call", () => {
    const def = buildProviderDocs(provider, false, annotated);
    const off = buildProviderDocs(provider, false, annotated, false);
    expect(off).toEqual(def);
    expect(Object.keys(def.sections)).not.toContain("approvals");
    expect(def.full).not.toContain("approval_pending");
    expect(def.sections.access).toBe(ACCESS_CONVENTION_BLOCK);
  });

  it("with the flag the approvals section exists, after access, and is in `full`", () => {
    const on = buildProviderDocs(provider, false, annotated, true);
    const keys = Object.keys(on.sections);
    expect(keys.indexOf("approvals")).toBe(keys.indexOf("access") + 1);
    expect(on.sections.approvals).toBe(APPROVALS_BLOCK);
    expect(on.full).toContain(APPROVALS_BLOCK);
  });

  it("the flag adds only the approvals section and changes only the access section", () => {
    const off = buildProviderDocs(provider, true, annotated);
    const on = buildProviderDocs(provider, true, annotated, true);
    for (const [k, v] of Object.entries(off.sections)) {
      if (k === "access") continue;
      expect(on.sections[k as keyof typeof on.sections], k).toBe(v);
    }
    expect(Object.keys(on.sections).filter((k) => !(k in off.sections))).toEqual(["approvals"]);
  });

  it("with the flag the access section drops the 'cannot give it' claim and points at approvals", () => {
    const access = buildProviderDocs(provider, false, annotated, true).sections.access!;
    expect(access).not.toContain("cannot give");
    expect(access).toContain('docs "approvals"');
    expect(access).toContain("approval_run_stopped");
    expect(access).toContain("sentEarlier");
  });

  it("APPROVALS_BLOCK covers the envelope, the tool, replay, one-per-run, isolation and the action sentence", () => {
    const b = APPROVALS_BLOCK;
    expect(b.startsWith("## ")).toBe(true);
    for (const s of [
      "approval_pending",
      "status: 0",
      "approvalId",
      "expiresAt",
      "await_approval",
      "waitSeconds",
      "exactly the same request",
      "approval_one_per_run",
      "own `execute` call",
      "sentEarlier",
      "approval_run_stopped",
      "approval.action",
      "approval_link_required",
      "approval_not_enrolled",
      "approval_cooling_down",
      "approval_rate_limited",
      "approval_session_locked",
      "retryAfterSeconds",
      "refused-call limit",
    ]) {
      expect(b, s).toContain(s);
    }
    // Every `await_approval` status and what its fixed `next` text means.
    for (const status of ["pending", "approved", "denied", "expired", "failed", "cancelled", "not_found"]) {
      expect(b, status).toContain(`\`${status}\``);
    }
    expect(b).toMatch(/`approval_pending`[^.]*does not count/);
  });

  it("the replay paragraph warns that a gated body must not carry random or time-based values", () => {
    // CR finding 1: the grant redeems only on byte-identical bytes, so a body
    // built with Math.random()/Date.now() (a MIME boundary, a nonce) can never
    // be re-sent successfully.
    const para = APPROVALS_BLOCK.split("\n\n").find((x) => x.includes("Replay, not resume"));
    expect(para).toBeDefined();
    expect(para).toMatch(/byte-identical/);
    expect(para).toMatch(/random/);
    expect(para).toMatch(/time-based|timestamp/);
  });

  it("the one-per-run paragraph names the code a sequential loop actually gets", () => {
    // A pending result stops the run (run guard), and the guard is checked
    // before the gate, so the next gated request in a sequential loop gets
    // `approval_run_stopped`; `approval_one_per_run` only appears for gated
    // requests already in flight together (Promise.all).
    const para = APPROVALS_BLOCK.split("\n\n").find((x) => x.startsWith("One approval per run"));
    expect(para).toBeDefined();
    expect(para).toMatch(/resolve to `approval_run_stopped`/);
    expect(para).toMatch(/(concurrent|together|Promise\.all)[^.]*`approval_one_per_run`/);
  });
});

describe("buildCompactExecuteDescription with approvalsEnabled", () => {
  const annotated = annotateSpecWithSurfaceReview(spec, review);
  const offKeys = Object.keys(buildProviderDocs(provider, false, annotated).sections);
  const onKeys = Object.keys(buildProviderDocs(provider, false, annotated, true).sections);

  it("without the flag output equals the default call and carries no approval line", () => {
    const def = buildCompactExecuteDescription(provider, false, offKeys);
    expect(buildCompactExecuteDescription(provider, false, offKeys, false)).toBe(def);
    expect(def).toContain(COMPACT_ACCESS_OFF);
    expect(def).not.toContain("approval_pending");
    expect(def).not.toContain("approvals");
  });

  it("with the flag the Availability block is replaced in place by the one carrying the approvals pointer", () => {
    const off = buildCompactExecuteDescription(provider, false, offKeys);
    const on = buildCompactExecuteDescription(provider, false, onKeys, true);
    expect(on).not.toContain(COMPACT_ACCESS_OFF);
    const at = off.indexOf(COMPACT_ACCESS_OFF);
    expect(on.slice(0, at)).toBe(off.slice(0, at));
    expect(on.slice(at, at + COMPACT_ACCESS_ON.length)).toBe(COMPACT_ACCESS_ON);
    expect(on).toContain("access, approvals, ");
    // Net cost of the binding: the block swap plus ", approvals" in the list.
    expect(on.length - off.length).toBe(COMPACT_ACCESS_ON.length - COMPACT_ACCESS_OFF.length + ", approvals".length);
    expect(on.length - off.length).toBe(-3);
  });
});

// The 1,800-char compact budget is hard (testing.ts battery, compact-
// descriptions.test.ts). The battery checks only the no-binding text, so the
// with-binding text is pinned here for every real provider and for the
// synthetic worst case (every optional block plus a full 200-char hint).
describe("with-binding compact execute budget (1,800)", () => {
  const BUDGET = 1800;

  function withBinding(p: ApiProvider, stagingEnabled: boolean): string {
    const annotated = annotateSpecWithSurfaceReview(p.spec as unknown as AnnotatableSpec, p.surfaceReview, {
      approvalsEnabled: true,
    });
    const docs = buildProviderDocs(p, stagingEnabled, annotated, true);
    return buildCompactExecuteDescription(p, stagingEnabled, Object.keys(docs.sections), true);
  }

  // Real providers, loaded at run time by path: scaffold's tsconfig (rootDir
  // ./src) cannot include sibling packages, and the providers depend on the
  // scaffold rather than the other way round. Same stagingEnabled values as
  // each provider's own description-budget battery.
  const REAL: Array<[string, string, boolean]> = [
    ["gmail", "../../../providers/gmail/src/index.ts", true],
    ["xero", "../../../providers/xero/src/index.ts", true],
    ["optical", "../../../providers/optical/src/index.ts", false],
  ];
  for (const [name, rel, staging] of REAL) {
    it(`${name} fits with the APPROVALS binding`, async () => {
      const url = new URL(rel, import.meta.url).href;
      const mod = (await import(/* @vite-ignore */ url)) as Record<string, unknown>;
      const p = Object.values(mod).find(
        (v) => typeof v === "object" && v !== null && "surfaceReview" in v && "spec" in v,
      ) as ApiProvider | undefined;
      expect(p, `${name} provider export`).toBeDefined();
      const desc = withBinding(p!, staging);
      expect(desc).toContain("`approval_pending`");
      expect(desc.length).toBeLessThanOrEqual(BUDGET);
    }, 30_000);
  }

  it("the worst case (staging + rate-limit + attachments + downloads + provider, 200-char hint) fits", () => {
    const xeroSpec = JSON.parse(
      readFileSync(fileURLToPath(new URL("../../../providers/xero/src/spec.json", import.meta.url)), "utf-8"),
    ) as never;
    const worst = {
      name: "worst",
      displayName: "Worst Case",
      oauth: {} as never,
      spec: xeroSpec,
      surfaceReview: {},
      apiBaseUrl: "https://worst.example.invalid",
      executeHint: "Use worst.op.list before drilling into individual records.",
      attachmentHint: "Step 3 — forward via multipart:\n  await codemode.request({ multipart: [...] });",
      downloadHint: "Use __stagingHost.stageFromUpstreamJson for large-record responses.",
      readRateLimit: () => undefined,
      compactHint: "x".repeat(200),
    } as unknown as ApiProvider;
    const desc = withBinding(worst, true);
    expect(desc).toContain("`approval_pending`");
    expect(desc.length).toBeLessThanOrEqual(BUDGET);
  });
});
