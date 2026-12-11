// No-binding parity for Xero (Papers Please phase 2, Card 1; integration design
// §3.3, test C10). With no `APPROVALS` binding the compact `execute`
// description, the full docs, the docs section list and every generated
// `ACCESS:` line must stay byte for byte what they were before the approval
// gate existed. The goldens under __golden__/ were recorded from the tree
// before any gate code landed (`UPDATE_GOLDEN=1`). They are re-recorded only
// for a surface change that a plan names, with the diff reviewed against that
// plan: plan 2026-12-03-xero-approve-and-pay re-recorded access-lines.json for
// exactly three entries (updateInvoice, createPayment, createPayments), and
// docs-full.md for one line: the longer notes move the computed
// "operationId + description fits only ~N" estimate from ~101 to ~99.
// `UPDATE_GOLDEN=1` writes the goldens and then FAILS every test that wrote
// one, so a re-record can never pass silently: unset it and review the diff.

import { describe, it, expect } from "vitest";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { buildCompactExecuteDescription, buildProviderDocs } from "@local/scaffold";
import { annotateSpecWithSurfaceReview, type AnnotatableSpec } from "@local/scaffold/annotate-spec";
import { xeroProvider as provider } from "../index";

const GOLDEN_DIR = fileURLToPath(new URL("./__golden__/", import.meta.url));
// As the worker configures this provider (and its description-budget test).
const STAGING_ENABLED = true;

/** Compares `actual` with the golden file byte for byte. With
 *  `UPDATE_GOLDEN=1` it (re)writes the golden and then fails the test: the
 *  one-off recording ran before any approval-gate code landed, and a
 *  re-record must never turn a parity break green unseen. */
function expectGolden(name: string, actual: string): void {
  const file = join(GOLDEN_DIR, name);
  if (process.env.UPDATE_GOLDEN === "1") {
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, actual, "utf8");
    expect.soft(false, `golden ${name} re-recorded; unset UPDATE_GOLDEN and review the diff`).toBe(true);
    return;
  }
  expect(existsSync(file), `golden ${name} is missing`).toBe(true);
  const golden = readFileSync(file);
  expect(actual).toBe(golden.toString("utf8"));
  expect(Buffer.from(actual, "utf8").equals(golden)).toBe(true);
}

interface Op {
  operationId?: unknown;
  description?: unknown;
  summary?: unknown;
}
type Paths = Record<string, Record<string, Op>>;

/** Per operation, the exact text annotation appended to its description
 *  (the `ACCESS:` line, with its separator) and to its summary (the
 *  `[ACCESS: …]` tag). Operations that gained nothing are omitted. */
function accessLines(original: AnnotatableSpec, annotated: AnnotatableSpec): Record<string, { description?: string; summary?: string }> {
  const out: Record<string, { description?: string; summary?: string }> = {};
  const before = (original.paths ?? {}) as unknown as Paths;
  const after = (annotated.paths ?? {}) as unknown as Paths;
  for (const [path, item] of Object.entries(after)) {
    for (const [method, op] of Object.entries(item ?? {})) {
      if (typeof op !== "object" || op === null || typeof op.operationId !== "string") continue;
      const orig = before[path]?.[method] ?? {};
      const entry: { description?: string; summary?: string } = {};
      for (const field of ["description", "summary"] as const) {
        const a = typeof op[field] === "string" ? (op[field] as string) : "";
        const o = typeof orig[field] === "string" ? (orig[field] as string) : "";
        // Annotation only ever appends; anything else would show up here too.
        const added = a.startsWith(o) ? a.slice(o.length) : a;
        if (added !== "") entry[field] = added;
      }
      if (entry.description !== undefined || entry.summary !== undefined) {
        out[`${method.toUpperCase()} ${path} ${op.operationId}`] = entry;
      }
    }
  }
  return Object.fromEntries(Object.entries(out).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
}

const C10 =
  "REFUTED: with no binding, a client without elicitation gets the same unsupported denial, envelope and audit line as today, and a form-capable client gets the same dialog bytes; tools/list, the docs enum, the compact description and ACCESS: lines are unchanged";

describe("C10 no-binding parity (xero)", () => {
  const annotatedSpec = annotateSpecWithSurfaceReview(
    provider.spec as unknown as AnnotatableSpec,
    provider.surfaceReview,
  );
  const docs = buildProviderDocs(provider, STAGING_ENABLED, annotatedSpec);
  const sections = Object.keys(docs.sections);

  it(`${C10} [compact execute description]`, () => {
    expectGolden("compact-execute.txt", buildCompactExecuteDescription(provider, STAGING_ENABLED, sections));
  });

  it(`${C10} [full docs]`, () => {
    expectGolden("docs-full.md", docs.full);
  });

  it(`${C10} [docs section list]`, () => {
    expect(sections).not.toContain("approvals");
    expectGolden("docs-sections.json", `${JSON.stringify(sections, null, 2)}\n`);
  });

  it(`${C10} [ACCESS: descriptions and [ACCESS: …] summary tags]`, () => {
    const lines = accessLines(provider.spec as unknown as AnnotatableSpec, annotatedSpec);
    expect(Object.keys(lines).length).toBeGreaterThan(0);
    expectGolden("access-lines.json", `${JSON.stringify(lines, null, 2)}\n`);
  });

  it(`${C10} [annotation changes nothing but operation descriptions and summaries]`, () => {
    // With each operation's description and summary put back, the annotated
    // spec is the original spec: no other field is added, removed or changed.
    const original = JSON.parse(JSON.stringify(provider.spec)) as { paths?: Paths };
    const restored = JSON.parse(JSON.stringify(annotatedSpec)) as { paths?: Paths };
    for (const [path, item] of Object.entries(restored.paths ?? {})) {
      for (const [method, op] of Object.entries(item ?? {})) {
        if (typeof op !== "object" || op === null || typeof op.operationId !== "string") continue;
        const orig = original.paths?.[path]?.[method] ?? {};
        for (const field of ["description", "summary"] as const) {
          if (field in orig) op[field] = orig[field];
          else delete op[field];
        }
      }
    }
    expect(restored).toEqual(original);
  });
});
