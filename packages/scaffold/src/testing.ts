// Test battery for ApiProvider invariants. Imported from each provider's
// __tests__/. Kept out of the scaffold's main entry so the worker bundle
// doesn't pull vitest in.

import { describe, it, expect } from "vitest";
import type { ApiProvider } from "./api-provider.js";
import { genericWalker, resolveRenderer } from "./elicit.js";
import { MAX_UPSTREAM_LOOKUP_LIMIT, resolveUpstreamLookupLimit } from "./upstream-lookup.js";
import { annotateSpecWithSurfaceReview, type AnnotatableSpec } from "./annotate-spec.js";
import { buildProviderDocs } from "./descriptions/docs.js";
// DOCS_TOOL_DESCRIPTION comes from descriptions/compact.js, NOT
// mcp-agent-factory.js — the factory import would drag the
// agents/@cloudflare/codemode/cloudflare:workers chain into every provider
// test bundle (review finding; the per-provider vitest cloudflare stubs
// remain as belt-and-braces for other scaffold-entry imports).
import { cleanDialogText, renderApprovalDialog } from "./elicit.js";
import { MENTIONS_APPROVAL } from "./annotate-spec.js";
import { actionFor, specSummaryOf, targetFor } from "./approval/describe.js";
import { toContractDisplay } from "./approval/display.js";
import { DIGEST_HEX_RE } from "./approval/digest.js";
import { APPROVAL_CONTRACT, LIMITS, VAULT_CONTRACT, displayDigestHex } from "@papers-please/contract";
import type { InspectRequest, SurfaceReviewEntry } from "@local/shared";
import {
  buildCompactExecuteDescription,
  buildCompactRegisterFileHandleDescription,
  COMPACT_SEARCH_DESCRIPTION,
  DOCS_TOOL_DESCRIPTION,
} from "./descriptions/compact.js";

const HTTP_METHODS_WITH_BODY = new Set(["POST", "PUT", "PATCH"]);

interface SpecLike {
  paths?: Record<string, Record<string, { operationId?: string }>>;
}

function collectOperationIdToMethod(spec: SpecLike): Map<string, string> {
  const m = new Map<string, string>();
  for (const methods of Object.values(spec.paths ?? {})) {
    for (const [methodKey, op] of Object.entries(methods)) {
      if (typeof op?.operationId === "string") {
        m.set(op.operationId, methodKey.toUpperCase());
      }
    }
  }
  return m;
}

/** Entries whose `inspectUpstream` hook is not paired with `inspect` on a
 *  body-bearing method (POST/PUT/PATCH). The request handler refuses an
 *  unpaired hook at run time; this catches it at test time. */
export function inspectUpstreamProblems(
  provider: Pick<ApiProvider<Record<string, unknown>>, "spec" | "surfaceReview">,
): string[] {
  const idToMethod = collectOperationIdToMethod(provider.spec as unknown as SpecLike);
  const problems: string[] = [];
  for (const [id, e] of Object.entries(provider.surfaceReview)) {
    if (e.upstreamLookupLimit !== undefined) {
      if (e.inspectUpstream === undefined) problems.push(`${id}: upstreamLookupLimit without inspectUpstream`);
      else if (resolveUpstreamLookupLimit(e.upstreamLookupLimit) === undefined) {
        problems.push(`${id}: upstreamLookupLimit must be an integer from 1 to ${MAX_UPSTREAM_LOOKUP_LIMIT}`);
      }
    }
    if (e.inspectUpstream === undefined) continue;
    if (e.inspect === undefined) problems.push(`${id}: inspectUpstream without inspect`);
    const method = idToMethod.get(id) ?? "unknown";
    if (!HTTP_METHODS_WITH_BODY.has(method)) problems.push(`${id}: inspectUpstream on a non-body method (${method})`);
  }
  return problems;
}

/** Entries whose `displayUpstream` hook could never run: a static `deny`,
 *  or an `allow` with no `inspect`. Only `inspect` (and `inspectUpstream`,
 *  which needs it) can raise an `allow` to an approval; an `elicit` renderer
 *  alone never does. The hook runs only on an elicited request. */
export function displayUpstreamProblems(
  provider: Pick<ApiProvider<Record<string, unknown>>, "spec" | "surfaceReview">,
): string[] {
  const problems: string[] = [];
  for (const [id, e] of Object.entries(provider.surfaceReview)) {
    if (e.displayUpstream === undefined) continue;
    if (e.decision === "deny") problems.push(`${id}: displayUpstream on a deny entry`);
    else if (e.decision === "allow" && e.inspect === undefined) {
      problems.push(`${id}: displayUpstream on an allow entry without inspect`);
    }
  }
  return problems;
}

export { AFTER_WRITE_UNVERIFIED_WARNING } from "./after-approved-write.js";

/** Entries whose `afterApprovedWrite` hook could never run (same rule as
 *  `displayUpstreamProblems`: it runs only after an approved write). */
export function afterApprovedWriteProblems(
  provider: Pick<ApiProvider<Record<string, unknown>>, "spec" | "surfaceReview">,
): string[] {
  const problems: string[] = [];
  for (const [id, e] of Object.entries(provider.surfaceReview)) {
    if (e.afterApprovedWrite === undefined) continue;
    if (e.decision === "deny") problems.push(`${id}: afterApprovedWrite on a deny entry`);
    else if (e.decision === "allow" && e.inspect === undefined) {
      problems.push(`${id}: afterApprovedWrite on an allow entry without inspect`);
    }
  }
  return problems;
}

// ---------------------------------------------------------------------------
// Out-of-band approval (Papers Please) checks — plan Card 7.

const LONE_SURROGATE = /\p{Cs}/u;
const APPROVAL_KEYS: ReadonlySet<string> = new Set(["tier", "minTier", "grant", "target", "describe", "release"]);
const PATH_PARAM_RE = /\{\+?([^}]+)\}/g;
/** The inspector probes the battery already runs (see "every inspector that
 *  emits decision='elicit' also emits a category"). */
const INSPECT_PROBES: readonly unknown[] = [{}, { criteria: {}, action: { removeLabelIds: ["INBOX"] } }];

/** Papers Please's arrival rule for a shown string (its
 *  `display/validate.ts`): non-empty, at most `max` UTF-16 units, no lone
 *  surrogate, and already clean (`cleanDialogText` leaves it unchanged). A
 *  string failing it is refused, never re-cleaned. */
function arrivesVerbatim(s: unknown, max: number): s is string {
  return typeof s === "string" && s.length > 0 && s.length <= max && !LONE_SURROGATE.test(s) && cleanDialogText(s) === s;
}

interface OpLocation {
  method: string;
  template: string;
}

function collectOperationLocations(spec: unknown): Map<string, OpLocation> {
  const m = new Map<string, OpLocation>();
  const paths = (spec as SpecLike | null)?.paths ?? {};
  for (const [template, methods] of Object.entries(paths)) {
    for (const [methodKey, op] of Object.entries(methods ?? {})) {
      if (typeof op?.operationId === "string") m.set(op.operationId, { method: methodKey.toUpperCase(), template });
    }
  }
  return m;
}

/** A path as sent for a template, with a placeholder value per param. */
function samplePath(template: string): { path: string; pathParams: Record<string, string> } {
  const pathParams: Record<string, string> = {};
  const path = template.replace(PATH_PARAM_RE, (_m, name: string) => {
    pathParams[name] = `${name}-1`;
    return pathParams[name]!;
  });
  return { path, pathParams };
}

/** Can a call to this entry reach an approval? A static `elicit`, a
 *  `clientNote` that says so (the annotator's own rule), or an inspector that
 *  escalates to `elicit` on the battery's probes. */
function reachesApproval(entry: SurfaceReviewEntry): boolean {
  if (entry.decision === "elicit") return true;
  if (entry.decision === "deny") return false;
  if (entry.clientNote !== undefined && MENTIONS_APPROVAL.test(entry.clientNote)) return true;
  if (entry.inspect) {
    for (const body of INSPECT_PROBES) {
      try {
        if (entry.inspect({ body }).decision === "elicit") return true;
      } catch {
        // A throwing inspector denies at run time; not an approval route.
      }
    }
  }
  return false;
}

/** `approval.release` (browser provider plan, Card B): a function, on a
 *  static `elicit` entry for a POST operation, at tier and minTier 2 or above
 *  (Papers Please refuses a release below tier 2; the gate refuses it as a
 *  configuration error). The function itself is never called: it reads the
 *  request body, which the battery does not have. */
function releaseProblems(
  id: string,
  entry: SurfaceReviewEntry,
  rec: Record<string, unknown>,
  loc: OpLocation | undefined,
  problems: string[],
): void {
  if (rec.release === undefined) return;
  if (typeof rec.release !== "function") problems.push(`${id}: approval.release is not a function`);
  if (entry.decision !== "elicit") {
    problems.push(`${id}: approval.release is only allowed on a static elicit entry`);
  }
  if (loc !== undefined && loc.method !== "POST") {
    problems.push(`${id}: approval.release is only allowed on a POST operation (this is ${loc.method})`);
  }
  const tier = rec.tier ?? 2;
  const minTier = rec.minTier ?? (tier === 3 ? 2 : tier);
  if (typeof tier !== "number" || typeof minTier !== "number" || tier < 2 || minTier < 2) {
    problems.push(`${id}: approval.release needs tier and minTier of at least 2 (Papers Please refuses a release below tier 2)`);
  }
}

/** Problems with `entry.approval` itself. Returns whether `approval.target`
 *  is usable (so the action check below does not report it twice). */
function approvalFieldProblems(
  id: string,
  entry: SurfaceReviewEntry,
  loc: OpLocation | undefined,
  problems: string[],
): { targetUsable: boolean } {
  const a = entry.approval as unknown;
  if (a === undefined) return { targetUsable: false };
  if (typeof a !== "object" || a === null || Array.isArray(a)) {
    problems.push(`${id}: approval is not an object`);
    return { targetUsable: false };
  }
  const rec = a as Record<string, unknown>;
  for (const k of Object.keys(rec)) {
    if (!APPROVAL_KEYS.has(k)) problems.push(`${id}: approval has unknown key ${JSON.stringify(k)}`);
  }

  const tier = rec.tier ?? 2;
  if (tier === 3) {
    problems.push(
      `${id}: approval.tier 3 is refused: Papers Please phase 1 refuses tier 3 requests ` +
        "(unsupported_tier, design Q12), so every call would be denied (plan decision 7)",
    );
  } else if (tier !== 1 && tier !== 2) {
    problems.push(`${id}: approval.tier must be 1 or 2`);
  }
  const minTier = rec.minTier;
  if (minTier !== undefined && minTier !== 1 && minTier !== 2) {
    problems.push(`${id}: approval.minTier must be 1 or 2`);
  } else if (typeof minTier === "number" && (tier === 1 || tier === 2) && minTier > tier) {
    problems.push(`${id}: approval.minTier (${minTier}) is above tier (${tier})`);
  }
  if ("grant" in rec && rec.grant !== undefined && rec.grant !== "once") {
    problems.push(`${id}: approval.grant must be "once" (only once-grants exist this phase; the gate refuses any other)`);
  }
  releaseProblems(id, entry, rec, loc, problems);

  const describe = rec.describe;
  if (describe !== undefined) {
    if (typeof describe !== "string" || describe.trim() === "") {
      problems.push(`${id}: approval.describe must be a non-blank string`);
    } else {
      const pieces = describe.split("{target}");
      const staticText = pieces.join("");
      const verbatim =
        pieces.length === 1
          ? arrivesVerbatim(describe, LIMITS.action) && describe.trim() === describe
          : pieces.every((p) => p === "" || (cleanDialogText(p) === p && !LONE_SURROGATE.test(p))) &&
            staticText.length < LIMITS.action;
      if (!verbatim) {
        problems.push(
          `${id}: approval.describe is not shown verbatim: it must be clean text (no control, ` +
            `format or bidi characters, no surrounding space) of at most ${LIMITS.action} UTF-16 units`,
        );
      }
    }
  }

  const target = rec.target;
  if (target === undefined) return { targetUsable: false };
  if (typeof target !== "function") {
    problems.push(`${id}: approval.target is not a function`);
    return { targetUsable: false };
  }
  const { path, pathParams } = samplePath(loc?.template ?? "/");
  // Everything but pathParams is a trap: target labels come from path params only.
  const reads: string[] = [];
  const frozenParams = Object.freeze({ ...pathParams });
  const req = new Proxy({} as InspectRequest, {
    get(_t, k) {
      if (k === "pathParams") return frozenParams;
      if (typeof k === "string") {
        reads.push(k);
        throw new Error(`approval.target read ${k}`);
      }
      return undefined;
    },
    has(_t, k) {
      if (k === "pathParams") return true;
      if (typeof k === "string") reads.push(k);
      return false;
    },
    ownKeys() {
      reads.push("(keys)");
      return [];
    },
  });
  let threw = false;
  try {
    (target as (r: InspectRequest) => unknown)(req);
  } catch {
    threw = true;
  }
  if (reads.length > 0) {
    problems.push(`${id}: approval.target read ${reads[0]} (it may read pathParams only)`);
    return { targetUsable: false };
  }
  if (threw) {
    problems.push(`${id}: approval.target threw on the operation's path params`);
    return { targetUsable: false };
  }
  try {
    targetFor(entry, pathParams, path);
  } catch {
    problems.push(`${id}: approval.target returned an invalid target (kind ^[a-z][a-z0-9_-]{0,31}$, non-empty value)`);
    return { targetUsable: false };
  }
  return { targetUsable: true };
}

/** Every approval refinement well formed, and every operation that can reach
 *  an approval has an action sentence and a display Papers Please accepts on
 *  arrival — an action that is not the `Requires approval:` fallback, a
 *  capability within bounds, and a schema-only display whose digest
 *  computes. Pure (no vitest) so its failures can be pinned. */
export async function approvalProblems<P extends Record<string, unknown>>(
  provider: Pick<ApiProvider<P>, "name" | "spec" | "surfaceReview" | "elicitRenderers">,
): Promise<string[]> {
  const locations = collectOperationLocations(provider.spec);
  const problems: string[] = [];
  for (const [id, entry] of Object.entries(provider.surfaceReview)) {
    const loc = locations.get(id);
    const { targetUsable } = approvalFieldProblems(id, entry, loc, problems);
    // Keys missing from the spec are the keys-match test's to report.
    if (!loc || !reachesApproval(entry)) continue;

    const capability = `${provider.name}:${id}`;
    if (!arrivesVerbatim(capability, LIMITS.capability)) {
      problems.push(`${id}: capability "${provider.name}:<operationId>" exceeds the contract's ${LIMITS.capability} units or is not clean`);
    }

    const { path, pathParams } = samplePath(loc.template);
    // An unusable target (already reported) falls back to the default one.
    const { target: _unused, ...approvalSansTarget } = (entry.approval ?? {}) as NonNullable<SurfaceReviewEntry["approval"]>;
    const forTarget: SurfaceReviewEntry = targetUsable ? entry : { ...entry, approval: approvalSansTarget };
    let target;
    try {
      target = targetFor(forTarget, pathParams, path);
    } catch {
      problems.push(`${id}: the default approval target (the path as sent) is invalid`);
      continue;
    }
    const action = actionFor(entry, specSummaryOf(provider.spec, id), id, target);
    if (action === actionFor({ decision: "elicit" }, undefined, id, target)) {
      problems.push(
        `${id}: the action sentence is the "Requires approval: ${id}" fallback; ` +
          "set approval.describe (the spec has no summary for it)",
      );
    }
    if (!arrivesVerbatim(action, LIMITS.action)) {
      problems.push(`${id}: the action sentence would be refused by Papers Please on arrival`);
    }

    try {
      const dialog = renderApprovalDialog({
        spec: provider.spec,
        operationId: id,
        method: loc.method,
        path,
        pathParams,
        body: undefined,
        ...(entry.category !== undefined ? { category: entry.category } : {}),
        entry,
        ...(provider.elicitRenderers ? { elicitRenderers: provider.elicitRenderers } : {}),
      });
      const display = toContractDisplay({
        operationId: id,
        headline: dialog.rendered.headline,
        method: loc.method,
        path,
        facts: dialog.rendered.facts,
      });
      const digest = await displayDigestHex(display, action);
      if (!DIGEST_HEX_RE.test(digest)) problems.push(`${id}: the display digest is malformed`);
    } catch (e) {
      problems.push(`${id}: the approval display could not be built (${(e as Error).message})`);
    }
  }
  return problems;
}

/** One wrangler environment's view: the top level or `env.<name>`.
 *  `services` and `vars` are not inherited by wrangler environments, so
 *  each is judged on its own. */
interface WranglerEnvLike {
  vars?: Record<string, unknown>;
  services?: unknown;
}

/** The APPROVALS / VAULT service bindings in a parsed `wrangler.jsonc`
 *  (plan Card 7): `entrypoint: "ProviderApi"`; in `env.dev` the binding
 *  targets `approvals-dev` with a `-dev` tenant; everywhere else it targets
 *  exactly `approvals` with a tenant not ending in `-dev`;
 *  `props.deployment` equals that environment's
 *  `vars.DEPLOYMENT_NAME`; `props.provider` is the app's provider;
 *  `props.contract === APPROVAL_CONTRACT`; no key besides `binding`,
 *  `service`, `entrypoint` and `props`; no VAULT without APPROVALS.
 *  Vacuous for a config without the binding. Messages never quote a tenant
 *  slug. */
export function approvalsBindingProblems(
  cfg: WranglerEnvLike & { env?: Record<string, WranglerEnvLike> },
  opts: { provider: string },
): string[] {
  const problems: string[] = [];
  const envs: Array<[string, WranglerEnvLike]> = [
    ["top level", cfg],
    ...Object.entries(cfg.env ?? {}).map(([n, e]): [string, WranglerEnvLike] => [`env.${n}`, e ?? {}]),
  ];
  for (const [where, e] of envs) {
    const services = Array.isArray(e.services) ? (e.services as Array<Record<string, unknown>>) : [];
    const approvals = services.filter((s) => s?.binding === "APPROVALS");
    const vault = services.filter((s) => s?.binding === "VAULT");
    if (vault.length > 0 && approvals.length === 0) problems.push(`${where}: VAULT without APPROVALS`);
    if (approvals.length === 0) continue;
    if (approvals.length > 1) {
      problems.push(`${where}: more than one APPROVALS binding`);
      continue;
    }
    const a = approvals[0]!;
    const isDev = where === "env.dev";
    if (hasUnexpectedKey(a)) problems.push(`${where}: APPROVALS has an unexpected key`);
    if (a.entrypoint !== "ProviderApi") problems.push(`${where}: APPROVALS entrypoint must be "ProviderApi"`);
    if (isDev && a.service !== "approvals-dev") problems.push(`${where}: APPROVALS must target approvals-dev`);
    if (!isDev && a.service === "approvals-dev") {
      problems.push(`${where}: APPROVALS targets approvals-dev outside env.dev`);
    } else if (!isDev && a.service !== "approvals") {
      problems.push(`${where}: APPROVALS must target approvals outside env.dev`);
    }
    const props = a.props;
    if (typeof props !== "object" || props === null || Array.isArray(props)) {
      problems.push(`${where}: APPROVALS has no props`);
      continue;
    }
    const p = props as Record<string, unknown>;
    if (typeof p.tenant !== "string" || p.tenant === "") {
      problems.push(`${where}: props.tenant is missing`);
    } else if (isDev && !p.tenant.endsWith("-dev")) {
      problems.push(`${where}: props.tenant must end in -dev`);
    } else if (!isDev && p.tenant.endsWith("-dev")) {
      problems.push(`${where}: props.tenant ends in -dev outside env.dev`);
    }
    const deploymentName = e.vars?.DEPLOYMENT_NAME;
    if (typeof p.deployment !== "string" || p.deployment !== deploymentName) {
      problems.push(`${where}: props.deployment must equal vars.DEPLOYMENT_NAME`);
    }
    if (p.provider !== opts.provider) problems.push(`${where}: props.provider must be ${JSON.stringify(opts.provider)}`);
    if (p.contract !== APPROVAL_CONTRACT) problems.push(`${where}: props.contract must be ${APPROVAL_CONTRACT}`);
  }
  return problems;
}

const SERVICE_BINDING_KEYS: ReadonlySet<string> = new Set(["binding", "service", "entrypoint", "props"]);

/** A service entry with a key beyond `binding`, `service`, `entrypoint` and
 *  `props` (e.g. `environment`, `remote`), which could point the binding
 *  somewhere the checks above do not see. */
function hasUnexpectedKey(s: Record<string, unknown>): boolean {
  return Object.keys(s).some((k) => !SERVICE_BINDING_KEYS.has(k));
}

function envsOf(cfg: WranglerEnvLike & { env?: Record<string, WranglerEnvLike> }): Array<[string, WranglerEnvLike]> {
  return [
    ["top level", cfg],
    ...Object.entries(cfg.env ?? {}).map(([n, e]): [string, WranglerEnvLike] => [`env.${n}`, e ?? {}]),
  ];
}

function servicesOf(e: WranglerEnvLike): Array<Record<string, unknown>> {
  return Array.isArray(e.services) ? (e.services as Array<Record<string, unknown>>) : [];
}

/** The VAULT service binding in a parsed `wrangler.jsonc` (browser provider
 *  plan §2.2), per environment: no VAULT without APPROVALS (the same message
 *  `approvalsBindingProblems` reports); at most one VAULT binding;
 *  `entrypoint: "ConsumerApi"`; in `env.dev` it targets `vault-dev` with a
 *  `-dev` tenant, everywhere else exactly `vault` with a tenant not ending
 *  in `-dev`; `props.deployment` equals that environment's
 *  `vars.DEPLOYMENT_NAME`; `props.provider` is the app's provider;
 *  `props.contract === VAULT_CONTRACT`; and `props.tenant` equals the
 *  APPROVALS binding's tenant in the same environment (when there is exactly
 *  one); no key besides `binding`, `service`, `entrypoint` and `props`; and
 *  `services`, when present, is an array. Vacuous for a config without
 *  VAULT. Messages never quote a tenant slug, a key or a value. */
export function vaultBindingProblems(
  cfg: WranglerEnvLike & { env?: Record<string, WranglerEnvLike> },
  opts: { provider: string },
): string[] {
  const problems: string[] = [];
  for (const [where, e] of envsOf(cfg)) {
    if (e.services !== undefined && !Array.isArray(e.services)) problems.push(`${where}: services must be an array`);
    const services = servicesOf(e);
    const vault = services.filter((s) => s?.binding === "VAULT");
    if (vault.length === 0) continue;
    const approvals = services.filter((s) => s?.binding === "APPROVALS");
    if (approvals.length === 0) problems.push(`${where}: VAULT without APPROVALS`);
    if (vault.length > 1) {
      problems.push(`${where}: more than one VAULT binding`);
      continue;
    }
    const v = vault[0]!;
    const isDev = where === "env.dev";
    if (hasUnexpectedKey(v)) problems.push(`${where}: VAULT has an unexpected key`);
    if (v.entrypoint !== "ConsumerApi") problems.push(`${where}: VAULT entrypoint must be "ConsumerApi"`);
    if (isDev && v.service !== "vault-dev") problems.push(`${where}: VAULT must target vault-dev`);
    if (!isDev && v.service === "vault-dev") {
      problems.push(`${where}: VAULT targets vault-dev outside env.dev`);
    } else if (!isDev && v.service !== "vault") {
      problems.push(`${where}: VAULT must target vault outside env.dev`);
    }
    const props = v.props;
    if (typeof props !== "object" || props === null || Array.isArray(props)) {
      problems.push(`${where}: VAULT has no props`);
      continue;
    }
    const p = props as Record<string, unknown>;
    if (typeof p.tenant !== "string" || p.tenant === "") {
      problems.push(`${where}: VAULT props.tenant is missing`);
    } else {
      if (isDev && !p.tenant.endsWith("-dev")) {
        problems.push(`${where}: VAULT props.tenant must end in -dev`);
      } else if (!isDev && p.tenant.endsWith("-dev")) {
        problems.push(`${where}: VAULT props.tenant ends in -dev outside env.dev`);
      }
      const a = approvals.length === 1 ? approvals[0]!.props : undefined;
      const approvalsTenant = typeof a === "object" && a !== null ? (a as Record<string, unknown>).tenant : undefined;
      // A duplicate APPROVALS binding is `approvalsBindingProblems`'s to report.
      if (approvals.length === 1 && approvalsTenant !== p.tenant) {
        problems.push(`${where}: VAULT props.tenant must equal the APPROVALS props.tenant`);
      }
    }
    if (typeof p.deployment !== "string" || p.deployment !== e.vars?.DEPLOYMENT_NAME) {
      problems.push(`${where}: VAULT props.deployment must equal vars.DEPLOYMENT_NAME`);
    }
    if (p.provider !== opts.provider) problems.push(`${where}: VAULT props.provider must be ${JSON.stringify(opts.provider)}`);
    if (p.contract !== VAULT_CONTRACT) problems.push(`${where}: VAULT props.contract must be ${VAULT_CONTRACT}`);
  }
  return problems;
}

/** The binding battery for an app's `wrangler.jsonc`: `approvalsBindingProblems`
 *  and `vaultBindingProblems` together, each message once. Vacuous for a
 *  config with neither binding. */
export function serviceBindingProblems(
  cfg: WranglerEnvLike & { env?: Record<string, WranglerEnvLike> },
  opts: { provider: string },
): string[] {
  return [...new Set([...approvalsBindingProblems(cfg, opts), ...vaultBindingProblems(cfg, opts)])];
}

/** Run the standard battery of surface-review invariants for an ApiProvider.
 *  Wraps describe/it from vitest; intended to be called from a *.test.ts file. */
export function providerSurfaceReviewTests<P extends Record<string, unknown>>(
  provider: ApiProvider<P>,
): void {
  describe(`${provider.name} surface-review battery`, () => {
    const idToMethod = collectOperationIdToMethod(provider.spec as unknown as SpecLike);

    it("every surface-review key matches a real spec operationId", () => {
      const missing = Object.keys(provider.surfaceReview).filter((k) => !idToMethod.has(k));
      expect(missing).toEqual([]);
    });

    it("every Tier-3 (deny) entry has a reasoning field", () => {
      const denyMissingReasoning = Object.entries(provider.surfaceReview)
        .filter(([, e]) => e.decision === "deny" && (e.reasoning === undefined || e.reasoning === ""))
        .map(([id]) => id);
      expect(denyMissingReasoning).toEqual([]);
    });

    it("every entry with an inspect hook is on a body-bearing method (POST/PUT/PATCH)", () => {
      const inspectorOnNonBody = Object.entries(provider.surfaceReview)
        .filter(([id, e]) => e.inspect !== undefined && !HTTP_METHODS_WITH_BODY.has(idToMethod.get(id) ?? ""))
        .map(([id]) => `${id} (method=${idToMethod.get(id) ?? "unknown"})`);
      expect(inspectorOnNonBody).toEqual([]);
    });

    it("every entry with inspectUpstream also has inspect and is on a body-bearing method", () => {
      expect(inspectUpstreamProblems(provider)).toEqual([]);
    });

    it("every entry with displayUpstream can reach an approval (not deny; allow only with inspect)", () => {
      expect(displayUpstreamProblems(provider)).toEqual([]);
    });

    it("every entry with afterApprovedWrite can reach an approval (not deny; allow only with inspect)", () => {
      expect(afterApprovedWriteProblems(provider)).toEqual([]);
    });

    it("every elicit entry renders a dialog headline (per-op, per-category, or walker)", () => {
      // D-1: the walker may return no facts (the scaffold still shows the
      // request line); every dialog needs a headline naming the action.
      const failures: string[] = [];
      for (const [opId, entry] of Object.entries(provider.surfaceReview)) {
        if (entry.decision !== "elicit") continue;
        const renderer = resolveRenderer(entry, entry.category, provider.elicitRenderers);
        if (renderer) continue;
        const out = genericWalker({
          spec: provider.spec,
          operationId: opId,
          body: undefined,                                    // schema-only check
        });
        if (typeof out.headline !== "string" || out.headline === "") {
          failures.push(opId);
        }
      }
      expect(failures).toEqual([]);
    });

    it("every renderer returns a headline and primitive-only facts", () => {
      const failures: string[] = [];
      for (const [opId, entry] of Object.entries(provider.surfaceReview)) {
        if (entry.decision !== "elicit") continue;
        const renderer = resolveRenderer(entry, entry.category, provider.elicitRenderers);
        if (!renderer) continue;
        try {
          const out = renderer({
            operationId: opId,
            method: idToMethod.get(opId) ?? "POST",
            path: "/",
            pathParams: {},
            body: undefined,
          });
          if (typeof out.headline !== "string" || out.headline === "") failures.push(`${opId}: empty headline`);
          // Facts are shown, never asked: each must be a primitive.
          for (const [k, v] of Object.entries(out.facts)) {
            if (typeof v !== "string" && typeof v !== "number" && typeof v !== "boolean") {
              failures.push(`${opId}: fact ${k} is not a primitive`);
            }
          }
        } catch (e) {
          failures.push(`${opId}: ${(e as Error).message}`);
        }
      }
      expect(failures).toEqual([]);
    });

    it("every approval is well formed, and every operation that can reach approval has an action and display Papers Please accepts", async () => {
      // Plan Card 7: grant "once" only, tier 3 refused (Q12), minTier <= tier,
      // target reads path params only, and no gated operation falls back to
      // "Requires approval: <operationId>".
      expect(await approvalProblems(provider)).toEqual([]);
    });

    it("every inspector that emits decision='elicit' also emits a category", () => {
      // Run each inspector against an empty body to surface any "elicit without
      // category" branch. Inspectors should default to deny on missing fields, so
      // this is a smoke not an exhaustive proof. Inspectors must explicitly set
      // category whenever they emit elicit.
      const failures: string[] = [];
      for (const [opId, entry] of Object.entries(provider.surfaceReview)) {
        if (!entry.inspect) continue;
        for (const probe of [{}, { criteria: {}, action: { removeLabelIds: ["INBOX"] } }]) {
          const result = entry.inspect({ body: probe });
          if (result.decision === "elicit" && !result.category) {
            failures.push(`${opId} (probe ${JSON.stringify(probe)})`);
          }
        }
      }
      expect(failures).toEqual([]);
    });
  });
}

/** Run the shared description-budget + docs-completeness battery for an
 *  ApiProvider (description-budget-docs-surface, spec D3/D7). Wraps
 *  describe/it from vitest; intended to be called from a *.test.ts file.
 *
 *  `opts.stagingEnabled` must match how the real worker configures this
 *  provider (gmail/xero: true, optical: false) — several assertions below
 *  are conditioned on it, mirroring the docs builder's own conditions.
 *
 *  `opts.expectsCrlfJoin` and `opts.expectCompactHint` turn two previously
 *  best-effort checks into hard requirements for providers that must carry
 *  them (gmail's attachmentHint for the former; every real provider once
 *  Task 7's compactHint lands, for the latter) — see review findings F1/F4
 *  on the description-budget-docs-surface plan. */
export function providerDescriptionBudgetTests<P extends Record<string, unknown>>(
  provider: ApiProvider<P>,
  opts: { stagingEnabled: boolean; expectsCrlfJoin?: boolean; expectCompactHint?: boolean },
): void {
  describe(`${provider.name} description-budget battery`, () => {
    const annotatedSpec = annotateSpecWithSurfaceReview(
      provider.spec as unknown as AnnotatableSpec,
      provider.surfaceReview,
    );
    const docs = buildProviderDocs(provider, opts.stagingEnabled, annotatedSpec);
    // Same pairing init() uses: the advertised section list comes from the
    // docs builder's actual output, never a re-derivation.
    const compactExecute = buildCompactExecuteDescription(
      provider,
      opts.stagingEnabled,
      Object.keys(docs.sections),
    );

    it("compact execute description fits the 1,800-char client truncation budget", () => {
      expect(compactExecute.length).toBeLessThanOrEqual(1800);
    });

    // With the APPROVALS binding (Papers Please) the docs gain an `approvals`
    // section and the compact text its pointer; the budget holds both ways.
    const approvalsDocs = buildProviderDocs(
      provider,
      opts.stagingEnabled,
      annotateSpecWithSurfaceReview(provider.spec as unknown as AnnotatableSpec, provider.surfaceReview, {
        approvalsEnabled: true,
      }),
      true,
    );
    const compactExecuteWithApprovals = buildCompactExecuteDescription(
      provider,
      opts.stagingEnabled,
      Object.keys(approvalsDocs.sections),
      true,
    );

    it("compact execute description fits the 1,800-char budget with the approvals binding too", () => {
      expect(compactExecuteWithApprovals.length).toBeLessThanOrEqual(1800);
      expect(compactExecuteWithApprovals).toContain("approval_pending");
    });

    it("with the approvals binding, the advertised docs section list matches docs.sections and includes approvals", () => {
      const match = compactExecuteWithApprovals.trimEnd().match(/Sections: ([^\n]+)\.$/);
      expect(match).not.toBeNull();
      const advertised = new Set(match![1]!.split(", ").map((s) => s.trim()));
      expect(advertised).toEqual(new Set(Object.keys(approvalsDocs.sections)));
      expect(advertised.has("approvals")).toBe(true);
    });

    it("compact execute description does not carry the evicted OpenApiSpec type dump", () => {
      expect(compactExecute).not.toContain("interface OpenApiSpec");
    });

    it("COMPACT_SEARCH_DESCRIPTION fits both the hard cap and its tighter target", () => {
      expect(COMPACT_SEARCH_DESCRIPTION.length).toBeLessThanOrEqual(1800);
      expect(COMPACT_SEARCH_DESCRIPTION.length).toBeLessThanOrEqual(900);
    });

    it("DOCS_TOOL_DESCRIPTION (the docs tool's own one-liner) fits its budget", () => {
      expect(DOCS_TOOL_DESCRIPTION.length).toBeLessThanOrEqual(300);
    });

    it("compactHint, when set, fits its 200-char slot and reaches the compact execute description verbatim", () => {
      // Absence is tolerated by default (not asserted required) — a provider
      // may not have landed a compactHint yet; this battery must not block
      // that unless the caller opts into requiring one (expectCompactHint).
      if (opts.expectCompactHint) {
        expect(provider.compactHint).toBeDefined();
      }
      if (provider.compactHint !== undefined) {
        expect(provider.compactHint.length).toBeLessThanOrEqual(200);
        expect(compactExecute).toContain(provider.compactHint);
      }
    });

    if (opts.stagingEnabled) {
      it("compact register_file_handle description fits both the hard cap and its tighter target", () => {
        const compactRegister = buildCompactRegisterFileHandleDescription();
        expect(compactRegister.length).toBeLessThanOrEqual(1800);
        expect(compactRegister.length).toBeLessThanOrEqual(900);
      });
    }

    it("docs.full carries the complete response-envelope shape", () => {
      // Distinctive substrings pinned against the real ENVELOPE_BLOCK text
      // (descriptions/fragments.ts) — bare words like "success" would also
      // match unrelated prose and wouldn't catch a shape regression.
      expect(docs.full).toContain("success: boolean");
      expect(docs.full).toContain("status: number");
      expect(docs.full).toContain("result: unknown");
      expect(docs.full).toContain("errors: { code: number, message: string }[]");
    });

    it("docs.full carries every RequestOptions field, base and scaffold extensions alike", () => {
      // Base fields (codemode's own).
      expect(docs.full).toContain('method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";');
      expect(docs.full).toContain("path: string;");
      expect(docs.full).toContain("query?: Record<string, string | number | boolean | undefined>;");
      expect(docs.full).toContain("body?: unknown;");
      expect(docs.full).toContain("contentType?: string;");
      expect(docs.full).toContain("rawBody?: boolean;");
      // Scaffold extensions — the ones codemode's own (incomplete) type dump
      // omits; a partial listing here would read as closed and mislead.
      expect(docs.full).toContain("headers?: Record<string, string>;");
      expect(docs.full).toContain("bodyBase64?: string;");
      expect(docs.full).toContain("multipart?: Array<{ name: string;");
      expect(docs.full).toContain('returnAs?: "stage";');
      // Staged transfer v2 (issue #59): the host-assembled body channels.
      expect(docs.full).toContain("composed?: { segments: Array<");
      expect(docs.full).toContain("staged?: { file_handle: string; token: string }");
    });

    it("docs.full states the ACCESS availability convention", () => {
      expect(docs.full).toContain("ACCESS: ");
    });

    if (opts.stagingEnabled) {
      it("docs.full names every staging mode an agent needs (upload + all three return modes)", () => {
        expect(docs.full).toContain("register_file_handle");
        expect(docs.full).toContain("stageFromUpstreamJson");
        expect(docs.full).toContain('returnAs: "stage"');
        expect(docs.full).toContain("putFile");
        // Sending a staged file goes by reference through `composed` (issue #59).
        expect(docs.full).toContain("composed: { segments: [");
      });
    }

    // F2: the provider-owned hints are the whole reason the docs plumbing
    // exists (Task 7 moved everything a provider says onto them) — pin that
    // each one actually reaches docs.full verbatim, not just that the
    // generic scaffold text is there.
    it("docs.full carries the provider's executeHint verbatim, when set", () => {
      if (provider.executeHint) {
        expect(docs.full).toContain(provider.executeHint);
      }
    });

    if (opts.stagingEnabled) {
      it("docs.full carries the provider's attachmentHint verbatim, when set", () => {
        if (provider.attachmentHint) {
          expect(docs.full).toContain(provider.attachmentHint);
        }
      });

      it("docs.full carries the provider's downloadHint verbatim, when set", () => {
        if (provider.downloadHint) {
          expect(docs.full).toContain(provider.downloadHint);
        }
      });
    }

    // F3: compact.ts's applicableDocSections() and docs.ts's own section
    // inclusion conditions are two parallel switches over the same provider
    // state — nothing forces them to agree. Pin that the section list the
    // compact execute description ADVERTISES is exactly the set of sections
    // the docs tool actually HAS, so a caller who reads the pointer never
    // finds a promised section missing (or an unadvertised one hiding).
    it("compact execute's advertised docs section list matches docs.sections exactly", () => {
      // Parsed against compact.ts's docSectionsList(), whose output always
      // ends with the line `## Full docs: call \`docs\`. Sections: <a>, <b>, ....`
      // (see descriptions/compact.ts) — if that format changes, this parse
      // failing loudly is the point, not a false negative to work around.
      const match = compactExecute.trimEnd().match(/Sections: ([^\n]+)\.$/);
      if (!match) {
        throw new Error(
          "compact execute description's trailing 'Sections: ...' line not found — " +
            "has compact.ts's docSectionsList() format changed?",
        );
      }
      const advertised = new Set(match[1]!.split(", ").map((s) => s.trim()));
      expect(advertised).toEqual(new Set(Object.keys(docs.sections)));
    });

    // Spec D7 (whitespace-is-content): a claude.ai capture showed newline
    // collapse turning `.join("\r\n")` into `.join(" ")` in RFC 822 material.
    // `crlfJoin` is a 13-character literal — `.`, `join(`, a quote, the two
    // TWO-CHARACTER escapes `\r` and `\n` (backslash + letter, not an actual
    // CR/LF), a closing quote, and `)`.
    const crlfJoin = '.join("\\r\\n")';
    if (opts.expectsCrlfJoin) {
      // F1: this used to be conditioned on the provider ALREADY having the
      // literal, which made the check evaporate silently if the hint's
      // wording ever changed. Require it outright for providers the caller
      // says must carry it (currently gmail).
      it("provider's attachmentHint contains the literal CRLF .join() (spec D7), preserved verbatim in docs.full", () => {
        expect(provider.attachmentHint ?? "").toContain(crlfJoin);
        // docs.full carries attachmentHint only when staging is enabled
        // (docs.ts's attachments condition) — asserting it there for a
        // non-staging provider would fail on a correctly configured server.
        if (opts.stagingEnabled) {
          expect(docs.full).toContain(crlfJoin);
        }
      });
    } else if (opts.stagingEnabled && provider.attachmentHint?.includes(crlfJoin)) {
      // Not required for this provider, but if it's there anyway (and staging
      // routes it into docs), the docs builder must still not mangle it.
      it("docs.full preserves the attachmentHint's literal CRLF .join() verbatim (spec D7)", () => {
        expect(docs.full).toContain(crlfJoin);
      });
    }
  });
}
