// `agents` and `@cloudflare/codemode` are pinned to exact versions in
// package.json — bumps can change McpAgent lifecycle behaviour and the
// codemode executor/openApiMcpServer contracts that the request-handler
// interception chain relies on. When upgrading:
//   1. bump the pin in every manifest that declares it
//   2. run `pnpm install`
//   3. inspect node_modules/@cloudflare/codemode/dist/*.d.ts to confirm
//      openApiMcpServer({spec,executor,description,request}), the request
//      callback's (options, context) shape, and the executor injection
//      contract still hold
//   4. run the full test suite — focus on request-handler.test.ts and the
//      mcp-agent-factory tests
//   5. manual smoke: /authorize → tool call → audit emission, plus the
//      elicit accept/decline/cancel/timeout matrix on Claude Code and MCP
//      Inspector (the only clients that support elicitation), and confirm
//      the regression repro at scripts/repros/elicit-als-context/ still
//      asserts the fixed behavior.

/* AGENTS-INTERNALS-COUPLINGS — none remain as of agents@0.17.1 / codemode@0.4.2.
 *
 * History (all three couplings now resolved upstream):
 *  1. transport.send monkey-patch (cc-elicit no-channel silent drop) —
 *     removed when its fix landed in agents 0.12.4 (PR #1514).
 *  2. agentContext.run re-entry across Worker-Loader child→host RPC —
 *     removed here; fixed upstream by agents#1734 (transport retains its
 *     owning McpAgent, so server-initiated elicit works without ALS re-entry).
 *  3. Server._jsonSchemaValidator swap (codemode forwarding gap) — removed
 *     here; codemode 0.3.8 defaults openApiMcpServer to the MCP SDK's
 *     Workers-safe validator (agents#1555 / codemode#1491).
 *
 * The MCP request id is now threaded into elicitInput as relatedRequestId via
 * codemode's (options, context) request callback (codemode#1793, agents#1510).
 */

import { McpAgent } from "agents/mcp";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { DynamicWorkerExecutor, normalizeCode } from "@cloudflare/codemode";
import { openApiMcpServer } from "@cloudflare/codemode/mcp";
import { z } from "zod";
import type { ApiProvider, TransportContext, TransportRun, UpstreamTransport } from "./api-provider";
import { annotateSpecWithSurfaceReview } from "./annotate-spec";
import { buildProviderDocs, type DocSection } from "./descriptions/docs";
import {
  buildCompactExecuteDescription,
  COMPACT_SEARCH_DESCRIPTION,
  DOCS_TOOL_DESCRIPTION,
} from "./descriptions/compact";
// Moved to descriptions/compact.ts (review: keeps the battery's import free of
// this module's cloudflare:workers chain); re-exported for compatibility.
export { DOCS_TOOL_DESCRIPTION } from "./descriptions/compact";
import {
  ACCESS_CONVENTION_BLOCK,
  BODY_MODES_BLOCK,
  ENVELOPE_BLOCK,
  RATE_LIMIT_BLOCK,
  STAGING_BLOCK,
  buildSearchStrategyBlock,
} from "./descriptions/fragments";

// Re-exported from ./descriptions/fragments (moved there in Task 1 of the
// description-budget plan) so existing import sites and tests keep working.
export { RESPONSE_CHAR_CAP, buildSearchStrategyBlock } from "./descriptions/fragments";
import { resolveEndpoints } from "./config";
import {
  APPROVAL_REFUSAL_MESSAGES,
  handleUpstreamRequest,
  type HandleArgs,
  type UpstreamCtx,
} from "./request-handler";
import { APPROVAL_RUN_STOPPED_CODE } from "./run-guard";
import { ToolError } from "./elicit";
import {
  DEFAULT_EXECUTE_MAX_APPROVAL_REQUESTS,
  DEFAULT_EXECUTE_MAX_DENIED_CALLS,
  readExecutionLimits,
  type ExecutionLimits,
} from "./execution-limits";
import {
  ApprovalUnavailable,
  approvalGate,
  sessionRefOf,
  type ApprovalGate,
  type CallerClaim,
  type ProviderApi,
} from "./approval";
import {
  ApprovalMemory,
  AWAIT_APPROVAL_DESCRIPTION,
  AWAIT_APPROVAL_TOOL_NAME,
  awaitApprovalInputShape,
  createAwaitApproval,
} from "./approval/await-approval";
import { createAuditSink, type AuditSink } from "./audit";
import { REDACTED, scrubDeep, scrubber } from "./secrets/scrub";
import type { Caller, ConsumerApi } from "@papers-please/contract";
import { principalOf } from "./principal";
import { SANDBOX_CONSOLE_PRELUDE } from "./sandbox-console";
import type { TokenBrokerStub } from "./token-broker";
import { createGetFileCapability } from "./staging/getfile-capability";
import { createPutFileCapability, type PutFileCapabilityDeps } from "./staging/putfile-capability";
import { createStagedFileOpener, type OpenStagedResult, type StagedRef } from "./staging/staged-file";
import type { RunContext } from "./staging/gate-dep";
import {
  DEFAULT_MAX_CONCURRENT_TRANSFERS,
  type StagingConfig,
} from "./staging/types";
import { TransferGate } from "./compose/gate";
import {
  createStageFromUpstreamJsonCapability,
  type StageRequestOpts,
  type UpstreamRequestResult,
} from "./staging/stage-from-upstream-json";

export interface ProviderEnv extends Record<string, unknown> {
  LOADER: WorkerLoader;
  OAUTH_KV: KVNamespace;
  TOKEN_BROKER: DurableObjectNamespace;
  DEPLOYMENT_NAME: string;
  /** wrangler.jsonc `vars.ALLOW_PII_IN_LOGS` — `"true"` opts back in to
   *  raw PII in audit lines and DEBUG-ELICIT output. Default redacts. */
  ALLOW_PII_IN_LOGS?: string;
  /** wrangler.jsonc `vars.DEBUG_ELICIT` — `"true"` enables the
   *  DEBUG-ELICIT log sites (Step 3 / M2). Default disabled. */
  DEBUG_ELICIT?: string;
  // Staging (optional — apps without these bindings simply won't expose the tool):
  STAGING_R2?: R2Bucket;
  STAGING_D1?: D1Database;
  STAGING_UPLOAD_TTL_SECONDS?: string;
  STAGING_FETCH_TTL_SECONDS?: string;
  STAGING_MAX_BYTES?: string;
  STAGING_UPLOAD_ORIGIN?: string;     // e.g., "https://xero.example.com"; required when staging is enabled
  // Host-side sandbox limits (F-12) — see execution-limits.ts. Optional
  // positive integers; unset uses the defaults (75 000 ms / 1 000 calls).
  EXECUTE_HOST_TIMEOUT_MS?: string;
  EXECUTE_MAX_UPSTREAM_CALLS?: string;
  // Refused calls per execute run before the rest are refused unseen (B-2);
  // unset uses the default (32).
  EXECUTE_MAX_DENIED_CALLS?: string;
  // Approvals one execute run may create (Papers Please, plan Behaviour 13);
  // unset uses the default (1).
  EXECUTE_MAX_APPROVAL_REQUESTS?: string;
  /** Papers Please `ProviderApi` service binding (integration design §2.2).
   *  Its presence is the only switch (plan Behaviour 1): absent, every
   *  surface and behaviour is today's, byte for byte. */
  APPROVALS?: ProviderApi;
  /** Papers Please `ConsumerApi` (vault) service binding (browser provider
   *  plan §2.2). Read only by a provider's transport (`vaultClient`); the
   *  factory itself never touches it. */
  VAULT?: ConsumerApi;
}

/**
 * LEGACY — no longer feeds any client-visible description: init() passes no
 * `description` to openApiMcpServer and replaces the search/execute text with
 * the compact builders; the full content now ships via buildProviderDocs
 * (descriptions/docs.ts). Kept for reference and pre-existing tests only;
 * candidate for deletion once its remaining test consumers are repointed.
 *
 * Historically built the `description` argument this factory passed to
 * `openApiMcpServer`. Pure: depends only on `provider.executeHint`,
 * `provider.attachmentHint`, `provider.downloadHint`, and the boolean
 * `stagingEnabled`.
 *
 * Assembled order (issue #41). Rationale, stated honestly: buildSearchStrategyBlock
 * is a FIXED-size block (~1KB — two interpolated integers, not the operation
 * list itself) despite the "measured from this spec" framing below, so moving
 * STAGING_BLOCK ahead of it only buys about that much. The real fix for #41 was
 * splitting Gmail's download guidance out of the provider-owned attachmentHint
 * (previously spliced dead last) into `downloadHint`, spliced right after
 * STAGING_BLOCK: on the Gmail provider this moves that guidance from ~11.9KB
 * deep in the assembled description to ~5.3KB deep — the actual distance a
 * truncating client saves. Exact offsets vary per provider/spec; these are
 * measured Gmail numbers, not a general bound.
 *   1. ENVELOPE_BLOCK             [always]
 *   2. RATE_LIMIT_BLOCK           [only if provider.readRateLimit is set]
 *   3. STAGING_BLOCK              [only if stagingEnabled]
 *   4. downloadHint, verbatim     [only if stagingEnabled + downloadHint set — sits next to Mode A/B]
 *   5. search-strategy block      [always — sizes measured from this spec]
 *   6. ACCESS_CONVENTION_BLOCK    [always — every spec is annotated]
 *   7. executeHint                [provider-owned]
 *   8. BODY_MODES_BLOCK           [always]
 *   9. attachmentHint, wrapped    [only if stagingEnabled + attachmentHint set — upload snippet]
 */
export function buildExecuteAddendum(
  provider: Pick<
    ApiProvider,
    "executeHint" | "attachmentHint" | "downloadHint" | "readRateLimit" | "spec" | "surfaceReview"
  >,
  stagingEnabled: boolean,
  annotatedSpec?: unknown,
): string {
  // Prefer the already-annotated spec from init(); fall back to annotating
  // here so the stated sizes always describe what the client will actually see.
  const measured =
    annotatedSpec ??
    (provider.spec
      ? annotateSpecWithSurfaceReview(
          provider.spec as unknown as Record<string, unknown>,
          provider.surfaceReview ?? {},
        )
      : undefined);
  return (
    "\n" + ENVELOPE_BLOCK +
    (provider.readRateLimit ? RATE_LIMIT_BLOCK : "") +
    (stagingEnabled ? STAGING_BLOCK : "") +
    (stagingEnabled && provider.downloadHint ? "\n" + provider.downloadHint + "\n" : "") +
    (measured ? buildSearchStrategyBlock(measured) : "") +
    ACCESS_CONVENTION_BLOCK +
    (provider.executeHint ? "\n" + provider.executeHint + "\n" : "") +
    BODY_MODES_BLOCK +
    (stagingEnabled && provider.attachmentHint
      ? "## Upstream-specific attachment snippet for this server\n\n" + provider.attachmentHint + "\n"
      : "")
  );
}

/**
 * Builds the `{ name: "__stagingHost", fns }` capability object handed to
 * codemode's executor. Pure positional-arg dispatch glue, extracted out of
 * `createProviderMcpAgent`'s `init()` so it is unit-testable without a live
 * `WorkerLoader` — `init()` constructs the three capability closures (which DO
 * need real D1/R2 bindings) and passes them in here.
 *
 * codemode 0.4.x dispatches every tool call positionally, so:
 *   __stagingHost.getFile(handle, token)
 *   __stagingHost.putFile(bytesBase64, contentType, filename)
 *   __stagingHost.stageFromUpstreamJson(opts, dataField, encoding?, filename?, contentType?)
 *   __stagingHost.stageFromAttachment(...)  — same signature, alias (issue #41: agents
 *     grep for task-shaped names and miss the mechanism-shaped original)
 * arrive as positional args without any per-provider flag.
 */
export function buildStagingHostFns(caps: {
  getFile: ReturnType<typeof createGetFileCapability>;
  putFile: ReturnType<typeof createPutFileCapability>;
  stageFromUpstreamJson: (
    requestOpts: StageRequestOpts,
    dataField: string,
    dataEncoding?: "base64url" | "base64",
    filenameOverride?: string | null,
    contentTypeOverride?: string | null,
  ) => Promise<unknown>;
}): { name: "__stagingHost"; fns: Record<string, (...args: unknown[]) => Promise<unknown>> } {
  const stageFromUpstreamJsonFn = (...args: unknown[]) =>
    caps.stageFromUpstreamJson(
      args[0] as StageRequestOpts,
      args[1] as string,
      (args[2] as "base64url" | "base64" | undefined) ?? "base64url",
      (args[3] as string | null | undefined) ?? null,
      (args[4] as string | null | undefined) ?? null,
    );
  return {
    name: "__stagingHost",
    fns: {
      getFile: (...args: unknown[]) => caps.getFile(args[0] as string, args[1] as string),
      putFile: (...args: unknown[]) =>
        caps.putFile(
          args[0] as string,
          args[1] as string,
          (args[2] as string | null | undefined) ?? null,
        ),
      stageFromUpstreamJson: stageFromUpstreamJsonFn,
      stageFromAttachment: stageFromUpstreamJsonFn,
    },
  };
}

/**
 * The unique seam in codemode 0.4.2's generated sandbox code, right at the
 * close of its `const codemode = { spec, request? }` object literal. Every
 * fixed template line before it, and the LLM's own code after it (embedded
 * inside the `__truncateResponse(await (…)())` call), so the FIRST occurrence
 * is always the generated one. Pinned against the installed bundle by
 * __tests__/codemode-cap-drift.test.ts.
 */
export const CODEMODE_SANDBOX_ANCHOR = "\n};\nreturn __truncateResponse(";

/**
 * Best-effort `codemode.docs()` alias (spec D6). The sandbox's `codemode` is
 * a `const` local of the generated arrow body, shadowing anything the
 * executor could provide — so the only way to put `docs` ON that object is a
 * string patch at the anchor above, turning
 *   `const codemode = { spec, request };`
 * into
 *   `const codemode = { spec, request, docs: … };`
 * On no match (codemode upgrade moved the seam) the code is forwarded
 * unpatched and `__docsHost.docs()` — the canonical, patch-free path —
 * still works.
 */
export function patchCodemodeDocsAlias(code: string): string {
  const idx = code.indexOf(CODEMODE_SANDBOX_ANCHOR);
  if (idx === -1) return code;
  return (
    code.slice(0, idx) +
    ",\n  docs: async (section) => await __docsHost.docs(section)" +
    code.slice(idx)
  );
}

/**
 * Builds the `{ name: "__docsHost", fns }` capability handed to codemode's
 * executor — positional-dispatch glue in the same shape as
 * buildStagingHostFns, and the guaranteed sandbox path to the docs text
 * (`codemode.docs` above is the best-effort sugar over it).
 */
export function buildDocsHostFns(
  docs: (section?: DocSection) => string,
): {
  name: "__docsHost";
  fns: Record<string, (...args: unknown[]) => Promise<unknown>>;
  prelude: string;
} {
  return {
    name: "__docsHost",
    // C-2: every sandbox run (search included) gets __docsHost, so its
    // prelude is where the console methods codemode does not capture are
    // rebound to its capturing console.log (see sandbox-console.ts).
    prelude: SANDBOX_CONSOLE_PRELUDE,
    fns: {
      // args[0] == null also catches the JSON-marshalled `undefined` from a
      // no-arg `codemode.docs()` — the sandbox RPC serialises it to `null`.
      docs: async (...args: unknown[]) =>
        docs(args[0] == null ? undefined : (args[0] as DocSection)),
    },
  };
}

type HostFns = Record<string, (...args: unknown[]) => Promise<unknown>>;
/** A `{ name, fns }` capability as codemode's executor takes it (its
 *  `ResolvedProvider`, minus the optional fields this module never sets —
 *  they are preserved by the spread in createGuardedExecutor regardless).
 *  `prelude` is emitted by codemode after its console overrides and before
 *  the LLM code (C-2: __docsHost carries SANDBOX_CONSOLE_PRELUDE). */
export type HostProvider = { name: string; fns: HostFns; prelude?: string };
export interface SandboxExecuteResult {
  result: unknown;
  error?: string;
  logs?: string[];
}
/** The slice of codemode's `Executor` contract the guard wraps. */
export interface SandboxExecutor {
  execute(code: string, providersOrFns: HostProvider[] | HostFns): Promise<SandboxExecuteResult>;
}

/** The provider name openApiMcpServer gives the `execute` tool's request
 *  channel. Its presence is what distinguishes an `execute` run from a
 *  `search` run (which codemode hands an empty array). */
const OPENAPI_HOST = "__openapiHost";
/** `__stagingHost` fns that count against the per-execution budget: the two
 *  that reach the upstream (via handleUpstreamRequest), and getFile/putFile,
 *  which move file-sized data through the host (E-1, 2026-11 review). */
export const STAGING_BUDGETED_FNS = [
  "getFile",
  "putFile",
  "stageFromUpstreamJson",
  "stageFromAttachment",
] as const;

/**
 * Wraps codemode's executor with the host-side controls the sandbox cannot
 * opt out of (2026-10-07 security review, F-4 and F-12):
 *
 *   • `__stagingHost` is appended ONLY to `execute` runs — those whose
 *     providers include `__openapiHost`. codemode deliberately withholds the
 *     request channel from `search`; staging's stageFromUpstreamJson drives
 *     the full upstream path (writes included), so handing it to `search`
 *     re-opened what codemode closed (F-4). `__docsHost` is read-only and
 *     goes to both tools.
 *   • Every run gets a fresh upstream budget: `codemode.request` and the four
 *     staging fns (STAGING_BUDGETED_FNS) share `limits.maxUpstreamCalls`; the call
 *     past it throws a ToolError, which the sandbox sees as an ordinary
 *     rejection (F-12).
 *   • Every run also gets a fresh denial budget (B-2, 2026-11 review): after
 *     `limits.maxDeniedCalls` refused calls (a rejection, or a staging
 *     `{ ok: false }` answer) every further call is refused before it reaches
 *     the handler, with one `denial-budget-exceeded` line on `opts.audit`.
 *   • The host stops waiting after `limits.hostTimeoutMs`, resolving with an
 *     `error` (codemode's Executor contract: never reject). codemode's own
 *     timeout races INSIDE the sandbox and LLM code can neuter it. The host
 *     cannot kill the isolate, so once the deadline fires every later
 *     upstream call from that run is refused — a runaway sandbox can burn its
 *     own CPU until the runtime reclaims it, but can no longer reach the API.
 *
 * The code string is alias-patched (patchCodemodeDocsAlias, best-effort,
 * spec D6) on the array form only. The Record form is codemode's legacy
 * convenience API — openApiMcpServer never uses it — and is forwarded
 * unchanged, still under the deadline.
 */
/** The fields sandbox code may set on a `codemode.request` ctx (D11).
 *  Anything else — notably the internal `bypassTruncate` — is dropped before
 *  the handler sees it. */
const SANDBOX_CTX_FIELDS = [
  "method",
  "path",
  "query",
  "body",
  "headers",
  "contentType",
  "rawBody",
  "bodyBase64",
  "multipart",
  "returnAs",
  "composed",
] as const satisfies ReadonlyArray<keyof UpstreamCtx>;

/** Whitelist a sandbox-supplied request ctx: own properties among
 *  SANDBOX_CTX_FIELDS only. A non-object becomes `{}`, which the handler
 *  refuses as malformed. */
export function pickSandboxCtx(ctx: unknown): UpstreamCtx {
  const picked: Record<string, unknown> = {};
  if (ctx !== null && typeof ctx === "object" && !Array.isArray(ctx)) {
    const src = ctx as Record<string, unknown>;
    for (const field of SANDBOX_CTX_FIELDS) {
      if (Object.hasOwn(src, field) && src[field] !== undefined) picked[field] = src[field];
    }
  }
  return picked as unknown as UpstreamCtx;
}

/** Run context attached by createGuardedExecutor to each upstream call's ctx
 *  object. codemode forwards only the first argument of `request`, so the
 *  ctx object itself carries the association (a WeakMap: nothing on the
 *  object the sandbox could forge or read). */
/** The resolved (not thrown) refusal codes that count toward
 *  EXECUTE_MAX_DENIED_CALLS: the run guard's, and every approval refusal
 *  (plan Behaviour 13, decision 16). `approval_pending` is deliberately not
 *  here: a pending result is not a denial. */
const COUNTED_REFUSAL_CODES: ReadonlySet<string> = new Set([
  APPROVAL_RUN_STOPPED_CODE,
  "approval_one_per_run",
  ...Object.keys(APPROVAL_REFUSAL_MESSAGES),
]);

/** True for a refusal envelope the handler resolves with (one of
 *  COUNTED_REFUSAL_CODES). Upstream error codes are numeric, and these
 *  envelopes have `status: 0`, so an upstream body cannot match. */
function isCountedRefusalEnvelope(out: unknown): boolean {
  if (out === null || typeof out !== "object") return false;
  const o = out as { success?: unknown; status?: unknown; errors?: unknown };
  if (o.success !== false || o.status !== 0 || !Array.isArray(o.errors)) return false;
  const first = o.errors[0] as { code?: unknown } | undefined;
  return typeof first?.code === "string" && COUNTED_REFUSAL_CODES.has(first.code);
}

/** Takes one of the run's approval slots: true at most `max` times per run.
 *  Synchronous, so calls launched together (`Promise.all`) cannot each take
 *  one. A malformed counter gives no slot. */
export function takeApprovalSlot(approvals: { max: number; used: number }): boolean {
  if (!Number.isSafeInteger(approvals.max) || approvals.max <= 0) return false;
  if (!Number.isSafeInteger(approvals.used) || approvals.used < 0) return false;
  if (approvals.used >= approvals.max) return false;
  approvals.used++;
  return true;
}

/**
 * The gate as the factory hands it to the request handler: a `require`
 * without a per-run slot function is denied before any RPC (fail closed,
 * secrev-c4 #3). A second layer: the core gate denies too, but only after
 * a failed redeem (secrev-c6 #1). A miswired caller can never turn the
 * per-run cap off, it only denies.
 */
export function requireApprovalSlot(gate: ApprovalGate): ApprovalGate {
  return {
    require(input) {
      if (typeof input.takeSlot !== "function") return Promise.reject(new ApprovalUnavailable());
      return gate.require(input);
    },
    reportOutcome: (a) => gate.reportOutcome(a),
    getApproval: (a) => gate.getApproval(a),
  };
}

const RUN_CONTEXT = new WeakMap<object, RunContext>();

/** The execute run a `codemode.request` ctx came from, if any. */
export function runContextOf(ctx: unknown): RunContext | undefined {
  return ctx !== null && typeof ctx === "object" ? RUN_CONTEXT.get(ctx) : undefined;
}

/** One transfer gate per isolate (D8): the memory budget it protects is the
 *  isolate's, shared by every session DO it hosts. Sized from the first
 *  config seen; deployments set one value per Worker. */
let isolateTransferGate: TransferGate | undefined;
function transferGateFor(config: StagingConfig): TransferGate {
  isolateTransferGate ??= new TransferGate({
    maxConcurrent: config.maxConcurrentTransfers ?? DEFAULT_MAX_CONCURRENT_TRANSFERS,
    maxWaiting: 4,
    perRunInFlight: 1,
    perRunWaiting: 1,
  });
  return isolateTransferGate;
}

/**
 * True when codemode will wrap `code` as one self-contained arrow function
 * rather than splice it in raw (C-2, wave-4 review). codemode's own
 * normalizeCode is the oracle, so the rule is exactly codemode's (same acorn
 * options): its output is a fixpoint iff it parses as a single arrow-function
 * expression statement. Snippets codemode wraps (bare expressions, top-level
 * await/return, function declarations, `export default`, fenced blocks)
 * still pass; text that leaves the wrapper's braces unbalanced does not.
 */
export function isSelfContainedProgram(code: string): boolean {
  if (typeof code !== "string") return false;
  const once = normalizeCode(code);
  if (once === code.trim()) return true;
  return normalizeCode(once) === once;
}

export function createGuardedExecutor(
  base: SandboxExecutor,
  opts: {
    /** A fixed provider, or a factory called once per execute run with that
     *  run's context (so file-sized capabilities hold the per-run gate). */
    stagingProvider: HostProvider | ((run: RunContext) => HostProvider) | null;
    docsProvider: HostProvider;
    limits: ExecutionLimits;
    /** Where the denial budget's summary line goes (B-2). The handler and
     *  the staging capabilities write their own lines; this sink only ever
     *  receives `reason: "denial-budget-exceeded"`, once per run. */
    audit?: AuditSink;
    /** With an upstream transport only: opens one run's scrub scope
     *  (`transport.beginRun`). Its presence turns on the exit scrub of
     *  `scrubbedExecute`; absent, every run is exactly as before. */
    beginRun?: () => TransportRun;
  },
): SandboxExecutor {
  const { stagingProvider, docsProvider, limits, audit } = opts;
  const maxDeniedCalls = limits.maxDeniedCalls ?? DEFAULT_EXECUTE_MAX_DENIED_CALLS;
  const guarded: SandboxExecutor = {
    execute: async (code, providersOrFns) => {
      // C-2 (wave-4 review): refuse code codemode would splice in raw. Its
      // normalizeCode falls back to inserting the source verbatim when acorn
      // cannot parse it; brace-unbalanced code then closes evaluate() and the
      // class and runs at module scope of executor.js — before codemode's
      // console overrides and any prelude. Checked on the exact string
      // base.execute would receive (the alias patch never unbalances it).
      const isExecuteRun =
        !Array.isArray(providersOrFns) || providersOrFns.some((p) => p.name === OPENAPI_HOST);
      if (!isSelfContainedProgram(code)) {
        audit?.({
          method: "RUN",
          path: isExecuteRun ? "execute" : "search",
          decision: "deny",
          category: "malformed",
          reason: "code-not-parseable",
        });
        return { result: undefined, error: "code is not valid JavaScript" };
      }
      const run = { calls: 0, denied: 0, deniedSummarised: false, expired: false };
      // In-flight cap for budgeted calls (B-2, wave-4 review): `run.denied`
      // only grows once a call settles, so calls launched together would all
      // pass the denial check. At most `maxDeniedCalls` budgeted calls run at
      // once; the rest WAIT for a slot (never fail for it) and re-check the
      // budgets once they hold one — so at most 2 × maxDeniedCalls refusals
      // ever reach a handler. Nested budgeted calls do not exist (the
      // staging capability's inner request bypasses the wrapper), so a slot
      // holder never waits on another slot.
      const slots = { inFlight: 0, waiters: [] as Array<() => void> };
      const acquireSlot = async (): Promise<void> => {
        if (slots.inFlight < maxDeniedCalls) {
          slots.inFlight++;
          return;
        }
        // The releaser hands its slot straight to the next waiter.
        await new Promise<void>((resolve) => slots.waiters.push(resolve));
      };
      const releaseSlot = (): void => {
        const next = slots.waiters.shift();
        if (next) next();
        else slots.inFlight--;
      };
      const assertNotExpired = (): void => {
        if (run.expired) {
          throw new ToolError(
            "this execution passed its host-side deadline; further upstream calls are refused",
          );
        }
      };
      // One controller and key per run: the controller aborts every staged
      // transfer in flight when the deadline fires (D3a); the key is the
      // transfer gate's per-run identity (D8).
      const runController = new AbortController();
      const runCtx: RunContext = {
        runKey: {},
        signal: runController.signal,
        approvals: { max: limits.maxApprovalRequests ?? DEFAULT_EXECUTE_MAX_APPROVAL_REQUESTS, used: 0 },
      };
      const wrapUpstream =
        (fn: (...args: unknown[]) => Promise<unknown>, staging: boolean) =>
        async (...args: unknown[]): Promise<unknown> => {
          const first = args[0];
          if (first !== null && typeof first === "object" && !Array.isArray(first)) {
            const tagged = { ...(first as Record<string, unknown>) };
            RUN_CONTEXT.set(tagged, runCtx);
            args[0] = tagged;
          }
          assertNotExpired();
          await acquireSlot();
          try {
            return await callWithinBudgets(fn, staging, args);
          } finally {
            releaseSlot();
          }
        };
      const callWithinBudgets = async (
        fn: (...args: unknown[]) => Promise<unknown>,
        staging: boolean,
        args: unknown[],
      ): Promise<unknown> => {
        // Re-checked: the deadline may have passed while this call waited.
        assertNotExpired();
        // Denial budget (B-2): once the run has had `maxDeniedCalls`
        // refusals, nothing more reaches the handler or the capabilities,
        // so no more deny lines are written; one summary line says why.
        if (run.denied >= maxDeniedCalls) {
          if (!run.deniedSummarised) {
            run.deniedSummarised = true;
            audit?.({
              method: "RUN",
              path: "execute",
              decision: "deny",
              category: "malformed",
              reason: "denial-budget-exceeded",
            });
          }
          throw new ToolError(
            `too many refused requests in this execution: after ${maxDeniedCalls} refused calls every further request is refused`,
          );
        }
        if (++run.calls > limits.maxUpstreamCalls) {
          throw new ToolError(
            `upstream call budget exceeded: at most ${limits.maxUpstreamCalls} upstream requests per execution`,
          );
        }
        let out: unknown;
        try {
          out = await fn(...args);
        } catch (err) {
          run.denied++;
          throw err;
        }
        // The staging capabilities answer a refusal with `{ ok: false }`
        // (and log a deny line) instead of rejecting.
        if (
          staging &&
          out !== null &&
          typeof out === "object" &&
          (out as { ok?: unknown }).ok === false
        ) {
          run.denied++;
        } else if (!staging && isCountedRefusalEnvelope(out)) {
          // A run-guard or approval refusal resolves instead of throwing,
          // and writes a deny line: it counts like any other refusal.
          // `approval_pending` does not (plan Behaviour 13).
          run.denied++;
        }
        return out;
      };
      const wrapNamed = (fns: HostFns, names: readonly string[], staging: boolean): HostFns => {
        const out: HostFns = { ...fns };
        for (const name of names) {
          const fn = fns[name];
          if (typeof fn === "function") out[name] = wrapUpstream(fn, staging);
        }
        return out;
      };

      // Arm the deadline BEFORE handing control to the executor: the timer
      // must not depend on anything the sandbox run can reach first.
      let timer: ReturnType<typeof setTimeout> | undefined;
      const deadline = new Promise<SandboxExecuteResult>((resolve) => {
        timer = setTimeout(() => {
          run.expired = true;
          // Hand every queued call a slot so it re-checks and rejects instead
          // of waiting forever on holders that may never settle.
          const waiting = slots.waiters.splice(0);
          slots.inFlight += waiting.length;
          for (const wake of waiting) wake();
          runController.abort(
            new ToolError("staged transfer aborted: this execution passed its host-side deadline"),
          );
          resolve({
            result: undefined,
            error: `Execution exceeded the host-side deadline of ${limits.hostTimeoutMs} ms and was abandoned`,
          });
        }, limits.hostTimeoutMs);
      });

      let forwarded: Promise<SandboxExecuteResult>;
      try {
        if (Array.isArray(providersOrFns)) {
          const providers = providersOrFns.map((p) =>
            p.name === OPENAPI_HOST ? { ...p, fns: wrapNamed(p.fns, ["request"], false) } : p,
          );
          forwarded = base.execute(patchCodemodeDocsAlias(code), [
            ...providers,
            ...(isExecuteRun && stagingProvider
              ? [
                  ((p: HostProvider) => ({ ...p, fns: wrapNamed(p.fns, STAGING_BUDGETED_FNS, true) }))(
                    typeof stagingProvider === "function" ? stagingProvider(runCtx) : stagingProvider,
                  ),
                ]
              : []),
            docsProvider,
          ]);
        } else {
          forwarded = base.execute(code, providersOrFns);
        }
      } catch (err) {
        forwarded = Promise.reject(err);
      }
      // An abandoned run may still settle later; never let that surface as an
      // unhandled rejection.
      const settled = forwarded.catch(
        (err: unknown): SandboxExecuteResult => ({
          result: undefined,
          error: err instanceof Error ? err.message : String(err),
        }),
      );
      try {
        return await Promise.race([settled, deadline]);
      } finally {
        clearTimeout(timer);
      }
    },
  };
  const beginRun = opts.beginRun;
  if (beginRun === undefined) return guarded;
  return {
    execute: (code, providersOrFns) => scrubbedExecute(beginRun, () => guarded.execute(code, providersOrFns)),
  };
}

/** The fixed text that replaces a run's whole output when its exit scrub
 *  cannot run (the transport's run handle failed). Never built from the
 *  failure: that text could carry a value. */
export const EXECUTE_OUTPUT_WITHHELD =
  "The execution output was withheld because it could not be checked for stored credentials";

/** What a run gets after destroy() when the session never created its
 *  transport: no new transport is created for an ended session. */
export const SESSION_ENDED_TEXT = "this MCP session has ended; reconnect";

/** The fixed text that replaces a run's whole output when a value is held
 *  and the result is longer than the sandbox's truncation point (sec-i 1):
 *  a value cut at that point leaves a prefix no scrub can recognise, and
 *  redacting by content would answer "is this a prefix of a secret?". The
 *  decision depends only on the length and on whether any value is held. */
export const EXECUTE_OUTPUT_TOO_LARGE =
  "The execution output was withheld because it was too large to check for stored credentials. Return less output.";

/** codemode 0.4.2's sandbox-side truncation (`__truncateResponse` in
 *  createOpenApiSandboxCode) keeps the first 24,000 characters and appends
 *  a footer; anything longer than this was truncated. Pinned with the rest
 *  of codemode's shape by codemode-cap-drift. */
const SANDBOX_TRUNCATE_AT = 24_000;

/**
 * The single exit of a sandbox run with a transport (browser provider plan
 * §2.2 S1, Card C adjudication I-C2). The run's handle is opened before the
 * code starts; its values are read only after the run has settled (a value
 * released or purged during the run is included); the result, the error
 * text and every log line are scrubbed with them; and only then is the
 * handle ended, once, on every path. A failure of the handle withholds the
 * whole output behind a fixed text. Never rejects.
 */
async function scrubbedExecute(
  beginRun: () => TransportRun,
  execute: () => Promise<SandboxExecuteResult>,
): Promise<SandboxExecuteResult> {
  let run: TransportRun;
  try {
    run = beginRun();
  } catch (err) {
    // The one throw with a model-facing meaning; the constant is returned,
    // never the error's own message.
    const ended = err instanceof ToolError && err.message === SESSION_ENDED_TEXT;
    return { result: undefined, error: ended ? SESSION_ENDED_TEXT : EXECUTE_OUTPUT_WITHHELD };
  }
  try {
    let out: SandboxExecuteResult;
    try {
      out = await execute();
    } catch (err) {
      // The guarded executor never rejects; this is a backstop, scrubbed
      // below. Turning a hostile thrown value into text may itself throw.
      try {
        out = { result: undefined, error: err instanceof Error ? err.message : String(err) };
      } catch {
        out = { result: undefined, error: EXECUTE_OUTPUT_WITHHELD };
      }
    }
    try {
      return scrubSandboxResult(out, run.scrubValues());
    } catch {
      return { result: undefined, error: EXECUTE_OUTPUT_WITHHELD };
    }
  } finally {
    try {
      run.end();
    } catch {
      // The output is already scrubbed; a failing end must not undo that.
    }
  }
}

/** A copy of `out` with every value (and every form `scrub` knows) replaced
 *  by `[redacted]`. A result longer than the sandbox's truncation point is
 *  withheld whole (EXECUTE_OUTPUT_TOO_LARGE). Throws on a malformed value
 *  list (the caller withholds). */
function scrubSandboxResult(out: SandboxExecuteResult, values: readonly string[]): SandboxExecuteResult {
  if (!Array.isArray(values) || !values.every((v) => typeof v === "string")) {
    throw new TypeError("scrub values must be a list of strings");
  }
  if (values.length === 0) return out;
  if (typeof out.result === "string" && out.result.length > SANDBOX_TRUNCATE_AT) {
    return { result: undefined, error: EXECUTE_OUTPUT_TOO_LARGE };
  }
  const s = scrubber(values);
  const scrubbed: SandboxExecuteResult = {
    result: typeof out.result === "string" ? s(out.result) : scrubDeep(out.result, values),
  };
  if (out.error !== undefined) scrubbed.error = typeof out.error === "string" ? s(out.error) : REDACTED;
  if (out.logs !== undefined) {
    scrubbed.logs = Array.isArray(out.logs) ? out.logs.map((l) => (typeof l === "string" ? s(l) : REDACTED)) : [];
  }
  return scrubbed;
}

/** Version reported in MCP `serverInfo`. Single source of truth: the field
 *  initializer below and the openApiMcpServer instance that replaces it in
 *  init() must agree, or the advertised version depends on init() timing.
 *  That agreement is enforced — see "advertises the same identity before and
 *  after init()" in __tests__/mcp-agent-factory.test.ts, which reads both
 *  through an MCP client rather than trusting either call site.
 *  Kept at the repo's own 0.1.0 rather than codemode's 1.0.0 default — these
 *  servers make no 1.0 stability promise. */
const SERVER_VERSION = "0.1.0";

/** DO-storage key binding an MCP session to the principal it was initialised
 *  for (F-16). Value: `{ principal: string | null }`. */
export const SESSION_PRINCIPAL_KEY = "codemode:session-principal";

/** Message prefix of the F-16 refusal thrown by `setName` below. */
export const SESSION_PRINCIPAL_MISMATCH = "mcp-session-principal-mismatch";

type FetchHandler = {
  fetch: (request: Request, env: unknown, ctx: ExecutionContext) => Promise<Response> | Response;
};

/**
 * Wraps the `/mcp` apiHandler so the F-16 refusal reaches the client as the
 * MCP "Session not found" 404 (the agents SDK's own answer for an unknown
 * session) instead of an uncaught exception, which the edge turns into a 5xx.
 * On a 5xx the client keeps retrying a session id it will never be allowed to
 * use (seen live after a re-sign-in returned a different `sub`); on the 404
 * it re-initialises with a fresh session bound to its own principal. The
 * refusal itself is unchanged; it is audited with the caller's principal and
 * never the session id. Every other error is rethrown untouched.
 */
export function withSessionMismatchAs404(
  inner: FetchHandler,
  opts: { principalOf: (props: unknown) => string | null },
): FetchHandler {
  return {
    async fetch(request, env, ctx) {
      try {
        return await inner.fetch(request, env, ctx);
      } catch (err) {
        if (!(err instanceof Error) || !err.message.includes(SESSION_PRINCIPAL_MISMATCH)) throw err;
        const principal = opts.principalOf((ctx as unknown as { props?: unknown }).props);
        createAuditSink({
          deployment: (env as { DEPLOYMENT_NAME?: string }).DEPLOYMENT_NAME ?? "unknown",
          waitUntil: ctx.waitUntil.bind(ctx),
        })({
          method: request.method,
          path: new URL(request.url).pathname,
          decision: "deny",
          reason: "session-principal-mismatch",
          ...(principal ? { principalId: principal } : {}),
        });
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", error: { code: -32001, message: "Session not found" }, id: null }),
          { status: 404, headers: { "content-type": "application/json" } },
        );
      }
    },
  };
}

/** How long destroy() waits for `transport.close("session-end")` before it
 *  tears the session DO down anyway. */
export const TRANSPORT_CLOSE_TIMEOUT_MS = 10_000;

const TRANSPORT_AUDIT_KEY = /^[A-Za-z][A-Za-z0-9_-]{0,31}$/;
const TRANSPORT_AUDIT_MAX_KEYS = 16;
const TRANSPORT_AUDIT_MAX_STRING = 128;
const AUDIT_DECISIONS: ReadonlySet<unknown> = new Set(["allow", "elicit", "deny"]);

/**
 * One audit line from a transport's `ctx.audit(fields)` (plan §2.3: fixed
 * keys, no values). Kept: at most 16 keys that are short identifiers, with
 * string (cut to 128 code units), finite number or boolean values; a string
 * `decision` among allow/elicit/deny and a string `reason` are lifted onto
 * the line, the rest goes under `transport`. A line without a decision is
 * recorded as `deny`. Defence in depth: every string is scrubbed with the
 * transport's live and purged values, and a key that a value changes is
 * dropped; when the values cannot be read (a throw, or not a list of
 * strings) every string, `reason` included, is `[redacted]` (fail closed).
 */
function transportAuditEntry(
  fields: Record<string, string | number | boolean>,
  transport: UpstreamTransport | undefined,
): Parameters<AuditSink>[0] {
  let values: readonly string[] = [];
  let failClosed = false;
  try {
    const v: unknown = transport?.scrubValues() ?? [];
    if (Array.isArray(v) && v.every((x) => typeof x === "string")) values = v as string[];
    else failClosed = true;
  } catch {
    failClosed = true;
  }
  const s = scrubber(values);
  const kept: Record<string, string | number | boolean> = {};
  let decision: "allow" | "elicit" | "deny" = "deny";
  let reason: string | undefined;
  let n = 0;
  const src = fields !== null && typeof fields === "object" ? fields : {};
  for (const key of Object.keys(src)) {
    if (n >= TRANSPORT_AUDIT_MAX_KEYS) break;
    if (!TRANSPORT_AUDIT_KEY.test(key) || s(key) !== key) continue;
    const raw: unknown = (src as Record<string, unknown>)[key];
    let value: string | number | boolean;
    if (typeof raw === "string") {
      if (key === "decision" && AUDIT_DECISIONS.has(raw)) {
        n++;
        decision = raw as typeof decision;
        continue;
      }
      value = failClosed ? REDACTED : s(raw).slice(0, TRANSPORT_AUDIT_MAX_STRING);
    } else if (typeof raw === "boolean") value = raw;
    else if (typeof raw === "number" && Number.isFinite(raw)) value = raw;
    else continue;
    n++;
    if (key === "reason" && typeof value === "string") reason = value;
    else kept[key] = value;
  }
  return {
    method: "TRANSPORT",
    path: "transport",
    decision,
    ...(reason !== undefined ? { reason } : {}),
    transport: kept,
  } as Parameters<AuditSink>[0];
}

/** Returns a constructor suitable for use as a Durable Object class.
 *  The returned class extends `McpAgent` and is parameterised by `provider`. */
export function createProviderMcpAgent<
  P extends Record<string, unknown>,
  Env extends ProviderEnv = ProviderEnv,
>(provider: ApiProvider<P, Env>) {
  return class ProviderMCP extends McpAgent<Env, Record<string, never>, P> {
    server: McpServer = new McpServer({
      name: provider.name,
      version: SERVER_VERSION,
    });

    /** Principal this session was bound to, as read in init() (F-16). */
    sessionPrincipal: string | null | undefined;

    /** With the APPROVALS binding only: this session's memory of the
     *  approvals it created (`await_approval`'s `action`, the audit `ref`
     *  and `grant-display-changed`). In memory, best effort. */
    approvalMemory: ApprovalMemory | undefined;

    /** The session's upstream transport, once created (plan §2.3). In
     *  memory only, like everything it holds. */
    upstreamTransport: UpstreamTransport | undefined;

    /** The session's audit sink, for lines written outside init(). */
    transportAudit: AuditSink | undefined;

    /** Set by destroy(): the session's transport is closed or closing. */
    sessionEnded: boolean | undefined;

    /** The memoised close phase of destroy(). */
    transportClosing: Promise<void> | undefined;

    /** Settle-tracking copies of the promises the transport handed to
     *  `ctx.waitUntil`, drained by destroy() before the DO is torn down. */
    transportPending: Set<Promise<void>> | undefined;

    /** Closes the transport (bounded by TRANSPORT_CLOSE_TIMEOUT_MS) before
     *  the DO is torn down; never creates one just to close it. A failed or
     *  late close is audited with a fixed reason and never its text. */
    async destroy(): Promise<void> {
      const transport = this.upstreamTransport;
      // From here on no transport is created (getTransport refuses), and a
      // run racing the teardown reuses the closing one.
      this.sessionEnded = true;
      // Only the close phase is memoised: every call waits for it, and a
      // retried destroy still re-runs the teardown.
      if (transport !== undefined) this.transportClosing ??= this.closeTransportBounded(transport);
      if (this.transportClosing !== undefined) await this.transportClosing;
      return super.destroy();
    }

    /** `close("session-end")`, then every promise the transport handed to
     *  `ctx.waitUntil` (chained ones included), within one budget of
     *  TRANSPORT_CLOSE_TIMEOUT_MS. A rejecting close or the timer is audited
     *  with a fixed reason and never its text; a rejection in a drained
     *  promise is ignored. Never rejects. */
    async closeTransportBounded(transport: UpstreamTransport): Promise<void> {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const timedOut = new Promise<"timeout">((resolve) => {
        timer = setTimeout(() => resolve("timeout"), TRANSPORT_CLOSE_TIMEOUT_MS);
      });
      const pending = (this.transportPending ??= new Set());
      let failure: string | undefined;
      try {
        const closed = (async () => {
          try {
            await transport.close("session-end");
          } finally {
            // Drained on a rejecting close too: a deferred releaseGrants
            // must not be cut off by the teardown (rev-i R1).
            while (pending.size > 0) await Promise.allSettled([...pending]);
          }
          return "closed" as const;
        })();
        // A close that loses the race may still reject later.
        closed.catch(() => {});
        if ((await Promise.race([closed, timedOut])) === "timeout") failure = "transport-close-timeout";
      } catch {
        failure = "transport-close-failed";
      } finally {
        clearTimeout(timer);
      }
      if (failure !== undefined) {
        this.transportAudit?.({ method: "TRANSPORT", path: "transport", decision: "deny", reason: failure });
      }
    }

    /**
     * MCP sessions are Durable Objects named by `mcp-session-id`, and
     * partyserver's getServerByName calls `setName(name, ctx.props)` with the
     * CURRENT request's props on every routed request (streamable HTTP and
     * SSE alike). For a running DO those props are stashed but never
     * re-applied, and after eviction they replace the stored ones — so without
     * this check a different valid user presenting someone else's session id
     * would run as the first user (F-16). Refuse before partyserver sees the
     * props. agents 0.17.1 offers no cleaner hook than throwing;
     * withSessionMismatchAs404 (on the /mcp apiHandler) turns the throw into
     * the MCP "Session not found" 404. `props === undefined` (internal bootstrap
     * paths) and sessions with no stored binding yet (first request, or a
     * session that predates the binding) pass through.
     */
    async setName(name: string, props?: P): Promise<void> {
      if (props !== undefined) {
        const stored = await this.ctx.storage.get<{ principal: string | null }>(
          SESSION_PRINCIPAL_KEY,
        );
        if (stored !== undefined && principalOf(provider, props) !== stored.principal) {
          throw new Error(
            `${SESSION_PRINCIPAL_MISMATCH}: this MCP session belongs to a different user`,
          );
        }
      }
      return super.setName(name, props);
    }

    async init(): Promise<void> {
      // Bind the session to its principal first (F-16). The first init()
      // records the principal it was started with; later inits (restart,
      // eviction) keep the stored one, so buildUpstreamArgs' defence-in-depth
      // check below compares against the ORIGINAL binding, not whatever props
      // the restarting request carried.
      const stored = await this.ctx.storage.get<{ principal: string | null }>(
        SESSION_PRINCIPAL_KEY,
      );
      if (stored === undefined) {
        this.sessionPrincipal = principalOf(provider, this.props);
        await this.ctx.storage.put(SESSION_PRINCIPAL_KEY, {
          principal: this.sessionPrincipal,
        });
      } else {
        this.sessionPrincipal = stored.principal;
      }
      const limits = readExecutionLimits(this.env as unknown as Record<string, unknown>);
      // E-1 (2026-11 review): staged files belong to the session principal.
      // A session without one gets no staging at all (no __stagingHost, no
      // register_file_handle) — fail closed; buildUpstreamArgs already
      // refuses to mint a token for it. Truthy, as buildUpstreamArgs reads
      // it: an empty-string principal is no principal (it would otherwise be
      // one owner shared by every such session).
      const sessionPrincipal = this.sessionPrincipal ? this.sessionPrincipal : null;
      // Computed once: relies on F-16 — a running DO never re-applies props
      // (setName refuses a different principal), so this matches the
      // handler's per-request contextAccessor(this.props).
      const auditContext =
        this.props !== undefined ? provider.audit?.contextAccessor?.(this.props as P) : undefined;
      // One sink for the lines this session writes outside the request
      // handler: the staging capabilities and register tool (E-1) and the
      // executor's denial-budget summary (B-2). The handler keeps its own
      // emitAudit, which computes the same principal/context per request.
      const sessionAudit = createAuditSink({
        deployment: this.env.DEPLOYMENT_NAME,
        ...(sessionPrincipal !== null ? { principalId: sessionPrincipal } : {}),
        ...(auditContext !== undefined ? { context: auditContext } : {}),
        waitUntil: this.ctx.waitUntil.bind(this.ctx),
      });
      // A transport provider never gets staging: its upstream answers may
      // carry a released credential, and nothing released may be persisted
      // (browser provider plan, global invariants; staging writes R2/D1).
      const stagingBound = Boolean(
        this.env.STAGING_D1 && this.env.STAGING_R2 && this.env.STAGING_UPLOAD_ORIGIN,
      ) && provider.createTransport === undefined;
      // Papers Please (plan Behaviour 1): the binding's presence is the only
      // switch. Without it nothing below reads the session id, builds a gate
      // or registers a tool, and every HandleArgs object is today's.
      const approvalsBound = this.env.APPROVALS !== undefined;
      // The caller source is built when something needs it: the gate (the
      // binding), or a provider's transport (browser provider plan §2.3,
      // "the same caller source the gate uses"). Otherwise the session id is
      // never read.
      const callerSource = approvalsBound || provider.createTransport !== undefined ? await (async () => {
        // sessionRef (plan Behaviour 9) is fixed for the session DO; without a
        // session id the caller is null and the gate denies every gated call.
        let sessionRef: string | null = null;
        try {
          sessionRef = await sessionRefOf(this.getSessionId());
        } catch {
          sessionRef = null;
        }
        const caller = (): CallerClaim | null => {
          if (sessionPrincipal === null) return null;
          // A principal without a session reference denies with its own audit
          // reason (`no-session-ref`, CR finding 7), not `no-principal`.
          if (sessionRef === null) return { principal: sessionPrincipal, sessionRef: null };
          // Read per call: the client's name is only known after `initialize`.
          // The gate cleans and bounds it (`clientLabelOf`).
          let clientLabel: unknown;
          try {
            clientLabel = (this.server as McpServer).server.getClientVersion()?.name;
          } catch {
            clientLabel = undefined;
          }
          return {
            principal: sessionPrincipal,
            sessionRef,
            ...(typeof clientLabel === "string" ? { clientLabel } : {}),
          };
        };
        return { caller, hasSessionRef: sessionRef !== null };
      })() : undefined;
      const approvals = approvalsBound && callerSource ? (() => {
        const memory = new ApprovalMemory();
        const gate = approvalGate(this.env.APPROVALS, {
          caller: callerSource.caller,
          // An approval this session already surfaced (an identical re-send
          // gets the live approval's own id back) is never cancelled
          // (secrev-cr F1). Best effort: the memory is lost on eviction.
          isKnownApproval: (id) => memory.actionOf(id) !== undefined,
        });
        if (gate === undefined) throw new Error("APPROVALS binding present but no gate");
        this.approvalMemory = memory;
        return {
          gate: requireApprovalSlot(gate),
          // The very instance the handler's slot wrapper forwards to: a
          // transport gets this one (Card B adjudication, Card I note 1).
          rawGate: gate,
          memory,
          hasSessionRef: callerSource.hasSessionRef,
        };
      })() : undefined;
      // The session's upstream transport (plan §2.3): created on first use
      // (never at init), one per session DO, bound to the instance so
      // destroy() can close it.
      const createTransport = provider.createTransport;
      const getTransport = createTransport
        ? (): UpstreamTransport => {
            if (this.upstreamTransport === undefined && this.sessionEnded === true) {
              throw new ToolError(SESSION_ENDED_TEXT);
            }
            this.upstreamTransport ??= createTransport({
              env: this.env,
              gate: approvals?.rawGate,
              caller: (): Caller | null => {
                const c = callerSource?.caller() ?? null;
                return c !== null && c.sessionRef !== null ? { ...c } : null;
              },
              waitUntil: (p) => {
                const pending = (this.transportPending ??= new Set());
                const t: Promise<void> = Promise.resolve(p).then(
                  () => {},
                  () => {},
                );
                pending.add(t);
                void t.then(() => pending.delete(t));
                this.ctx.waitUntil(p);
              },
              audit: (fields) => sessionAudit(transportAuditEntry(fields, this.upstreamTransport)),
            } satisfies TransportContext<Env>);
            return this.upstreamTransport;
          }
        : undefined;
      this.transportAudit = sessionAudit;
      const maxApprovalRequests = limits.maxApprovalRequests ?? DEFAULT_EXECUTE_MAX_APPROVAL_REQUESTS;
      const baseExecutor = new DynamicWorkerExecutor({
        loader: this.env.LOADER,
        timeout: 70_000,
      });

      // CODEMODE 0.4.2 capability-injection contract (re-verify by inspecting
      // node_modules/@cloudflare/codemode/dist/*.{d.ts,js} on each bump):
      //
      //   • `DynamicWorkerExecutor` exposes ONLY `execute(code, providersOrFns)`.
      //     There is no `registerCapability`, no constructor-level capabilities
      //     option, and no per-instance namespace registry.
      //   • Host capabilities are passed as `ResolvedProvider[]` at the
      //     execute() call-site. Each becomes a sandbox global named after
      //     `provider.name`.
      //   • `openApiMcpServer` controls its own call-sites: the `execute` MCP
      //     tool internally invokes
      //       executor.execute(code, [{ name: "__openapiHost", fns: { request } }])
      //     with a fixed providers array. There is no public hook to extend
      //     that array.
      //
      // To add more capabilities we wrap the executor (createGuardedExecutor):
      // the wrapped `execute()` forwards to the underlying executor, appending
      // `__docsHost` to every run and `__stagingHost` to `execute` runs only
      // (those carrying `__openapiHost`; staging bindings must also be
      // configured) — `search` must stay read-only (F-4). The same wrapper
      // enforces the host-side deadline and upstream budget (F-12). This is
      // the minimum surface change and avoids forking openApiMcpServer.
      //
      // On preludes: codemode 0.4.2 DOES have a sandbox prelude (the fixed
      // template createOpenApiSandboxCode emits before the LLM's code), but
      // nothing we inject through it can reach the `const codemode = {...}`
      // local that shadows any executor-level provider of the same name — so
      // extending `codemode.*` itself requires the string patch applied by
      // patchCodemodeDocsAlias at CODEMODE_SANDBOX_ANCHOR (see both above).
      // codemode also emits each provider's own `prelude` (after its
      // console.log/warn/error overrides, before the LLM code): __docsHost
      // uses it to capture every other console method (C-2,
      // sandbox-console.ts). Capabilities that live under their own names
      // (__stagingHost, __docsHost) need no patch at all; LLM code invokes them directly and
      // base64-decodes `bytesBase64` itself.
      // Gate requires STAGING_UPLOAD_ORIGIN as well: putFile populates its
      // `fetch_url` return field from it. In every deployment that has D1+R2
      // STAGING_UPLOAD_ORIGIN is already present (it gates register-tool too),
      // so the tightened gate is observationally a no-op for current envs.
      // The late-bound `buildUpstreamArgs` is referenced through
      // `buildUpstreamArgsRef` by the staging IIFE — see that indirection
      // further down for why it can't simply be assigned inline.
      // Staged-file wiring, set inside the staging IIFE and threaded into
      // HandleArgs by buildUpstreamArgs: the UNGATED store (the request
      // handler holds the transfer gate itself for returnAs:"stage"), the
      // reference opener for `composed`/`multipart[].staged`, the isolate's
      // transfer gate, and the compose/transfer limits.
      let stagedWiring:
        | {
            store: PutFileCapabilityDeps;
            openStaged: (ref: StagedRef) => Promise<OpenStagedResult>;
            transferGate: TransferGate;
            limits: { composeMaxBytes?: number; transferTimeoutMs?: number };
          }
        | undefined;
      // Late binding: stageFromUpstreamJson's upstreamRequest closure needs
      // `buildUpstreamArgs`, defined further down. To avoid TDZ, the closure
      // dereferences this ref at call time. The ref is assigned synchronously
      // below — long before sandbox code can invoke
      // __stagingHost.stageFromUpstreamJson.
      const buildUpstreamArgsRef: {
        current: (ctx: UpstreamCtx, run?: RunContext, opts?: { mayCreateApproval?: boolean }) => HandleArgs<P>;
      } = {
        current: () => {
          throw new Error("buildUpstreamArgs not yet initialised");
        },
      };
      // A factory: the guarded executor builds the capabilities once per
      // execute run, so getFile/putFile/stageFromUpstreamJson hold the
      // transfer gate under that run's key and deadline signal (D8).
      const stagingProvider: ((run: RunContext) => HostProvider) | null =
        stagingBound && sessionPrincipal !== null
          ? await (async (owner: string) => {
              const { readStagingConfig } = await import("./config.js");
              const config = readStagingConfig(this.env as unknown as Record<string, unknown>);
              // No audit sink on the store itself: the request handler's
              // returnAs:"stage" path writes the store into its own line.
              const store: PutFileCapabilityDeps = {
                STAGING_D1: this.env.STAGING_D1 as D1Database,
                STAGING_R2: this.env.STAGING_R2 as R2Bucket,
                config,
                uploadOrigin: this.env.STAGING_UPLOAD_ORIGIN as string,
                owner,
              };
              const transferGate = transferGateFor(config);
              stagedWiring = {
                store,
                openStaged: createStagedFileOpener({
                  STAGING_D1: store.STAGING_D1,
                  STAGING_R2: store.STAGING_R2,
                  config,
                  owner,
                }),
                transferGate,
                limits: {
                  ...(config.composeMaxBytes !== undefined ? { composeMaxBytes: config.composeMaxBytes } : {}),
                  ...(config.transferTimeoutMs !== undefined ? { transferTimeoutMs: config.transferTimeoutMs } : {}),
                },
              };
              // stageFromUpstreamJson holds the gate across its upstream
              // request, parse and store, so it gets an UNGATED putFile: a
              // second acquisition for the same run would wait on the first.
              const ungatedPutFile = createPutFileCapability({
                ...store,
                audit: sessionAudit,
                auditPath: "__stagingHost.stageFromUpstreamJson",
              });
              return (run: RunContext) => {
                const gateDeps = { transferGate, currentRun: () => run };
                return buildStagingHostFns({
                  getFile: createGetFileCapability({
                    STAGING_D1: store.STAGING_D1,
                    STAGING_R2: store.STAGING_R2,
                    config,
                    owner,
                    audit: sessionAudit,
                    ...gateDeps,
                  }),
                  putFile: createPutFileCapability({
                    ...store,
                    audit: sessionAudit,
                    auditPath: "__stagingHost.putFile",
                    ...gateDeps,
                  }),
                  stageFromUpstreamJson: createStageFromUpstreamJsonCapability({
                    putFile: ungatedPutFile,
                    ...gateDeps,
                    // The inner request runs under this run's deadline and
                    // key, and takes its gate slot through the capability's
                    // lease (after approval + token mint), never the gate
                    // directly: the capability holds that slot until it has
                    // stored the file.
                    upstreamRequest: (ctx, lease?: { acquire(): Promise<void> }) => {
                      // With the APPROVALS binding the inner request may
                      // redeem a grant but never creates an approval: this
                      // capability answers `{ ok: false }` without the
                      // `approval` object, so the model could never await it
                      // and the user would get a push nobody follows up.
                      const { transferGate: _gate, ...innerArgs } = buildUpstreamArgsRef.current(
                        ctx as unknown as UpstreamCtx,
                        run,
                        { mayCreateApproval: false },
                      );
                      return handleUpstreamRequest({
                        ...innerArgs,
                        ...(lease ? { gateLease: lease } : {}),
                      }) as Promise<UpstreamRequestResult>;
                    },
                  }),
                });
              };
            })(sessionPrincipal)
          : null;

      const stagingEnabled = stagingProvider !== null;
      // What the deployment ADVERTISES about approvals: the `ACCESS:` lines,
      // the docs `approvals` section and the compact `execute` line. Tied to
      // the same condition as `await_approval`'s registration below (CR
      // finding 7) — the binding alone is not enough: without a session
      // principal or a sessionRef the tool does not exist and every gated
      // call is denied, so nothing may promise that route. The gate itself
      // stays wired whenever the binding is there, so those calls deny
      // instead of falling back to the form dialog.
      const approvalsUsable = approvals !== undefined && sessionPrincipal !== null && approvals.hasSessionRef;
      // Annotate ONCE per Durable Object: the same object is handed to
      // openApiMcpServer and measured for the docs builder's search-strategy
      // section, so the sizes the docs state are the sizes of the spec the
      // client receives.
      const annotatedSpec = annotateSpecWithSurfaceReview(
        provider.spec as unknown as Record<string, unknown>,
        provider.surfaceReview,
        ...(approvalsUsable ? [{ approvalsEnabled: true }] : []),
      );
      // One source of truth for the full documentation (spec D1): the `docs`
      // tool, the codemode://docs resource, and the __docsHost sandbox
      // capability below all read this object.
      const providerDocs = buildProviderDocs(provider, stagingEnabled, annotatedSpec, approvalsUsable);
      const docsFn = (section?: DocSection): string => {
        if (section === undefined) return providerDocs.full;
        return (
          providerDocs.sections[section] ??
          `Section "${section}" is not applicable to this server. Available sections: ` +
            `${Object.keys(providerDocs.sections).join(", ")}.`
        );
      };
      const docsProvider = buildDocsHostFns(docsFn);

      // Wrap unconditionally: __docsHost is appended to EVERY sandbox run
      // (search included — codemode passes the array form for both tools),
      // __stagingHost to execute runs only (F-4), every run is bounded by the
      // host-side deadline and upstream budget (F-12), and the code string is
      // alias-patched (best-effort, spec D6) before forwarding.
      const executor = createGuardedExecutor(baseExecutor, {
        stagingProvider,
        docsProvider,
        limits,
        audit: sessionAudit,
        // With a transport, each run's output is scrubbed at its exit with
        // that run's own handle (Card C adjudication I-C2).
        ...(getTransport ? { beginRun: () => getTransport().beginRun() } : {}),
      });
      // Single source of truth for the per-request HandleArgs object. Both
      // call sites (codemode `request` closure for execute(), and the
      // stageFromUpstreamJson sandbox capability) build their args via this
      // helper — keeps oauth/audit/env/putFile wiring consistent.
      //
      // Resolve userId once for both the request-handler accessor and the
      // broker DO address. When userId is missing we hand a throwing stub to
      // the handler rather than addressing the broker namespace at all. The
      // handler's own userIdAccessor-undefined check (request-handler.ts) is
      // the primary guard; this stub is the defence-in-depth that ensures a
      // future relaxation of that check can't accidentally route every
      // anonymous caller to a single shared `""` broker instance.
      //
      // Defence in depth for F-16: setName() above refuses a request whose
      // bearer resolves to a different principal; should props ever change
      // under a running session anyway, refuse to build upstream args for them.
      const buildUpstreamArgs = (
        ctx: UpstreamCtx,
        run?: RunContext,
        opts?: { mayCreateApproval?: boolean },
      ): HandleArgs<P> => {
        const principal = principalOf(provider, this.props as P);
        if (principal !== this.sessionPrincipal) {
          throw new ToolError("MCP session principal changed; reconnect");
        }
        const resolvedUserId: string | undefined = principal ?? undefined;
        const broker: TokenBrokerStub = resolvedUserId
          ? (this.env.TOKEN_BROKER.get(
              this.env.TOKEN_BROKER.idFromName(resolvedUserId),
            ) as unknown as TokenBrokerStub)
          : {
              getOrRefreshAccessToken: () => {
                throw new ToolError(
                  "Cannot mint access token: principal has no userId",
                );
              },
            };
        return {
          ctx,
          spec: provider.spec,
          surfaceReview: provider.surfaceReview,
          props: this.props as P,
          apiBaseUrl: resolveEndpoints(provider, this.env as unknown as Record<string, unknown>).apiBaseUrl,
          deploymentName: this.env.DEPLOYMENT_NAME,
          server: this.server,
          env: this.env,
          oauth: {
            refreshTokenAccessor: (p) => p.refreshToken as string,
            userIdAccessor: () => resolvedUserId,
            broker,
          },
          ...(provider.requestHeaders
            ? { requestHeaders: provider.requestHeaders }
            : {}),
          ...(provider.readRateLimit ? { readRateLimit: provider.readRateLimit } : {}),
          ...(provider.elicitRenderers ? { elicitRenderers: provider.elicitRenderers } : {}),
          ...(provider.standardQueryParams ? { standardQueryParams: provider.standardQueryParams } : {}),
          ...(provider.untrustedFieldExtension
            ? { untrustedFieldExtension: provider.untrustedFieldExtension }
            : {}),
          ...(stagedWiring
            ? {
                stagingStore: stagedWiring.store,
                openStaged: stagedWiring.openStaged,
                transferGate: stagedWiring.transferGate,
                stagingLimits: stagedWiring.limits,
              }
            : {}),
          ...(run ? { runKey: run.runKey, signal: run.signal } : {}),
          ...(getTransport ? { upstreamTransport: getTransport() } : {}),
          // Only with the binding (plan Behaviour 1). The slot is the run's
          // (plan Behaviour 13); without a run each call is its own run.
          ...(approvals
            ? (() => {
                const counter = run?.approvals ?? { max: maxApprovalRequests, used: 0 };
                const mayNotCreate = opts?.mayCreateApproval === false;
                return {
                  approvalGate: approvals.gate,
                  providerName: provider.name,
                  approvalSlot: mayNotCreate ? () => false : () => takeApprovalSlot(counter),
                  // Says why there is no slot, so the refusal and the audit
                  // line name the real reason (CR finding 2).
                  ...(mayNotCreate ? { mayCreateApproval: false } : {}),
                  onApprovalCreated: (approvalId: string, action: string, requestDigest: string, displayDigest: string) =>
                    approvals.memory.remember(approvalId, action, requestDigest, displayDigest),
                  recallApproval: (requestDigest: string) => approvals.memory.recall(requestDigest),
                };
              })()
            : {}),
          audit: {
            waitUntil: this.ctx.waitUntil.bind(this.ctx),
            ...(provider.audit?.principalIdAccessor
              ? { principalIdAccessor: provider.audit.principalIdAccessor }
              : {}),
            ...(provider.audit?.contextAccessor
              ? { contextAccessor: provider.audit.contextAccessor }
              : {}),
          },
        };
      };
      buildUpstreamArgsRef.current = buildUpstreamArgs;

      this.server = openApiMcpServer({
        // Annotated, not raw: each operation's description states its own
        // availability and any request-time condition, so `search` surfaces
        // the gating where it is relevant instead of the executeHint carrying
        // it in every context window. The annotator is pure — `provider.spec`
        // is an imported JSON module shared process-wide, and mutating it
        // would corrupt every other consumer.
        spec: annotatedSpec,
        executor,
        // This instance replaces the McpServer field above, so its identity is
        // the one clients see in `serverInfo`. Without an explicit name the
        // library defaults to "openapi", which says nothing about which API is
        // behind it. `provider.name` is per-provider, not per-deployment —
        // gmail/gmail-dev/gmail-tester all report "gmail"; DEPLOYMENT_NAME is
        // what distinguishes those (it is what audit lines carry).
        name: provider.name,
        version: SERVER_VERSION,
        // No `description`: it only feeds codemode's oversized executeDescription,
        // which is replaced wholesale with the compact text right below.
        // codemode forwards the originating MCP request context as the second
        // arg (codemode#1793). `context.requestId` lets elicit route its
        // server-initiated message back through that request's POST stream.
        // The sandbox ctx is whitelisted (D11) — the internal
        // `bypassTruncate` and any unknown key are dropped — and paired with
        // the execute run it came from (deadline signal + gate key).
        // With the APPROVALS binding the request's `_meta` is threaded as
        // `requestMeta`: log only (the `approval-caps` debug line), never a
        // decision (integration design §6.3).
        request: (ctx, context?: { requestId?: string | number; _meta?: unknown }) =>
          handleUpstreamRequest({
            ...buildUpstreamArgs(pickSandboxCtx(ctx), runContextOf(ctx)),
            ...(context?.requestId !== undefined ? { relatedRequestId: context.requestId } : {}),
            ...(approvals && isPlainRecord(context?._meta) ? { requestMeta: context._meta } : {}),
          }),
      });

      // Replace codemode's oversized search/execute descriptions with the
      // compact, budgeted ones (spec D2/D3). `_registeredTools` is a private
      // SDK field and `update()` is safe pre-connect (`sendToolListChanged` is
      // `isConnected()`-guarded) — both facts pinned by
      // __tests__/codemode-cap-drift.test.ts.
      const registeredTools = (this.server as unknown as {
        _registeredTools?: Record<
          string,
          { update(u: { description?: string; annotations?: { readOnlyHint?: boolean } }): void }
        >;
      })._registeredTools;
      if (!registeredTools?.execute || !registeredTools?.search) {
        throw new Error(
          "codemode tool registry shape changed — see codemode-cap-drift.test.ts",
        );
      }
      registeredTools.execute.update({
        description: buildCompactExecuteDescription(
          provider,
          stagingEnabled,
          Object.keys(providerDocs.sections),
          approvalsUsable,
        ),
      });
      // `search` gets no upstream channel (createGuardedExecutor withholds
      // __stagingHost from it, F-4), so say so to clients that auto-approve
      // read-only tools.
      registeredTools.search.update({
        description: COMPACT_SEARCH_DESCRIPTION,
        annotations: { readOnlyHint: true },
      });

      // The docs tool — UNCONDITIONAL (not staging-gated): it is the recovery
      // channel for everything the compact descriptions evict. `_meta` opts it
      // out of client-side ToolSearch deferral and raises its result-size cap.
      //
      // The `section` enum is narrowed to THIS provider's actual sections, not
      // the full DOC_SECTIONS vocabulary — a schema that admits "rate-limit"
      // on a server whose docs omit it promises a section the config doesn't
      // implement (claude.ai live-verification finding). Both the enum and the
      // sections are computed once per DO init, so they cannot drift apart.
      // The unvalidated sandbox path (__docsHost.docs / codemode.docs) keeps
      // the docsFn fallback text above as its out-of-vocabulary answer.
      const availableSections = Object.keys(providerDocs.sections) as [
        DocSection,
        ...DocSection[],
      ];
      this.server.registerTool(
        "docs",
        {
          description: DOCS_TOOL_DESCRIPTION,
          inputSchema: { section: z.enum(availableSections).optional() },
          _meta: {
            "anthropic/alwaysLoad": true,
            "anthropic/maxResultSizeChars": 100_000,
          },
        },
        async ({ section }: { section?: DocSection | undefined }) => ({
          content: [{ type: "text" as const, text: docsFn(section) }],
        }),
      );

      // Same text as a resource, for clients that @-mention resources instead
      // of spending a tool call. Must register pre-connect: registerResource
      // lazily registers the `resources` capability, which throws after a
      // transport is attached.
      this.server.registerResource(
        "docs",
        "codemode://docs",
        {
          title: `${provider.displayName} — full codemode documentation`,
          mimeType: "text/markdown",
        },
        async (uri) => ({
          contents: [
            { uri: uri.href, mimeType: "text/markdown", text: providerDocs.full },
          ],
        }),
      );

      // Staging attachments — register the tool only when bindings are present
      // and the session has a principal to own the reserved row (E-1).
      if (stagingBound && sessionPrincipal !== null) {
        const { registerFileHandleTool } = await import("./staging/index.js");
        const { readStagingConfig } = await import("./config.js");
        const tool = registerFileHandleTool({
          STAGING_D1: this.env.STAGING_D1 as D1Database,
          config: readStagingConfig(this.env as unknown as Record<string, unknown>),
          uploadOrigin: this.env.STAGING_UPLOAD_ORIGIN as string,
          owner: sessionPrincipal,
          audit: sessionAudit,
          // Compact body (spec D3): the provider-specific Step-3 snippet moves
          // to the docs tool's "attachments" section; attachmentHint still
          // feeds the docs builder above.
          descriptionMode: "compact",
          ...(provider.attachmentHint ? { attachmentHint: provider.attachmentHint } : {}),
        });
        this.server.registerTool(
          tool.name,
          {
            description: tool.description,
            inputSchema: tool.inputShape,
          },
          async (input: unknown) => {
            const out = await tool.handler((input ?? {}) as never);
            return {
              content: [{ type: "text", text: JSON.stringify(out) }],
            };
          },
        );
      }

      // `await_approval` (plan Behaviour 12): only with the binding, a
      // session principal (like register_file_handle) and a sessionRef
      // (without one no approval can exist, and the tool would answer
      // `pending` for ever, secrev-c6 #2). A host-side MCP tool: the sandbox
      // never gets the binding, the gate or this function.
      if (approvalsUsable && approvals) {
        const awaitApproval = createAwaitApproval({
          getApproval: (a) => approvals.gate.getApproval(a),
          memory: approvals.memory,
        });
        this.server.registerTool(
          AWAIT_APPROVAL_TOOL_NAME,
          {
            description: AWAIT_APPROVAL_DESCRIPTION,
            inputSchema: awaitApprovalInputShape,
            annotations: { readOnlyHint: true },
          },
          async (input: { approvalId: string; waitSeconds?: number | undefined }) => {
            const out = await awaitApproval(input as { approvalId: string; waitSeconds?: number });
            return { content: [{ type: "text" as const, text: JSON.stringify(out) }] };
          },
        );
      }
    }
  };
}

function isPlainRecord(x: unknown): x is Record<string, unknown> {
  return x !== null && typeof x === "object" && !Array.isArray(x);
}
