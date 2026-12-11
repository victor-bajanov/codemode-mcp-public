/**
 * The approval gate (integration design §4.1, §4.5; plan Behaviour 2, 11,
 * Card 2). `approvalGate(binding, { caller })` is `undefined` without a
 * binding: a caller that gets `undefined` must treat the capability as
 * unavailable, never as approved (and the request handler takes today's
 * path, unchanged).
 *
 * `require(input)`:
 *   1. validate the caller (no principal → `ApprovalUnavailable("no-principal")`),
 *      the entry's approval config, the request digest, and compute
 *      `displayDigest = displayDigestHex(display, action)` (the contract's own);
 *   2. `redeemGrant` → `{ ok: true }`: `{ kind: "granted", grantId }`;
 *   3. else `takeSlot()` (synchronously, right before creating an approval)
 *      → anything but true: `{ kind: "one-per-run" }`; no `takeSlot`
 *      function at all: `ApprovalUnavailable("approval-config-invalid")`
 *      (the per-run cap fails closed, secrev-c6 #1);
 *   4. else `requestApproval` with `channel: "push"` and
 *      `idempotencyKey = requestDigest ‖ displayDigest ‖ sessionRef`:
 *      `{ kind: "result", result }`.
 * Any failure throws `ApprovalUnavailable` (fixed text), including a throw
 * from `takeSlot` or a caller function. There is no path that answers
 * "granted" without `redeemGrant` saying `ok: true, mode: "once"` with a
 * well-formed grant. Steps 2-4 (with `hello()` on a cold isolate) share one
 * 3 s deadline, except that once `requestApproval` has been sent it is
 * waited for under its own 3 s guard: an approval may already be on its way
 * to the user's phone, so denying at the shared deadline would leave a push
 * nobody awaits. An answer that misses that guard, or an in-time `pending`
 * the gate rejects (wrong action, tier below `minTier`), is cancelled
 * (`cancelApproval`) unless the session already surfaced that approval
 * (`isKnownApproval`); a grant redeemed late is reported `failed`.
 *
 * Only once-grants exist this phase (plan Behaviour 17, decision 11): an
 * entry `grant` other than "once" is `approval-config-invalid`, and a
 * reusable redeem is unavailable, because Papers Please redeems a reusable
 * grant without either digest.
 *
 * Sent values are rebuilt from the contract's fields: the `Display` from its
 * seven fields (before `displayDigest` is computed), the client label via
 * `clientLabelOf`. A `pending` whose `action` is not the one sent, or whose
 * `tier` is below `minTier`, is unavailable.
 *
 * `reason` is not sent this phase (plan decision 10).
 *
 * Secret release (browser provider plan, Card B): `input.release` is copied
 * field by field (`ref`, optional `version`, nothing else, each read once)
 * and sent as `ApprovalRequest.release`. Before any RPC it needs tier and
 * minTier of at least 2 (`approval-config-invalid`) and a well-formed ref
 * and version (unavailable). Before the redeem, `hello().features` must
 * announce "release" (`release-unsupported`). An entry whose
 * `approval.release` is a function must come with `input.release`
 * (`approval-config-invalid`, before any RPC). `checkGrant` and
 * `releaseGrants` are on `ReleaseCapableGate`, which `approvalGate` returns.
 */
import {
  LIMITS,
  RELEASE_FEATURE,
  displayDigestHex,
  isReleaseRef,
  isReleaseVersion,
  type ApprovalRequest,
  type Caller,
  type Display,
  type GetApprovalResult,
  type GrantRequest,
  type MinTier,
  type ProviderApi,
  type RequestResult,
  type Target,
  type Tier,
} from "@papers-please/contract";
import type { SurfaceReviewApproval } from "@local/shared";
import {
  approvalClient,
  ApprovalUnavailable,
  APPROVAL_RPC_TIMEOUT_MS,
  isApprovalId,
  type GrantCheck,
} from "./client";
import { clientLabelOf } from "./caller";
import { DIGEST_HEX_RE, idempotencyKeyOf } from "./digest";
import { raceTimeout } from "../elicit";

/** What a caller source may yield: the contract's `Caller`, or the same
 *  without a session reference (the session id could not be read). The
 *  second denies with its own audit reason, `no-session-ref`, rather than
 *  reading as a missing principal (CR finding 7). */
export type CallerClaim = Caller | { principal: string; sessionRef: null; clientLabel?: string };

/** The caller as known now, or a function read on every call (the MCP
 *  client name is only known after `initialize`). */
export type CallerSource = CallerClaim | null | (() => CallerClaim | null);

export interface ApprovalGateOptions {
  caller: CallerSource;
  /** True for an approval id this session already surfaced to the model; such
   *  an approval is never cancelled (secrev-cr F1). See `ApprovalClientOptions`. */
  isKnownApproval?: (approvalId: string) => boolean;
}

export interface GateRequest {
  /** `<provider.name>:<operationId>`. */
  capability: string;
  category?: string;
  /** The surface-review entry's `approval` refinements. */
  approval?: SurfaceReviewApproval;
  target: Target;
  /** From `toContractDisplay`. */
  display: Display;
  /** From `actionFor`. */
  action: string;
  /** From `requestDigestHex`. */
  requestDigest: string;
  /** The per-run approval slot. Required: a value that is not a function
   *  denies (fail closed) once a redeem has failed. Called only when no
   *  grant was redeemed. */
  takeSlot: (() => boolean) | undefined;
  /** A vault secret release (browser provider plan §2.3, §2.7): sent as
   *  `ApprovalRequest.release`. Only `ref` (`isReleaseRef`) and an optional
   *  `version` (`isReleaseVersion`); anything else is unavailable with no
   *  RPC. Requires tier and minTier of at least 2 (`approval-config-invalid`)
   *  and a Papers Please whose `hello().features` announces "release"
   *  (`release-unsupported`, checked before the redeem). */
  release?: ReleaseRequest;
}

/** Papers Please's bound on `releaseGrants` ids (`validateReleaseArgs`). */
export const MAX_RELEASE_GRANT_IDS = 100;

export interface ReleaseRequest {
  ref: string;
  version?: string;
}

interface Digests {
  requestDigest: string;
  displayDigest: string;
}

export type GateOutcome =
  | ({ kind: "granted"; grantId: string } & Digests)
  | ({ kind: "result"; result: RequestResult } & Digests)
  | ({ kind: "one-per-run" } & Digests);

export interface ApprovalGate {
  require(input: GateRequest): Promise<GateOutcome>;
  /** Fire and forget: never rejects. */
  reportOutcome(a: { grantId: string; outcome: "executed" | "failed"; upstreamStatus?: number }): Promise<void>;
  /** For `await_approval`; throws `ApprovalUnavailable` on RPC failure. */
  getApproval(a: { approvalId: string; waitMs?: number }): Promise<GetApprovalResult>;
}

/** The gate `approvalGate` returns: `ApprovalGate` plus the grant-lease
 *  calls a secret release needs. A separate interface so a wrapper typed
 *  `ApprovalGate` (the factory's `requireApprovalSlot`) cannot be passed
 *  where these are needed without forwarding them: the compiler refuses it,
 *  rather than a missing method turning up at run time. */
export interface ReleaseCapableGate extends ApprovalGate {
  /** Is a redeemed once-grant still valid (not revoked, not expired)? For
   *  a released secret's lease. Throws `ApprovalUnavailable` (fixed text) on
   *  a missing caller, a malformed `grantId` (no RPC), a throw, the 3 s
   *  deadline (shared with a cold `hello()`) or a malformed answer; it never
   *  answers `valid: true` from anything but `{ valid: true, leaseSeconds }`
   *  with an integer lease of 1..300 s. */
  checkGrant(grantId: string): Promise<GrantCheck>;
  /** Revoke this session's grants. Never rejects and makes no `hello()`.
   *  The id rule, in order:
   *  - `grantIds` undefined: the whole session (`{ caller }`);
   *  - an empty array: no RPC, resolves `true` (Papers Please revokes
   *    nothing for `[]`);
   *  - not an array, unreadable, or any element failing `isApprovalId`: the
   *    whole session (fail toward revocation; ids are never dropped);
   *  - otherwise de-duplicated; more than `MAX_RELEASE_GRANT_IDS` distinct
   *    ids: the whole session; else exactly those ids.
   *  Resolves `false` without a usable caller (no RPC), else whether the RPC
   *  settled without a throw inside the 3 s guard. */
  releaseGrants(grantIds?: readonly string[]): Promise<boolean>;
}

/** The fixed deny text for every gate failure (plan Behaviour 11). */
export function unavailableMessage(operationId: string): string {
  return `Operation ${operationId} requires approval; the approval service is unavailable`;
}

const SESSION_REF_RE = new RegExp(`^[0-9a-f]{${LIMITS.sessionRefHex}}$`);

function resolveCaller(source: CallerSource): Caller {
  let c: CallerClaim | null;
  try {
    c = typeof source === "function" ? source() : source;
  } catch {
    throw new ApprovalUnavailable();
  }
  if (c === null || typeof c !== "object") throw new ApprovalUnavailable("no-principal");
  if (typeof c.principal !== "string" || c.principal === "") throw new ApprovalUnavailable("no-principal");
  // A principal but no usable session reference: its own reason, so the audit
  // does not blame a missing principal (CR finding 7).
  if (typeof c.sessionRef !== "string" || !SESSION_REF_RE.test(c.sessionRef)) {
    throw new ApprovalUnavailable("no-session-ref");
  }
  // A fresh object with the contract's fields only; the label is the MCP
  // client's own claim, so it is cleaned and bounded rather than trusted.
  const clientLabel = clientLabelOf(c.clientLabel);
  return {
    principal: c.principal,
    sessionRef: c.sessionRef,
    ...(clientLabel !== undefined ? { clientLabel } : {}),
  };
}

/** A fresh `Display` holding only the contract's seven fields. */
function contractDisplay(d: Display): Display {
  return {
    headline: d.headline,
    ...(d.items !== undefined ? { items: [...d.items] } : {}),
    ...(d.requestLine !== undefined ? { requestLine: d.requestLine } : {}),
    ...(d.query !== undefined ? { query: d.query } : {}),
    facts: copyFacts(d.facts),
    ...(d.attachments !== undefined ? { attachments: d.attachments } : {}),
    ...(d.opaqueBody !== undefined ? { opaqueBody: d.opaqueBody } : {}),
  };
}

function copyFacts(facts: Display["facts"]): Display["facts"] {
  if (typeof facts !== "object" || facts === null || Array.isArray(facts)) throw new ApprovalUnavailable();
  const out: Display["facts"] = {};
  for (const [k, v] of Object.entries(facts)) {
    // defineProperty keeps a "__proto__" label an own fact.
    Object.defineProperty(out, k, { value: v, enumerable: true, writable: true, configurable: true });
  }
  return out;
}

function validUpstreamStatus(s: unknown): s is number {
  return typeof s === "number" && Number.isInteger(s) && s >= 100 && s <= 599;
}

/** A fresh `{ ref, version? }`, each field read once, or `ApprovalUnavailable`
 *  (no reason: the request is malformed, not the configuration). */
function releaseOf(r: unknown): ReleaseRequest {
  try {
    if (typeof r !== "object" || r === null || Array.isArray(r)) throw new ApprovalUnavailable();
    const keys = Object.keys(r);
    if (keys.some((k) => k !== "ref" && k !== "version")) throw new ApprovalUnavailable();
    const { ref, version } = r as { ref?: unknown; version?: unknown };
    if (typeof ref !== "string" || !isReleaseRef(ref)) throw new ApprovalUnavailable();
    if (version === undefined) return { ref };
    if (typeof version !== "string" || !isReleaseVersion(version)) throw new ApprovalUnavailable();
    return { ref, version };
  } catch {
    // Also a hostile object whose getters throw: its text is never read.
    throw new ApprovalUnavailable();
  }
}

function effectiveApproval(a: SurfaceReviewApproval | undefined): { tier: Tier; minTier: MinTier; grant: GrantRequest } {
  const invalid = (): never => {
    throw new ApprovalUnavailable("approval-config-invalid");
  };
  const tier = a?.tier ?? 2;
  if (tier !== 1 && tier !== 2 && tier !== 3) invalid();
  const minTier = a?.minTier ?? (tier === 3 ? 2 : tier);
  if (minTier !== 1 && minTier !== 2) invalid();
  if (minTier > tier) invalid();
  // Only once-grants this phase: a reusable grant is bound to capability +
  // target + session only, not to the digests.
  if ((a?.grant ?? "once") !== "once") invalid();
  const grant: GrantRequest = "once";
  return { tier, minTier, grant };
}

export function approvalGate(binding: ProviderApi | undefined, opts: ApprovalGateOptions): ReleaseCapableGate | undefined {
  if (binding === undefined) return undefined;
  const client = approvalClient(binding, {
    ...(opts.isKnownApproval !== undefined ? { isKnownApproval: opts.isKnownApproval } : {}),
  });

  return {
    async require(input) {
      const caller = resolveCaller(opts.caller);
      const { tier, minTier, grant } = effectiveApproval(input.approval);
      // An entry that releases a secret must come with the release itself:
      // never an ordinary approval for a release operation.
      let wantsRelease: boolean;
      try {
        wantsRelease = typeof input.approval?.release === "function";
      } catch {
        throw new ApprovalUnavailable();
      }
      if (wantsRelease && input.release === undefined) throw new ApprovalUnavailable("approval-config-invalid");
      const rawRelease: unknown = input.release;
      let release: ReleaseRequest | undefined;
      if (rawRelease !== undefined) {
        // Papers Please refuses a release that resolves below tier 2
        // (`release_tier_floor`); refuse the configuration here first.
        if (tier < 2 || minTier < 2) throw new ApprovalUnavailable("approval-config-invalid");
        release = releaseOf(rawRelease);
      }
      const { requestDigest } = input;
      if (typeof requestDigest !== "string" || !DIGEST_HEX_RE.test(requestDigest)) throw new ApprovalUnavailable();
      let display: Display;
      let displayDigest: string;
      try {
        display = contractDisplay(input.display);
        displayDigest = await displayDigestHex(display, input.action);
      } catch {
        throw new ApprovalUnavailable();
      }
      const digests = { requestDigest, displayDigest };
      const target = { kind: input.target.kind, value: input.target.value };

      // Once the deadline has passed nothing further is started (no slot, no
      // new approval); an RPC already in flight cannot be cancelled.
      let late = false;
      let requestStarted = false;
      const work = rpcs();
      try {
        try {
          return await raceTimeout(work, APPROVAL_RPC_TIMEOUT_MS);
        } catch (e) {
          // CR finding 3: `requestApproval` went out before the deadline, so
          // the Worker may already be creating the approval and pushing it to
          // the user's phone. Denying here would leave that approval with
          // nobody awaiting it, so wait for the answer under its own guard:
          // the client bounds that RPC at 3 s, so `work` always settles, and
          // an answer that misses that guard is cancelled by the client.
          if (!requestStarted) throw e;
          return await work;
        }
      } catch (e) {
        late = true;
        // A redeem still in flight may consume a once-grant after the call
        // was denied: release it on Papers Please's record as not executed
        // (secrev-c4 F5). This covers a redeem that answers within its own
        // 3 s guard but after this shared deadline (e.g. after a slow hello).
        // A redeem that outlasts its own guard rejects `work`, so this handler
        // never sees it; `approvalClient.redeemGrant` releases that one
        // itself (PP-C1-1). Between them each late grant is reported once.
        work.then(
          (o) => {
            // Only a late grant can reach here: once `requestApproval` has
            // started, the wait above is on `work` itself, and the slot check
            // refuses to start one after the deadline. A late approval is
            // cancelled by `approvalClient.requestApproval` (CR finding 3).
            if (o.kind === "granted") void client.reportOutcome({ caller, grantId: o.grantId, outcome: "failed" });
          },
          () => {},
        );
        throw e instanceof ApprovalUnavailable ? e : new ApprovalUnavailable();
      }

      async function rpcs(): Promise<GateOutcome> {
        // Before the redeem: a Papers Please that cannot release must not
        // consume a grant for a call that would then fail.
        if (release !== undefined && !(await client.features()).has(RELEASE_FEATURE)) {
          throw new ApprovalUnavailable("release-unsupported");
        }
        const redeemed = await client.redeemGrant({
          caller,
          capability: input.capability,
          target,
          requestDigest,
          displayDigest,
        });
        if (redeemed.ok) {
          if (redeemed.mode !== "once") throw new ApprovalUnavailable();
          return { kind: "granted", grantId: redeemed.grantId, ...digests };
        }

        if (late) throw new ApprovalUnavailable();
        const takeSlot: unknown = input.takeSlot;
        if (typeof takeSlot !== "function") throw new ApprovalUnavailable("approval-config-invalid");
        let slot: unknown;
        try {
          slot = (takeSlot as () => unknown)();
        } catch {
          throw new ApprovalUnavailable();
        }
        if (slot !== true) return { kind: "one-per-run", ...digests };

        const req: ApprovalRequest = {
          caller,
          capability: input.capability,
          ...(input.category !== undefined ? { category: input.category } : {}),
          target,
          display,
          requestDigest,
          displayDigest,
          tier,
          minTier,
          grant,
          channel: "push",
          action: input.action,
          idempotencyKey: idempotencyKeyOf(requestDigest, displayDigest, caller.sessionRef),
          ...(release !== undefined ? { release: { ...release } } : {}),
        };
        requestStarted = true;
        const result = await client.requestApproval(req);
        if (result.status === "pending" && (result.action !== input.action || result.tier < minTier)) {
          // Not the approval asked for: deny, and cancel it so no push is left
          // for a call the model was told failed (secrev-cr F3; a known
          // approval is left alone, F1).
          void client.cancelApproval({ caller, approvalId: result.approvalId });
          throw new ApprovalUnavailable();
        }
        return { kind: "result", result, ...digests };
      }
    },

    async reportOutcome(a) {
      let caller: Caller;
      try {
        caller = resolveCaller(opts.caller);
      } catch {
        return;
      }
      await client.reportOutcome({
        caller,
        grantId: a.grantId,
        outcome: a.outcome,
        // Papers Please refuses anything but an HTTP status (status 0 = no response).
        ...(validUpstreamStatus(a.upstreamStatus) ? { upstreamStatus: a.upstreamStatus } : {}),
      });
    },

    async checkGrant(grantId) {
      const caller = resolveCaller(opts.caller);
      if (!isApprovalId(grantId)) throw new ApprovalUnavailable();
      try {
        // hello (on a cold isolate) and checkGrant share one deadline.
        return await raceTimeout(client.checkGrant({ caller, grantId }), APPROVAL_RPC_TIMEOUT_MS);
      } catch (e) {
        throw e instanceof ApprovalUnavailable ? e : new ApprovalUnavailable();
      }
    },

    async releaseGrants(grantIds) {
      let caller: Caller;
      try {
        caller = resolveCaller(opts.caller);
      } catch {
        return false;
      }
      // `undefined` = the whole session; see the interface for the rule.
      let ids: string[] | undefined;
      if (grantIds !== undefined) {
        try {
          if (Array.isArray(grantIds)) {
            const copy: unknown[] = [...(grantIds as readonly unknown[])];
            if (copy.length === 0) return true;
            if (copy.every((g) => isApprovalId(g))) {
              const unique = [...new Set(copy as string[])];
              if (unique.length <= MAX_RELEASE_GRANT_IDS) ids = unique;
            }
          }
        } catch {
          ids = undefined;
        }
      }
      return client.releaseGrants({ caller, ...(ids !== undefined ? { grantIds: ids } : {}) });
    },

    async getApproval(a) {
      const caller = resolveCaller(opts.caller);
      // One id rule everywhere (CR finding 6): `isApprovalId` is what
      // `checkRequestResult`, `ApprovalMemory` and `await_approval`'s input
      // schema accept, and the contract does not fix the format, so an id of
      // another shape (a ULID, a prefixed id) is asked about rather than
      // answered `not_found` for an approval that exists. An id that breaks
      // that rule Papers Please would refuse (which would read as
      // "unavailable", i.e. pending for ever), and no such approval can
      // exist, so answer `not_found` without an RPC.
      if (!isApprovalId(a.approvalId)) return { status: "not_found" };
      const waitOk = typeof a.waitMs === "number" && Number.isFinite(a.waitMs) && a.waitMs >= 0;
      return client.getApproval({
        caller,
        approvalId: a.approvalId,
        ...(waitOk ? { waitMs: a.waitMs } : {}),
      });
    },
  };
}
