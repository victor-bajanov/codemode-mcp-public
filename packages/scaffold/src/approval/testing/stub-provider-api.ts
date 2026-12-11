/**
 * Test support: an in-process, scriptable `ProviderApi` standing in for the
 * Papers Please approvals Worker (plan decision 9). Exported for Cards 4, 6
 * and 10; never used outside tests.
 *
 * - Every argument and result is `structuredClone`d, as the RPC boundary
 *   would, and every call is recorded (`calls`) after cloning.
 * - Default behaviour follows the contract: `hello` serves contract 1;
 *   `requestApproval` runs an arrival check modelled on Papers Please's
 *   (`papers-please: invalid_request` on failure; see `checkRequestLikePapersPlease`),
 *   is idempotent by `idempotencyKey` while the approval is pending, and
 *   answers `pending`; `approve(id)` writes a once-grant bound to
 *   capability, target, session, principal and both digests, which the
 *   first matching `redeemGrant` consumes; `getApproval` answers
 *   `not_found` for another session's or principal's approval.
 * - Like the real Worker: `requestApproval` throws `papers-please: unsupported_tier`
 *   for tier 3 (plan decision 7); a reusable `grant` is refused loudly (not
 *   modelled: the scaffold never asks for one this phase); `getApproval` and
 *   `reportOutcome` throw `papers-please: invalid_request` for an id that is
 *   not 22 base64url characters, a negative or non-finite `waitMs`, or an
 *   `upstreamStatus` outside the integers 100..599. Once-grants expire 5
 *   minutes after `approve()` (`Date.now()`, so fake timers work).
 * - Release (browser provider plan, Card B): `hello().features` is
 *   `opts.hello.features` (default none). `requestApproval` with `release`
 *   is refused `invalid_request` unless the features include "release", the
 *   release is exactly `{ ref, version? }` passing `isReleaseRef` /
 *   `isReleaseVersion`, and is refused `papers-please: release_tier_floor`
 *   below tier 2 (tier or minTier). The approval keeps the request (so its
 *   `release`), and `approve()` copies `release` onto the grant.
 * - Like Papers Please's RPC: `checkGrant` refuses (`invalid_request`) a
 *   `grantId` that is not 22 base64url characters, and answers
 *   `{ valid: true, leaseSeconds: 15 }` for a redeemed, unexpired,
 *   unrevoked grant of the same principal and session, else
 *   `{ valid: false, leaseSeconds: 15 }`. `releaseGrants` refuses
 *   `grantIds` that is not an array, has more than 100 entries or an id
 *   failing that rule, and revokes that caller's grants (all, or the listed
 *   ids). A revoked grant is never redeemed. An idempotent re-send whose
 *   `release` differs from the pending approval's is `invalid_request`.
 * - `script(method, behaviour)` overrides a method: throw, delay, a fixed
 *   (possibly malformed) result, or a function. `once: true` applies it to
 *   the next call only.
 */
import {
  APPROVAL_CONTRACT,
  LIMITS,
  RELEASE_FEATURE,
  displayDigestHex,
  isReleaseRef,
  isReleaseVersion,
  type ApprovalRequest,
  type ApprovalState,
  type Caller,
  type CheckGrantArgs,
  type Display,
  type GetApprovalArgs,
  type GetApprovalResult,
  type HelloResult,
  type ProviderApi,
  type RedeemGrantArgs,
  type RedeemGrantResult,
  type ReleaseGrantsArgs,
  type ReportOutcomeArgs,
  type RequestResult,
} from "@papers-please/contract";
import { cleanDialogText } from "../../elicit";

export type StubMethod = keyof ProviderApi;

export interface StubCall {
  method: StubMethod;
  args: unknown;
}

export interface StubBehaviour {
  /** Thrown (after `delayMs`) instead of answering. */
  throws?: unknown;
  /** Answer after this many ms (fake timers advance it). */
  delayMs?: number;
  /** Never settles. */
  hang?: true;
  /** Answer with this value as is (it may be malformed on purpose). */
  returns?: unknown;
  /** Compute the answer from the (cloned) argument. */
  impl?: (args: unknown) => unknown;
  /** Apply to the next call only. */
  once?: true;
}

export interface StubApproval {
  approvalId: string;
  state: ApprovalState;
  request: ApprovalRequest;
  expiresAt: string;
}

interface StubGrant {
  grantId: string;
  approvalId: string;
  consumed: boolean;
  capability: string;
  targetKind: string;
  targetValue: string;
  sessionRef: string;
  principal: string;
  requestDigest: string;
  displayDigest: string;
  /** Milliseconds since the epoch. */
  expiresAt: number;
  /** The approved request's `release`, when it had one. */
  release?: { ref: string; version?: string };
  /** Set by `releaseGrants`. */
  revoked?: boolean;
}

/** Papers Please's lease for a released grant (`LEASE_SECONDS`). */
export const STUB_LEASE_SECONDS = 15;

/** A once-grant lives this long after approval (Papers Please §4.5). */
export const STUB_GRANT_TTL_MS = 5 * 60_000;
const ID_RE = /^[A-Za-z0-9_-]{22}$/;

const PP_INVALID = "papers-please: invalid_request";
const DIGEST_RE = /^[0-9a-f]{64}$/;
const SESSION_REF_RE = /^[0-9a-f]{16}$/;
const TARGET_KIND_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const LONE_SURROGATE = /\p{Cs}/u;
const D = LIMITS.display;

/** Papers Please's internal bound on the whole `query` string
 *  (`display/validate.ts` QUERY_MAX at 012d739). */
export const PP_QUERY_MAX = D.queryPairs * (D.factLabel + 1 + D.factValue) + (D.queryPairs - 1);

function bad(): never {
  throw new Error(PP_INVALID);
}

function cleanText(x: unknown, max: number): string {
  if (typeof x !== "string" || x.length > max || LONE_SURROGATE.test(x) || cleanDialogText(x) !== x) bad();
  return x;
}

function plain(x: unknown): x is Record<string, unknown> {
  if (typeof x !== "object" || x === null || Array.isArray(x)) return false;
  const proto = Object.getPrototypeOf(x) as unknown;
  return proto === Object.prototype || proto === null;
}

/** The Display arrival check, modelled on Papers Please's
 *  `display/validate.ts` (012d739). Throws `papers-please: invalid_request`. */
export function checkDisplayLikePapersPlease(d: unknown): void {
  if (!plain(d)) bad();
  if (cleanText(d.headline, D.headline) === "") bad();
  if (d.items !== undefined) {
    if (!Array.isArray(d.items) || d.items.length > D.items) bad();
    for (const i of d.items) cleanText(i, D.item);
  }
  if (d.requestLine !== undefined) cleanText(d.requestLine, D.requestLine);
  if (d.query !== undefined) {
    const q = cleanText(d.query, PP_QUERY_MAX);
    if (q !== "" && q.split("&").length > D.queryPairs) bad();
  }
  if (!plain(d.facts)) bad();
  const entries = Object.entries(d.facts);
  if (entries.length > D.facts) bad();
  for (const [label, value] of entries) {
    cleanText(label, D.factLabel);
    if (typeof value === "string") cleanText(value, D.factValue);
    else if (!(typeof value === "number" && Number.isFinite(value)) && typeof value !== "boolean") bad();
  }
  if (d.attachments !== undefined) cleanText(d.attachments, D.attachments);
  if (d.opaqueBody !== undefined) cleanText(d.opaqueBody, D.opaqueBody);
}

function checkCaller(c: unknown): Caller {
  if (!plain(c)) bad();
  if (cleanText(c.principal, LIMITS.principal) === "") bad();
  if (typeof c.sessionRef !== "string" || !SESSION_REF_RE.test(c.sessionRef)) bad();
  if (c.clientLabel !== undefined && cleanText(c.clientLabel, LIMITS.clientLabel) === "") bad();
  return c as unknown as Caller;
}

function checkTarget(t: unknown): void {
  if (!plain(t)) bad();
  if (typeof t.kind !== "string" || !TARGET_KIND_RE.test(t.kind)) bad();
  if (cleanText(t.value, LIMITS.targetValue) === "") bad();
}

function checkRelease(r: unknown, features: readonly string[]): void {
  if (!features.includes(RELEASE_FEATURE)) bad();
  if (!plain(r)) bad();
  for (const k of Object.keys(r)) if (k !== "ref" && k !== "version") bad();
  if (typeof r.ref !== "string" || !isReleaseRef(r.ref)) bad();
  if (r.version !== undefined && (typeof r.version !== "string" || !isReleaseVersion(r.version))) bad();
}

/** The `requestApproval` arrival check, modelled on Papers Please's
 *  `rpc/validate-request.ts` (012d739), including the `displayDigest`
 *  recomputation. Rejects with `papers-please: invalid_request`. A `release`
 *  is accepted only when `opts.features` holds "release" (default: none). */
export async function checkRequestLikePapersPlease(
  raw: unknown,
  opts: { features?: readonly string[] } = {},
): Promise<void> {
  if (!plain(raw)) bad();
  if (raw.channel !== "push") bad();
  if (raw.release !== undefined) checkRelease(raw.release, opts.features ?? []);
  const caller = checkCaller(raw.caller);
  if (cleanText(raw.capability, LIMITS.capability) === "") bad();
  if (raw.category !== undefined && cleanText(raw.category, 64) === "") bad();
  checkTarget(raw.target);
  for (const k of ["requestDigest", "displayDigest"] as const) {
    if (typeof raw[k] !== "string" || !DIGEST_RE.test(raw[k] as string)) bad();
  }
  const { tier, minTier } = raw;
  if (tier !== 1 && tier !== 2 && tier !== 3) bad();
  if (minTier !== 1 && minTier !== 2) bad();
  if ((minTier as number) > (tier as number)) bad();
  if (raw.grant !== "once") {
    if (!plain(raw.grant)) bad();
    const m = raw.grant.maxReuseSeconds;
    if (typeof m !== "number" || !Number.isSafeInteger(m) || m <= 0) bad();
  }
  if (raw.idempotencyKey !== `${raw.requestDigest as string}${raw.displayDigest as string}${caller.sessionRef}`) bad();
  if (raw.reason !== undefined && (typeof raw.reason !== "string" || raw.reason.length > LIMITS.reason)) bad();
  if (cleanText(raw.action, LIMITS.action) === "") bad();
  checkDisplayLikePapersPlease(raw.display);
  let digest: string;
  try {
    digest = await displayDigestHex(raw.display as Display, raw.action as string);
  } catch {
    bad();
  }
  if (digest !== raw.displayDigest) bad();
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

let counter = 0;
function newId(): string {
  // 22 base64url characters, like Papers Please's ids.
  counter++;
  return `stub${counter.toString(36)}`.padEnd(22, "x").slice(0, 22);
}

export interface StubOptions {
  hello?: HelloResult;
  /** `notified` on a `pending` result (default 1). */
  notified?: number;
  /** Approval page origin for `url` (default https://approve.example.test). */
  origin?: string;
}

export class StubProviderApi implements ProviderApi {
  readonly calls: StubCall[] = [];
  readonly approvals = new Map<string, StubApproval>();
  readonly grants: StubGrant[] = [];
  helloResult: HelloResult;
  notified: number;
  private readonly origin: string;
  private readonly scripts = new Map<StubMethod, StubBehaviour[]>();

  constructor(opts: StubOptions = {}) {
    this.helloResult = opts.hello ?? { contract: APPROVAL_CONTRACT, minContract: APPROVAL_CONTRACT, features: [] };
    this.notified = opts.notified ?? 1;
    this.origin = opts.origin ?? "https://approve.example.test";
  }

  /** Override `method`; `undefined` clears every override for it. */
  script(method: StubMethod, behaviour: StubBehaviour | undefined): this {
    if (behaviour === undefined) this.scripts.delete(method);
    else this.scripts.set(method, [...(this.scripts.get(method) ?? []), behaviour]);
    return this;
  }

  callsOf(method: StubMethod): unknown[] {
    return this.calls.filter((c) => c.method === method).map((c) => c.args);
  }

  /** The user approves: a once-grant bound to the approval's request. */
  approve(approvalId: string): void {
    const a = this.mustGet(approvalId);
    a.state = "approved";
    const r = a.request;
    this.grants.push({
      grantId: newId(),
      approvalId,
      consumed: false,
      capability: r.capability,
      targetKind: r.target.kind,
      targetValue: r.target.value,
      sessionRef: r.caller.sessionRef,
      principal: r.caller.principal,
      requestDigest: r.requestDigest,
      displayDigest: r.displayDigest,
      expiresAt: Date.now() + STUB_GRANT_TTL_MS,
      ...(r.release !== undefined ? { release: structuredClone(r.release) } : {}),
      revoked: false,
    });
  }

  decline(approvalId: string): void {
    this.mustGet(approvalId).state = "denied";
  }

  setState(approvalId: string, state: ApprovalState): void {
    this.mustGet(approvalId).state = state;
  }

  /** The most recently created approval id. */
  lastApprovalId(): string | undefined {
    return [...this.approvals.keys()].at(-1);
  }

  private mustGet(id: string): StubApproval {
    const a = this.approvals.get(id);
    if (!a) throw new Error(`stub: no approval ${id}`);
    return a;
  }

  private async run<T>(method: StubMethod, rawArgs: unknown, dflt: (args: unknown) => Promise<T> | T): Promise<T> {
    const args = rawArgs === undefined ? undefined : structuredClone(rawArgs);
    this.calls.push({ method, args });
    const queue = this.scripts.get(method);
    const b = queue?.[0];
    if (b?.once) queue!.shift();
    if (b?.hang) return new Promise<T>(() => {});
    if (b?.delayMs !== undefined) await sleep(b.delayMs);
    if (b && "throws" in b) throw b.throws;
    let out: unknown;
    if (b && "returns" in b) out = b.returns;
    else if (b?.impl) out = await b.impl(args);
    else out = await dflt(args);
    return (out === undefined ? undefined : structuredClone(out)) as T;
  }

  hello(): Promise<HelloResult> {
    return this.run("hello", undefined, () => this.helloResult);
  }

  requestApproval(req: ApprovalRequest): Promise<RequestResult> {
    return this.run("requestApproval", req, async (raw) => {
      const features = Array.isArray(this.helloResult.features) ? this.helloResult.features : [];
      await checkRequestLikePapersPlease(raw, { features });
      const r = raw as ApprovalRequest;
      if (r.tier === 3) throw new Error("papers-please: unsupported_tier");
      if (r.release !== undefined && (r.tier < 2 || r.minTier < 2)) throw new Error("papers-please: release_tier_floor");
      if (r.grant !== "once") throw new Error("stub: reusable grants are not modelled (the scaffold must not request one)");
      for (const a of this.approvals.values()) {
        if (a.state === "pending" && a.request.idempotencyKey === r.idempotencyKey &&
            a.request.caller.principal === r.caller.principal) {
          const was = a.request.release;
          const now = r.release;
          const same = was === undefined
            ? now === undefined
            : now !== undefined && was.ref === now.ref && was.version === now.version;
          if (!same) bad();
          return this.pendingOf(a);
        }
      }
      const approvalId = newId();
      const a: StubApproval = {
        approvalId,
        state: "pending",
        request: r,
        expiresAt: new Date(Date.now() + 10 * 60_000).toISOString(),
      };
      this.approvals.set(approvalId, a);
      return this.pendingOf(a);
    });
  }

  private pendingOf(a: StubApproval): RequestResult {
    return {
      status: "pending",
      approvalId: a.approvalId,
      action: a.request.action,
      expiresAt: a.expiresAt,
      tier: a.request.tier,
      url: `${this.origin}/r/${a.approvalId}`,
      notified: this.notified,
    };
  }

  getApproval(args: GetApprovalArgs): Promise<GetApprovalResult> {
    return this.run("getApproval", args, (raw) => {
      const g = raw as GetApprovalArgs;
      checkCaller(g.caller);
      if (typeof g.approvalId !== "string" || !ID_RE.test(g.approvalId)) bad();
      if (g.waitMs !== undefined && (typeof g.waitMs !== "number" || !Number.isFinite(g.waitMs) || g.waitMs < 0)) bad();
      const a = this.approvals.get(g.approvalId);
      if (!a || a.request.caller.sessionRef !== g.caller.sessionRef || a.request.caller.principal !== g.caller.principal) {
        return { status: "not_found" } as GetApprovalResult;
      }
      return { status: a.state, expiresAt: a.expiresAt };
    });
  }

  cancelApproval(args: { caller: Caller; approvalId: string }): Promise<{ status: ApprovalState | "not_found" }> {
    return this.run("cancelApproval", args, (raw) => {
      const c = raw as { caller: Caller; approvalId: string };
      checkCaller(c.caller);
      const a = this.approvals.get(c.approvalId);
      // Like `getApproval`: another session's or principal's is not found.
      if (!a || a.request.caller.sessionRef !== c.caller.sessionRef || a.request.caller.principal !== c.caller.principal) {
        return { status: "not_found" as const };
      }
      // Only a pending approval can be cancelled; a settled one keeps its state.
      if (a.state === "pending") a.state = "cancelled";
      return { status: a.state };
    });
  }

  redeemGrant(args: RedeemGrantArgs): Promise<RedeemGrantResult> {
    return this.run("redeemGrant", args, (raw) => {
      const r = raw as RedeemGrantArgs;
      const g = this.grants.find((x) =>
        !x.consumed &&
        !x.revoked &&
        Date.now() < x.expiresAt &&
        x.capability === r.capability &&
        x.targetKind === r.target.kind &&
        x.targetValue === r.target.value &&
        x.sessionRef === r.caller.sessionRef &&
        x.principal === r.caller.principal &&
        x.requestDigest === r.requestDigest &&
        x.displayDigest === r.displayDigest);
      if (!g) return { ok: false } as RedeemGrantResult;
      g.consumed = true;
      return {
        ok: true,
        grantId: g.grantId,
        mode: "once",
        expiresAt: new Date(Date.now() + 5 * 60_000).toISOString(),
        leaseSeconds: 15,
      } as RedeemGrantResult;
    });
  }

  checkGrant(args: CheckGrantArgs): Promise<{ valid: boolean; leaseSeconds: number }> {
    return this.run("checkGrant", args, (raw) => {
      const c = raw as CheckGrantArgs;
      checkCaller(c.caller);
      if (typeof c.grantId !== "string" || !ID_RE.test(c.grantId)) bad();
      const g = this.grants.find((x) => x.grantId === c.grantId);
      const valid = g !== undefined &&
        g.consumed &&
        !g.revoked &&
        Date.now() < g.expiresAt &&
        g.sessionRef === c.caller.sessionRef &&
        g.principal === c.caller.principal;
      return { valid, leaseSeconds: STUB_LEASE_SECONDS };
    });
  }

  releaseGrants(args: ReleaseGrantsArgs): Promise<void> {
    return this.run("releaseGrants", args, (raw) => {
      const r = raw as ReleaseGrantsArgs;
      checkCaller(r.caller);
      if (r.grantIds !== undefined) {
        if (!Array.isArray(r.grantIds) || r.grantIds.length > 100) bad();
        for (const g of r.grantIds) if (typeof g !== "string" || !ID_RE.test(g)) bad();
      }
      for (const g of this.grants) {
        if (g.sessionRef !== r.caller.sessionRef || g.principal !== r.caller.principal) continue;
        if (r.grantIds !== undefined && !r.grantIds.includes(g.grantId)) continue;
        g.revoked = true;
      }
      return undefined;
    });
  }

  reportOutcome(args: ReportOutcomeArgs): Promise<void> {
    return this.run("reportOutcome", args, (raw) => {
      const o = raw as ReportOutcomeArgs;
      checkCaller(o.caller);
      if (typeof o.grantId !== "string" || !ID_RE.test(o.grantId)) bad();
      if (o.outcome !== "executed" && o.outcome !== "failed") bad();
      const st = o.upstreamStatus;
      if (st !== undefined && (typeof st !== "number" || !Number.isInteger(st) || st < 100 || st > 599)) bad();
      return undefined;
    });
  }
}

export function createStubProviderApi(opts?: StubOptions): StubProviderApi {
  return new StubProviderApi(opts);
}
