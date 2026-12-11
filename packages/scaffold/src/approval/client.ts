/**
 * The `APPROVALS` binding wrapper (plan Behaviour 10, 11; integration design
 * §4.3, §4.4). Fail closed:
 *
 * - `hello()` once per isolate per binding object (WeakMap); success is
 *   cached, failure is not. Accepted iff `minContract ≤ APPROVAL_CONTRACT ≤
 *   contract`; otherwise `ApprovalUnavailable("approval-contract-mismatch")`.
 * - `hello`, `redeemGrant` and `requestApproval` race a 3 s timeout;
 *   `getApproval` races `waitMs + 5 s`.
 * - Every throw or timeout becomes `ApprovalUnavailable`, whose message is
 *   fixed text. The thrown message is read only to pick an audit reason
 *   (`papers-please: registry_mismatch` → `provider-registry-mismatch`,
 *   `papers-please: contract_mismatch` → `approval-contract-mismatch`); it
 *   never reaches the model or a log (plan decision 15).
 * - Results are validated and copied field by field: an unknown or
 *   malformed `requestApproval`/`redeemGrant` answer is unavailable; an
 *   unknown `getApproval` status is `failed`. Nothing the Worker adds beyond
 *   the contract's fields is passed on.
 * - `reportOutcome` and `cancelApproval` never reject and their answers are
 *   never read.
 * - A `redeemGrant` answer that grants but is not usable — it arrived after
 *   the 3 s guard, or it failed the checks on another field — is reported
 *   `failed`: Papers Please consumed the grant, and the call was denied with
 *   nothing sent. That read is deliberately loose (`ok: true` with a
 *   well-formed `grantId`, nothing else), so an answer malformed elsewhere
 *   still releases the grant.
 * - A `requestApproval` answer that arrives after the 3 s guard and is
 *   `pending` is cancelled (`cancelApproval`), so no push is left for a call
 *   the model was told was unavailable — unless the session already surfaced
 *   that approval (`isKnownApproval`, checked inside `cancelApproval`).
 * - A binding that is not an object or function is unavailable.
 * - `hello().features` is cached with the range check (`features()`); a
 *   value that is not an array of strings announces nothing.
 * - `checkGrant` (after `hello`, 3 s guard) answers `valid: true` only for
 *   `valid === true` with an integer `leaseSeconds` of 1..300; `valid: false`
 *   is `{ valid: false, leaseSeconds: 0 }`; anything else is unavailable.
 * - `releaseGrants` never rejects, makes no `hello()`, and reads no answer;
 *   it resolves whether the RPC settled without a throw inside its guard.
 */
import {
  APPROVAL_CONTRACT,
  LIMITS,
  type ApprovalRequest,
  type ApprovalState,
  type CancelApprovalArgs,
  type CheckGrantArgs,
  type GetApprovalArgs,
  type GetApprovalResult,
  type ProviderApi,
  type RedeemGrantArgs,
  type RedeemGrantResult,
  type ReleaseGrantsArgs,
  type ReportOutcomeArgs,
  type RequestResult,
} from "@papers-please/contract";
import { cleanDialogText, raceTimeout } from "../elicit";

export const APPROVAL_RPC_TIMEOUT_MS = 3_000;
/** `getApproval` RPC timeout = `waitMs` + this. */
export const AWAIT_RPC_GRACE_MS = 5_000;

export type ApprovalUnavailableReason =
  | "provider-registry-mismatch"
  | "approval-contract-mismatch"
  | "no-principal"
  /** A principal, but no session reference: no approval can belong to this
   *  session, and `await_approval` is not registered (CR finding 7). */
  | "no-session-ref"
  | "approval-config-invalid"
  /** A secret release was asked of a Papers Please whose `hello().features`
   *  does not announce "release" (it would refuse the request). */
  | "release-unsupported";

/** The approval service cannot be used for this call: deny. The message is
 *  fixed; `reason` is for the audit line only. */
export class ApprovalUnavailable extends Error {
  readonly reason: ApprovalUnavailableReason | undefined;
  constructor(reason?: ApprovalUnavailableReason) {
    super("approval service unavailable");
    this.name = "ApprovalUnavailable";
    this.reason = reason;
  }
}

/** A validated `checkGrant` answer. */
export interface GrantCheck {
  valid: boolean;
  /** Seconds until the next check is due; 0 when `valid` is false. */
  leaseSeconds: number;
}

/** The longest lease a `checkGrant` answer may announce (Papers Please uses
 *  15 s). A longer one is malformed: a revocation would go unseen too long. */
export const MAX_GRANT_LEASE_SECONDS = 300;

export interface ApprovalClient {
  /** The features `hello()` announced (after the contract range check);
   *  throws `ApprovalUnavailable` like every other call. */
  features(): Promise<ReadonlySet<string>>;
  requestApproval(req: ApprovalRequest): Promise<RequestResult>;
  redeemGrant(args: RedeemGrantArgs): Promise<RedeemGrantResult>;
  getApproval(args: GetApprovalArgs): Promise<GetApprovalResult>;
  reportOutcome(args: ReportOutcomeArgs): Promise<void>;
  /** Throws `ApprovalUnavailable` on a throw, a timeout or a malformed
   *  answer: `valid: true` comes only from `valid === true` with an integer
   *  `leaseSeconds` in 1..`MAX_GRANT_LEASE_SECONDS`. */
  checkGrant(args: CheckGrantArgs): Promise<GrantCheck>;
  /** Never rejects, makes no `hello()`, reads no answer. Resolves `true`
   *  when the RPC settled without a throw inside the 3 s guard, `false` on a
   *  throw (synchronous or not) or a timeout. */
  releaseGrants(args: ReleaseGrantsArgs): Promise<boolean>;
  /** Fire and forget: never rejects, and the answer is never read. Skipped
   *  (no RPC) for an approval the session already surfaced to the model
   *  (`isKnownApproval`): Papers Please answers an identical re-send with
   *  the live approval's own id, and cancelling it would destroy the
   *  approval the user is about to give (secrev-cr F1). */
  cancelApproval(args: CancelApprovalArgs): Promise<void>;
}

export interface ApprovalClientOptions {
  /** True for an approval id this session already surfaced to the model
   *  (the session's approval memory). A throw counts as known: when in
   *  doubt, an approval is left alive rather than cancelled. */
  isKnownApproval?: (approvalId: string) => boolean;
}

const REFUSAL_REASONS: Readonly<Record<string, ApprovalUnavailableReason>> = {
  "papers-please: registry_mismatch": "provider-registry-mismatch",
  "papers-please: contract_mismatch": "approval-contract-mismatch",
};

function reasonOf(e: unknown): ApprovalUnavailableReason | undefined {
  if (e instanceof ApprovalUnavailable) return e.reason;
  try {
    if (e instanceof Error && typeof e.message === "string" && Object.hasOwn(REFUSAL_REASONS, e.message)) {
      return REFUSAL_REASONS[e.message];
    }
  } catch {
    // a hostile error object: no reason
  }
  return undefined;
}

async function guarded<T>(call: () => Promise<T>, ms: number): Promise<T> {
  try {
    // `call()` may throw synchronously; keep it inside the try.
    return await raceTimeout(Promise.resolve().then(call), ms);
  } catch (e) {
    throw new ApprovalUnavailable(reasonOf(e));
  }
}

/** The features of a cached, in-range `hello()`. */
const helloCache = new WeakMap<object, Promise<ReadonlySet<string>>>();

/** At most this many feature strings are read from `hello().features`. */
const MAX_FEATURES = 64;

/** `hello().features` as a set of exact strings. Anything but an array of
 *  strings announces nothing (a feature is only ever used when announced). */
function featuresOf(h: unknown): ReadonlySet<string> {
  const out = new Set<string>();
  try {
    const f = (h as { features?: unknown }).features;
    if (!Array.isArray(f)) return out;
    for (const x of f.slice(0, MAX_FEATURES)) if (typeof x === "string") out.add(x);
  } catch {
    // a hostile answer object: no features
    out.clear();
  }
  return out;
}

function inRange(h: unknown): boolean {
  if (typeof h !== "object" || h === null) return false;
  const { contract, minContract } = h as { contract?: unknown; minContract?: unknown };
  return (
    Number.isInteger(contract) &&
    Number.isInteger(minContract) &&
    (minContract as number) <= APPROVAL_CONTRACT &&
    APPROVAL_CONTRACT <= (contract as number)
  );
}

function ensureHello(binding: ProviderApi): Promise<ReadonlySet<string>> {
  // A misdeclared binding (e.g. `APPROVALS` under `vars`: a string) cannot
  // key the WeakMap; deny before a promise is created that nobody handles.
  if ((typeof binding !== "object" && typeof binding !== "function") || binding === null) {
    return Promise.reject(new ApprovalUnavailable());
  }
  const cached = helloCache.get(binding);
  if (cached) return cached;
  const p = guarded(() => binding.hello(), APPROVAL_RPC_TIMEOUT_MS).then((h) => {
    if (!inRange(h)) throw new ApprovalUnavailable("approval-contract-mismatch");
    return featuresOf(h);
  });
  helloCache.set(binding, p);
  p.catch(() => {
    if (helloCache.get(binding) === p) helloCache.delete(binding);
  });
  return p;
}

function bad(): never {
  throw new ApprovalUnavailable();
}

/** A non-empty string of at most `max` units that `cleanDialogText` leaves
 *  unchanged (these reach the model in the envelope). */
function str(x: unknown, max = 2048): string {
  if (typeof x !== "string" || x === "" || x.length > max || cleanDialogText(x) !== x) bad();
  return x;
}

/** The one approval-id rule (CR finding 6): a non-empty string of at most
 *  128 UTF-16 units that `cleanDialogText` leaves unchanged — exactly what
 *  `checkRequestResult` accepts from the Worker, what `ApprovalMemory`
 *  keeps and what `await_approval`'s input schema admits. The contract does
 *  not fix the format, so a ULID or a prefixed id works end to end. */
export const APPROVAL_ID_MAX = 128;
export function isApprovalId(x: unknown): x is string {
  return typeof x === "string" && x !== "" && x.length <= APPROVAL_ID_MAX && cleanDialogText(x) === x;
}
/** A grant id is held to the same rule (`checkRedeemResult` reads it with
 *  `str(…, 128)`). */
const isGrantId = isApprovalId;

/** The grant id of a raw `redeemGrant` answer that granted, read loosely (no
 *  full re-validation, CR finding 5): `ok === true` with a well-formed
 *  `grantId` means Papers Please consumed a once-grant, whatever the rest of
 *  the answer looks like, so there is something to release. An id that is
 *  not a clean string of 1-128 units identifies no grant. */
function consumedGrantId(raw: unknown): string | undefined {
  try {
    if (typeof raw !== "object" || raw === null) return undefined;
    const r = raw as { ok?: unknown; grantId?: unknown };
    // Bounded and clean like `checkRedeemResult`'s grant id (secrev-cr F5):
    // an id that breaks that rule is sent nowhere, not even back.
    return r.ok === true && isGrantId(r.grantId) ? r.grantId : undefined;
  } catch {
    // a hostile answer object
    return undefined;
  }
}

/** The `approvalId` of a raw `pending` answer, read loosely (no full
 *  re-validation): what a late `requestApproval` left behind to cancel. */
function pendingApprovalId(raw: unknown): string | undefined {
  try {
    if (typeof raw !== "object" || raw === null) return undefined;
    const r = raw as { status?: unknown; approvalId?: unknown };
    return r.status === "pending" && isApprovalId(r.approvalId) ? r.approvalId : undefined;
  } catch {
    // a hostile answer object
    return undefined;
  }
}

/** An absolute `https:` URL (these are links the model may show the user). */
function httpsUrl(x: unknown): string {
  const s = str(x);
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return bad();
  }
  if (u.protocol !== "https:") bad();
  return s;
}

function nonNegInt(x: unknown): number {
  if (typeof x !== "number" || !Number.isSafeInteger(x) || x < 0) bad();
  return x;
}

function record(x: unknown): Record<string, unknown> {
  if (typeof x !== "object" || x === null || Array.isArray(x)) bad();
  return x as Record<string, unknown>;
}

function checkRequestResult(raw: unknown): RequestResult {
  const r = record(raw);
  switch (r.status) {
    case "pending": {
      const tier = r.tier;
      if (tier !== 1 && tier !== 2 && tier !== 3) bad();
      return {
        status: "pending",
        approvalId: str(r.approvalId, APPROVAL_ID_MAX),
        action: str(r.action, LIMITS.action),
        expiresAt: str(r.expiresAt, 64),
        tier,
        url: httpsUrl(r.url),
        notified: nonNegInt(r.notified),
      };
    }
    case "link_required":
      return {
        status: "link_required",
        linkUrl: httpsUrl(r.linkUrl),
        userCode: str(r.userCode, 64),
        expiresAt: str(r.expiresAt, 64),
      };
    case "not_enrolled":
      return { status: "not_enrolled", enrolUrl: httpsUrl(r.enrolUrl) };
    case "cooling_down":
    case "rate_limited":
    case "session_locked":
      return { status: r.status, retryAfterSeconds: nonNegInt(r.retryAfterSeconds) };
    default:
      return bad();
  }
}

function checkRedeemResult(raw: unknown): RedeemGrantResult {
  const r = record(raw);
  if (r.ok === false) return { ok: false };
  if (r.ok !== true) bad();
  const mode = r.mode;
  if (mode !== "once" && mode !== "reusable") bad();
  return {
    ok: true,
    grantId: str(r.grantId, 128),
    mode,
    expiresAt: str(r.expiresAt, 64),
    leaseSeconds: nonNegInt(r.leaseSeconds),
  };
}

function checkGrantResult(raw: unknown): GrantCheck {
  const r = record(raw);
  const valid = r.valid;
  // A revocation needs no lease: nothing else is read from it.
  if (valid === false) return { valid: false, leaseSeconds: 0 };
  if (valid !== true) bad();
  const l = r.leaseSeconds;
  if (typeof l !== "number" || !Number.isSafeInteger(l) || l < 1 || l > MAX_GRANT_LEASE_SECONDS) bad();
  return { valid: true, leaseSeconds: l };
}

const APPROVAL_STATES: ReadonlySet<string> = new Set<ApprovalState | "not_found">([
  "pending", "approved", "denied", "expired", "failed", "cancelled", "not_found",
]);

function checkGetResult(raw: unknown): GetApprovalResult {
  if (typeof raw !== "object" || raw === null) return { status: "failed" };
  const r = raw as Record<string, unknown>;
  if (typeof r.status !== "string" || !APPROVAL_STATES.has(r.status)) return { status: "failed" };
  const out: GetApprovalResult = { status: r.status as GetApprovalResult["status"] };
  if (typeof r.expiresAt === "string" && r.expiresAt.length <= 64 && cleanDialogText(r.expiresAt) === r.expiresAt) {
    out.expiresAt = r.expiresAt;
  }
  if (typeof r.retryAfterSeconds === "number" && Number.isSafeInteger(r.retryAfterSeconds) && r.retryAfterSeconds >= 0) {
    out.retryAfterSeconds = r.retryAfterSeconds;
  }
  return out;
}

export function approvalClient(binding: ProviderApi, opts: ApprovalClientOptions = {}): ApprovalClient {
  const known = (approvalId: string): boolean => {
    try {
      return opts.isKnownApproval?.(approvalId) === true;
    } catch {
      return true;
    }
  };
  const client: ApprovalClient = {
    features() {
      return ensureHello(binding);
    },
    async checkGrant(args) {
      await ensureHello(binding);
      return guarded(async () => checkGrantResult(await binding.checkGrant(args)), APPROVAL_RPC_TIMEOUT_MS);
    },
    async releaseGrants(args) {
      try {
        await guarded(() => binding.releaseGrants(args), APPROVAL_RPC_TIMEOUT_MS);
        return true;
      } catch {
        // never rejects: grants expire on their own (once-grant TTL)
        return false;
      }
    },
    async requestApproval(req) {
      await ensureHello(binding);
      let raw: Promise<unknown> | undefined;
      try {
        // The check runs inside `guarded`: a throw while reading the answer is unavailable too.
        return await guarded(
          async () => checkRequestResult(await (raw = binding.requestApproval(req))),
          APPROVAL_RPC_TIMEOUT_MS,
        );
      } catch (e) {
        // CR finding 3: the Worker may answer after this guard gave up and so
        // have created an approval the model was told was unavailable — a push
        // on the user's phone nobody awaits. Cancel it (fire and forget); the
        // call stays denied.
        if (raw !== undefined) {
          Promise.resolve(raw)
            .then((r) => {
              const id = pendingApprovalId(r);
              if (id !== undefined) void client.cancelApproval({ caller: req.caller, approvalId: id });
            })
            .catch(() => {});
        }
        throw e;
      }
    },
    async redeemGrant(args) {
      await ensureHello(binding);
      let raw: Promise<unknown> | undefined;
      try {
        return await guarded(async () => checkRedeemResult(await (raw = binding.redeemGrant(args))), APPROVAL_RPC_TIMEOUT_MS);
      } catch (e) {
        // PP-C1-1: the Worker may still answer after this guard gave up and
        // so consume a grant the caller never learns of. Release it on Papers
        // Please's record as not executed. The same applies to an answer that
        // settled in time but failed the checks on some other field (a
        // non-integer `leaseSeconds`, an `expiresAt` the cleaner would
        // change): the grant was consumed all the same, so it is read
        // loosely here rather than re-validated (CR finding 5).
        if (raw !== undefined) {
          Promise.resolve(raw).then(
            (r) => {
              const grantId = consumedGrantId(r);
              if (grantId !== undefined) void client.reportOutcome({ caller: args.caller, grantId, outcome: "failed" });
            },
          ).catch(() => {});
        }
        throw e;
      }
    },
    async getApproval(args) {
      await ensureHello(binding);
      const waitMs = typeof args.waitMs === "number" && Number.isFinite(args.waitMs) ? Math.max(0, args.waitMs) : 0;
      return guarded(async () => checkGetResult(await binding.getApproval(args)), waitMs + AWAIT_RPC_GRACE_MS);
    },
    async reportOutcome(args) {
      try {
        await guarded(() => binding.reportOutcome(args), APPROVAL_RPC_TIMEOUT_MS);
      } catch {
        // fire and forget: the grant was already consumed; nothing to undo
      }
    },
    async cancelApproval(args) {
      if (known(args.approvalId)) return;
      try {
        // The answer is a state the model never sees: read nothing from it.
        await guarded(() => binding.cancelApproval(args), APPROVAL_RPC_TIMEOUT_MS);
      } catch {
        // fire and forget: the call is denied either way
      }
    },
  };
  return client;
}
