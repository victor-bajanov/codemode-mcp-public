/**
 * The `await_approval` MCP tool (integration design §4.6 "what the model
 * sees"; plan Behaviour 12, decision 14) and the session's approval memory.
 *
 * Registered by the factory only with the `APPROVALS` binding and a session
 * principal. It runs on the host as an MCP tool: nothing here is reachable
 * from the sandbox, and it holds no binding of its own, only the gate's
 * `getApproval` (which carries the session's caller).
 *
 * What the model gets back is exactly `{ status, approvalId, action?,
 * expiresAt?, retryAfterSeconds?, next }`:
 * - `status` is one of the contract's states or `not_found`; anything else
 *   the Worker answers is `failed` (the client maps it).
 * - `approvalId` is the model's own input, echoed.
 * - `action` comes only from this session's memory of approvals it created
 *   (the host-built action sentence, §4.8), never from the Worker's answer
 *   or the model's input; absent after eviction.
 * - `expiresAt` and `retryAfterSeconds` are the client's validated copies.
 * - `next` is fixed text per status.
 * Never the display, the target, a URL or any upstream-derived text.
 *
 * The wait is bounded: `waitSeconds` is an integer 1..25 (default 20), so
 * `waitMs` ≤ 25 000 (the contract's bound), and the client races the RPC
 * against `waitMs + 5 s`. Any RPC failure answers `pending` with
 * `retryAfterSeconds: 5`; the error text is never surfaced. The count is
 * bounded too: per session, concurrent waits on one id share one RPC, and at
 * most AWAIT_MAX_IN_FLIGHT distinct ids are waited on at once.
 */
import { z } from "zod";
import { LIMITS, type GetApprovalResult } from "@papers-please/contract";
// One id rule everywhere (CR finding 6, secrev-cr F6): the client's.
import { APPROVAL_ID_MAX, isApprovalId } from "./client";
import { DIGEST_HEX_RE } from "./digest";

export const AWAIT_APPROVAL_TOOL_NAME = "await_approval";

export const AWAIT_APPROVAL_DESCRIPTION =
  "Wait for the user's decision on a request that `codemode.request` answered with `approval_pending`. " +
  "Pass `approvalId` from that result's `approval` object; `waitSeconds` (1-25, default 20) is how long to wait. " +
  "Returns `{ status, approvalId, action?, expiresAt?, retryAfterSeconds?, next }`: follow `next`. " +
  "On `approved`, send exactly the same request again in a new `execute` call. Docs: \"approvals\".";

export type AwaitApprovalStatus = GetApprovalResult["status"];

export const AWAIT_APPROVAL_NEXT: Readonly<Record<AwaitApprovalStatus, string>> = Object.freeze({
  pending:
    "Still waiting for the user's decision. Call await_approval again, or tell the user the request is waiting for their approval.",
  approved: "Send exactly the same request again.",
  denied: "The user declined. Do not request this again in this session; tell the user what you were trying to do.",
  expired: "The approval expired. Ask the user before sending the request again.",
  failed: "The approval could not be completed. Tell the user; do not retry automatically.",
  cancelled: "The approval was cancelled. Do not send the request again unless the user asks.",
  not_found: "There is no such approval in this session.",
});

export const AWAIT_WAIT_SECONDS = Object.freeze({ min: 1, max: 25, default: 20 });
/** `retryAfterSeconds` when the approval service could not be asked. */
export const AWAIT_FAILURE_RETRY_AFTER_SECONDS = 5;
/** Distinct approvals one session may wait on at once (secrev-c6 #3).
 *  Concurrent waits on one approvalId share one RPC; over this cap the
 *  answer is `pending` with `retryAfterSeconds: 5` and no RPC. */
export const AWAIT_MAX_IN_FLIGHT = 4;

export const awaitApprovalInputShape = {
  approvalId: z
    .string()
    .min(1)
    .max(APPROVAL_ID_MAX)
    .describe("The `approval.approvalId` from an `approval_pending` result."),
  waitSeconds: z
    .number()
    .int()
    .min(AWAIT_WAIT_SECONDS.min)
    .max(AWAIT_WAIT_SECONDS.max)
    .optional()
    .describe("How long to wait for the decision, 1-25 seconds (default 20)."),
};

export interface AwaitApprovalOutput {
  status: AwaitApprovalStatus;
  approvalId: string;
  action?: string;
  expiresAt?: string;
  retryAfterSeconds?: number;
  next: string;
}

/** Bound on each of the session memory's maps (oldest dropped first). One
 *  `execute` run creates at most a few approvals, so this is far above any
 *  real session and keeps a long-lived session DO's memory flat. */
export const APPROVAL_MEMORY_MAX = 256;

/**
 * Per-session, in-memory, best effort (plan Behaviour 12, decision 13): the
 * action sentence of each approval this session created, and the approval it
 * last created per `requestDigest` (for the audit `ref` and
 * `grant-display-changed`). Lost on Durable Object eviction; nothing reads it
 * to make a decision.
 */
export class ApprovalMemory {
  private readonly actions = new Map<string, string>();
  private readonly byRequest = new Map<string, { approvalId: string; displayDigest: string }>();

  get size(): number {
    return Math.max(this.actions.size, this.byRequest.size);
  }

  remember(approvalId: string, action: string, requestDigest: string, displayDigest: string): void {
    if (!isApprovalId(approvalId)) return;
    if (typeof action !== "string" || action === "" || action.length > LIMITS.action) return;
    if (typeof requestDigest !== "string" || !DIGEST_HEX_RE.test(requestDigest)) return;
    if (typeof displayDigest !== "string" || !DIGEST_HEX_RE.test(displayDigest)) return;
    setBounded(this.actions, approvalId, action);
    setBounded(this.byRequest, requestDigest, { approvalId, displayDigest });
  }

  actionOf(approvalId: string): string | undefined {
    return typeof approvalId === "string" ? this.actions.get(approvalId) : undefined;
  }

  recall(requestDigest: string): { approvalId: string; displayDigest: string } | undefined {
    const m = typeof requestDigest === "string" ? this.byRequest.get(requestDigest) : undefined;
    return m === undefined ? undefined : { ...m };
  }
}

function setBounded<V>(map: Map<string, V>, key: string, value: V): void {
  map.delete(key); // re-insert at the end: most recent
  map.set(key, value);
  while (map.size > APPROVAL_MEMORY_MAX) {
    const oldest = map.keys().next().value as string;
    map.delete(oldest);
  }
}

export interface AwaitApprovalDeps {
  /** The gate's `getApproval` (caller bound by the gate); throws on RPC failure. */
  getApproval(a: { approvalId: string; waitMs: number }): Promise<GetApprovalResult>;
  memory: Pick<ApprovalMemory, "actionOf">;
}

const STATUSES: ReadonlySet<string> = new Set(Object.keys(AWAIT_APPROVAL_NEXT));

function waitMsOf(waitSeconds: unknown): number {
  const s =
    typeof waitSeconds === "number" &&
    Number.isInteger(waitSeconds) &&
    waitSeconds >= AWAIT_WAIT_SECONDS.min &&
    waitSeconds <= AWAIT_WAIT_SECONDS.max
      ? waitSeconds
      : AWAIT_WAIT_SECONDS.default;
  return s * 1000;
}

/** The tool's handler. The MCP SDK validates the input against
 *  `awaitApprovalInputShape` first; this re-checks, and a malformed id is
 *  `not_found` without any RPC. */
export function createAwaitApproval(
  deps: AwaitApprovalDeps,
): (input: { approvalId: string; waitSeconds?: number }) => Promise<AwaitApprovalOutput> {
  // Per session (one handler per session DO): approvalId → the wait in flight.
  const inFlight = new Map<string, Promise<AwaitApprovalOutput>>();
  return async (input) => {
    const raw = input !== null && typeof input === "object" ? (input as { approvalId?: unknown }).approvalId : undefined;
    if (!isApprovalId(raw)) {
      return {
        status: "not_found",
        approvalId: typeof raw === "string" ? raw.slice(0, APPROVAL_ID_MAX) : "",
        next: AWAIT_APPROVAL_NEXT.not_found,
      };
    }
    const approvalId = raw;
    const waitMs = waitMsOf((input as { waitSeconds?: unknown }).waitSeconds);

    const shared = inFlight.get(approvalId);
    if (shared !== undefined) return { ...(await shared) };
    if (inFlight.size >= AWAIT_MAX_IN_FLIGHT) return retryLater(approvalId);
    const p = wait(approvalId, waitMs);
    inFlight.set(approvalId, p);
    try {
      return { ...(await p) };
    } finally {
      if (inFlight.get(approvalId) === p) inFlight.delete(approvalId);
    }
  };

  async function wait(approvalId: string, waitMs: number): Promise<AwaitApprovalOutput> {
    let r: GetApprovalResult;
    try {
      r = await deps.getApproval({ approvalId, waitMs });
    } catch {
      return retryLater(approvalId);
    }

    const status: AwaitApprovalStatus =
      r !== null && typeof r === "object" && typeof r.status === "string" && STATUSES.has(r.status)
        ? r.status
        : "failed";
    const out: AwaitApprovalOutput = { status, approvalId, next: AWAIT_APPROVAL_NEXT[status] };
    if (status === "not_found") return out;
    let action: string | undefined;
    try {
      action = deps.memory.actionOf(approvalId);
    } catch {
      action = undefined;
    }
    if (typeof action === "string") out.action = action;
    if (typeof r.expiresAt === "string") out.expiresAt = r.expiresAt;
    if (typeof r.retryAfterSeconds === "number") out.retryAfterSeconds = r.retryAfterSeconds;
    return out;
  }
}

function retryLater(approvalId: string): AwaitApprovalOutput {
  return {
    status: "pending",
    approvalId,
    retryAfterSeconds: AWAIT_FAILURE_RETRY_AFTER_SECONDS,
    next: AWAIT_APPROVAL_NEXT.pending,
  };
}
