// Per-run guard: stop later writes after a gate (run-guard plan, §1-§6).
//
// In one execute run, the first gated call whose approval does not end in
// "accepted" stops the run. After that, every later upstream call whose
// surface-review entry is not `standard_read` resolves to a fixed refusal
// envelope instead of being sent. The envelope lists what sandbox code in
// this run already sent (operation id, method, upstream status only), so the
// model can check current state before repeating anything.
//
// Pure and without I/O. State lives in a module-level WeakMap keyed by the
// run's `runKey` (staging/gate-dep.ts `RunContext`), so it dies with the run.
// A call with no run key gets no guard: each such call is its own run.

import type { SurfaceReviewEntry } from "@local/shared";

/** Error code on the refusal envelope's single error. */
export const APPROVAL_RUN_STOPPED_CODE = "approval_run_stopped";

/** Fixed, host-authored refusal text. Never interpolated. */
export const APPROVAL_RUN_STOPPED_MESSAGE =
  "Not sent: an earlier request in this run needs approval (or was declined), so later changes in this run are stopped. Requests already sent in this run may have changed state; do not repeat them without first checking the current state.";

/** One upstream request sandbox code actually sent in this run. Holds no path
 *  parameters, query or body. `status` is 0 when the send threw or had not
 *  been answered when the envelope was made; either way it may have changed
 *  state. */
export interface SentRequest {
  operationId: string;
  method: string;
  status: number;
}

/** The normal result envelope, as returned for a refused call. */
export interface RefusalEnvelope {
  success: false;
  status: 0;
  result: null;
  errors: [{ code: typeof APPROVAL_RUN_STOPPED_CODE; message: string }];
  sentEarlier: SentRequest[];
}

export interface RunGuard {
  /** Record a request at dispatch, in send order, with status 0; the
   *  returned updater sets its status once the upstream answers. */
  beginSent(sent: Omit<SentRequest, "status">): (status: number) => void;
  /** Stop the run: later non-read calls are refused. Idempotent. */
  stop(): void;
  readonly stopped: boolean;
  /** A fresh refusal envelope. `sentEarlier` is a copy: later updates (new
   *  `beginSent` entries or their status updaters) do not change an envelope
   *  already returned, and a caller cannot change the guard through it. */
  refusal(): RefusalEnvelope;
}

class RunGuardImpl implements RunGuard {
  #stopped = false;
  readonly #sent: SentRequest[] = [];

  get stopped(): boolean {
    return this.#stopped;
  }

  beginSent({ operationId, method }: Omit<SentRequest, "status">): (status: number) => void {
    const entry: SentRequest = { operationId, method, status: 0 };
    this.#sent.push(entry);
    return (status) => {
      entry.status = status;
    };
  }

  stop(): void {
    this.#stopped = true;
  }

  refusal(): RefusalEnvelope {
    return {
      success: false,
      status: 0,
      result: null,
      errors: [{ code: APPROVAL_RUN_STOPPED_CODE, message: APPROVAL_RUN_STOPPED_MESSAGE }],
      sentEarlier: this.#sent.map(({ operationId, method, status }) => ({ operationId, method, status })),
    };
  }
}

const GUARDS = new WeakMap<object, RunGuard>();

/** The guard for this run, created on first use. `undefined` key, no guard. */
export function runGuardFor(runKey: object | undefined): RunGuard | undefined {
  if (runKey === undefined) return undefined;
  let guard = GUARDS.get(runKey);
  if (!guard) {
    guard = new RunGuardImpl();
    GUARDS.set(runKey, guard);
  }
  return guard;
}

/** True only for an entry tagged `standard_read`. A missing category counts as
 *  a write (fail closed). Uses the entry's static category, not one an
 *  inspector adjusted. */
export function isRead(entry: SurfaceReviewEntry): boolean {
  return entry.category === "standard_read";
}
