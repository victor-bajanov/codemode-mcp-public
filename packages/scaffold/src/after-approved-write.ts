// Post-write check after an approved write (`SurfaceReviewEntry.
// afterApprovedWrite`; xero-approve-and-pay plan §10).
//
// The request handler calls `runAfterApprovedWrite` only after an approved
// write (in-band accept or gate grant) that the upstream answered 2xx. The
// hook may read (plain-allow GETs, at most MAX_UPSTREAM_LOOKUPS) and return
// warnings. This module turns whatever happened into either nothing or a
// list of warnings plus an audit code, and never throws: the write has
// already happened, so nothing here may turn its success into a failure.
// No hook text or lookup error text is ever carried, except the hook's own
// validated warnings (which the entry's contract says are fixed text).

import type { AfterApprovedWriteResult, ApprovedWrite, InspectEnv, InspectRequest, UpstreamLookup } from "@local/shared";
import { createUpstreamLookup, MAX_UPSTREAM_LOOKUPS } from "./upstream-lookup";
import type { HandleArgs } from "./request-handler";

/** Added when the check could not run or reported nothing after a failed
 *  read. Fixed text: the model reads it. */
export const AFTER_WRITE_UNVERIFIED_WARNING =
  "WARNING: the write was sent and the upstream accepted it, but this server could not verify it afterwards against " +
  "what the user approved (could not verify). Check the record in the upstream application before relying on it.";

export const AFTER_WRITE_MAX_WARNINGS = 5;
export const AFTER_WRITE_MAX_WARNING_LENGTH = 1000;
const REASON = /^[a-z0-9][a-z0-9-]{0,63}$/;
/** Audit codes the scaffold uses itself. */
const FAILED_REASON = "post-write-check-failed";
const DEFAULT_REASON = "post-write-warning";

type Hook = (
  req: InspectRequest,
  approved: ApprovedWrite,
  lookup: UpstreamLookup,
  env?: InspectEnv,
) => Promise<AfterApprovedWriteResult | undefined>;
type Handle = <P extends Record<string, unknown>>(args: HandleArgs<P>) => Promise<unknown>;

export interface AfterWriteOutcome {
  warnings: string[];
  reason: string;
}

/** Read the hook's result once. `undefined` = malformed. */
function snapshot(r: unknown): { warnings: string[]; reason: string | undefined } | undefined {
  if (r === undefined) return { warnings: [], reason: undefined };
  if (r === null || typeof r !== "object" || Array.isArray(r)) return undefined;
  const { warnings, reason } = r as { warnings?: unknown; reason?: unknown };
  const out: string[] = [];
  if (warnings !== undefined) {
    if (!Array.isArray(warnings) || warnings.length > AFTER_WRITE_MAX_WARNINGS) return undefined;
    for (const w of [...warnings] as unknown[]) {
      if (typeof w !== "string" || w === "" || w.length > AFTER_WRITE_MAX_WARNING_LENGTH) return undefined;
      out.push(w);
    }
  }
  return { warnings: out, reason: typeof reason === "string" && REASON.test(reason) ? reason : undefined };
}

/** How long the check may take after a successful write (review N1): past
 *  it the write's envelope goes back with the "could not verify" warning, so
 *  a slow read cannot hold a done write until the run's deadline. */
export const AFTER_WRITE_TIMEOUT_MS = 10_000;
const TIMEOUT_REASON = "post-write-check-timeout";

/** Run the hook after an approved 2xx write. Resolves to the warnings to add
 *  (with the audit code), or `undefined` when there are none, within
 *  `timeoutMs`. Never rejects. */
export async function runAfterApprovedWrite<P extends Record<string, unknown>>(
  args: HandleArgs<P>,
  handle: Handle,
  hook: Hook,
  req: InspectRequest,
  approved: ApprovedWrite,
  timeoutMs: number = AFTER_WRITE_TIMEOUT_MS,
): Promise<AfterWriteOutcome | undefined> {
  const failed: AfterWriteOutcome = { warnings: [AFTER_WRITE_UNVERIFIED_WARNING], reason: FAILED_REASON };
  let session: ReturnType<typeof createUpstreamLookup> | undefined;
  const work = (async (): Promise<AfterWriteOutcome | undefined> => {
    try {
      session = createUpstreamLookup(args, handle, MAX_UPSTREAM_LOOKUPS);
      let snap: ReturnType<typeof snapshot>;
      try {
        snap = snapshot(await hook(req, approved, session.lookup, args.env));
      } catch {
        snap = undefined;
      } finally {
        session.close();
      }
      // A lookup the hook fired without awaiting still counts.
      await session.settled();
      if (snap === undefined) return failed;
      if (snap.warnings.length > 0) return { warnings: snap.warnings, reason: snap.reason ?? DEFAULT_REASON };
      // A failed read the hook swallowed while reporting nothing is not a
      // verification: say so.
      return session.failed() ? failed : undefined;
    } catch {
      return failed;
    }
  })();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timedOut = new Promise<AfterWriteOutcome>((resolve) => {
    timer = setTimeout(
      () => resolve({ warnings: [AFTER_WRITE_UNVERIFIED_WARNING], reason: TIMEOUT_REASON }),
      timeoutMs,
    );
  });
  try {
    return await Promise.race([work, timedOut]);
  } finally {
    clearTimeout(timer);
    // Past the bound, refuse any further read; one in flight is bounded by
    // its own transfer controller.
    session?.close();
  }
}
