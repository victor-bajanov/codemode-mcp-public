// Host-side upstream read for `SurfaceReviewEntry.inspectUpstream` (F1-2b)
// and `SurfaceReviewEntry.displayUpstream`.
//
// The only power the hook gets is a GET of a plain-allow read, sent through
// the same request handler as any sandbox request (path guards, query
// policy, audit line, no redirects), at most MAX_UPSTREAM_LOOKUPS times per
// outer request (an entry may raise that with `upstreamLookupLimit`, up to
// MAX_UPSTREAM_LOOKUP_LIMIT). Every refusal throws before any fetch, and any throw marks
// the session failed. For `inspectUpstream` the request handler then denies
// the write whatever the hook returned (fail closed). For `displayUpstream` a
// throw is the hook's to catch (it may show less); a failed session does not
// void its result, only a throw out of the hook or a malformed result does.

import type { UpstreamLookup, UpstreamLookupResult } from "@local/shared";
import { matchOperation } from "./path-matcher";
import { ToolError } from "./elicit";
import type { HandleArgs } from "./request-handler";

export const MAX_UPSTREAM_LOOKUPS = 4;
/** The most an entry's `upstreamLookupLimit` may ask for. Equal to
 *  MAX_DIALOG_ITEMS: a hook that reads one record per dialog item never
 *  needs more. Each lookup is a subrequest of the same Worker invocation. */
export const MAX_UPSTREAM_LOOKUP_LIMIT = 25;

/** The lookup budget an entry's `upstreamLookupLimit` asks for: the default
 *  when unset, `undefined` when the value is not an integer in range. */
export function resolveUpstreamLookupLimit(value: unknown): number | undefined {
  if (value === undefined) return MAX_UPSTREAM_LOOKUPS;
  if (typeof value !== "number" || !Number.isInteger(value)) return undefined;
  return value >= 1 && value <= MAX_UPSTREAM_LOOKUP_LIMIT ? value : undefined;
}

/** An error the session raised itself: fixed, host-authored text with no
 *  lookup path, query or upstream content in it, so the request handler may
 *  name it to the caller. Every other error is reported without its text. */
export class UpstreamLookupError extends ToolError {
  constructor(message: string) {
    super(message);
    this.name = "UpstreamLookupError";
  }
}

export interface UpstreamLookupSession {
  /** What the hook receives. */
  lookup: UpstreamLookup;
  /** True once any lookup threw (refused, failed, aborted). */
  failed(): boolean;
  /** Refuse every later lookup (called once the hook has settled). */
  close(): void;
  /** Resolves once every lookup started so far has settled (a hook may
   *  fire one without awaiting it); check `failed()` after this. */
  settled(): Promise<void>;
}

type Handle = <P extends Record<string, unknown>>(args: HandleArgs<P>) => Promise<unknown>;

/** One session per outer request. `handle` is `handleUpstreamRequest`
 *  (passed in to keep this module free of an import cycle). `limit` is the
 *  number of lookups allowed (see `resolveUpstreamLookupLimit`). */
export function createUpstreamLookup<P extends Record<string, unknown>>(
  args: HandleArgs<P>,
  handle: Handle,
  limit: number = MAX_UPSTREAM_LOOKUPS,
): UpstreamLookupSession {
  let count = 0;
  let failed = false;
  let closed = false;
  const pending = new Set<Promise<unknown>>();

  const refuse = (message: string): never => {
    throw new UpstreamLookupError(message);
  };

  const run = async (path: string, query?: Record<string, string>): Promise<UpstreamLookupResult> => {
    try {
      if (closed) refuse("upstream lookup refused: the inspection that owned it has finished");
      if (typeof path !== "string") refuse("upstream lookup needs a string path");
      count += 1;
      if (count > limit) {
        refuse(`upstream lookup refused: at most ${limit} reads per request`);
      }
      if (args.signal?.aborted) refuse("upstream lookup refused: this execution passed its host-side deadline");
      const match = matchOperation(args.spec, "GET", path);
      const entry = match ? args.surfaceReview[match.op.operationId] : undefined;
      if (
        !match ||
        !entry ||
        entry.decision !== "allow" ||
        entry.inspect !== undefined ||
        entry.inspectUpstream !== undefined
      ) {
        refuse("upstream lookup refused: the path is not a plain-allow read");
      }
      // The nested request is a bare GET: no staging, no gate (it is small
      // and never returned to the sandbox), the caller's signal and creds.
      // No run key either: the host sent it, not sandbox code, so the run
      // guard neither records nor refuses it (run-guard plan §4). The key's
      // only other use is the transfer gate, already dropped here.
      const {
        ctx: _ctx,
        runKey: _runKey,
        transferGate: _gate,
        gateLease: _lease,
        stagingStore: _store,
        openStaged: _open,
        ...inner
      } = args;
      // `upstreamLookup` tells a provider transport this send is the host's
      // own read (`TransportMeta.lookup`, browser provider plan §2.3); only
      // this line sets it.
      const res = (await handle({
        ...inner,
        upstreamLookup: true,
        ctx: { method: "GET", path, ...(query !== undefined ? { query } : {}), bypassTruncate: true },
      })) as { status: number; result: unknown };
      return { status: res.status, body: res.result };
    } catch (err) {
      failed = true;
      // The nested transfer controller words its abort for staged files.
      if (err instanceof ToolError && !(err instanceof UpstreamLookupError)) {
        if (err.message.startsWith("staged transfer timed out")) refuse("upstream lookup timed out");
        if (err.message.startsWith("staged transfer aborted")) {
          refuse("upstream lookup aborted: this execution passed its host-side deadline");
        }
      }
      throw err;
    }
  };

  const get = (path: string, query?: Record<string, string>): Promise<UpstreamLookupResult> => {
    const p = run(path, query);
    // Tracked so the handler can wait for a lookup the hook did not await;
    // the no-op catch keeps such a dropped promise from being unhandled
    // (an awaiting hook still sees the rejection).
    pending.add(p);
    p.catch(() => {}).finally(() => pending.delete(p));
    return p;
  };

  return {
    lookup: Object.freeze({ get }),
    failed: () => failed,
    close: () => {
      closed = true;
    },
    settled: async () => {
      while (pending.size > 0) await Promise.allSettled([...pending]);
    },
  };
}
