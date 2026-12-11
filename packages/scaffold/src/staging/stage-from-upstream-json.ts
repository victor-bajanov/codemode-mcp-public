import type { PutFileResult } from "./putfile-capability";
import { createTransferLease, type TransferGateDeps, type TransferLease } from "./gate-dep";

// Re-declare the bits of UpstreamCtx the capability uses (avoid a cyclical
// import on request-handler.ts which already imports from this directory).
export interface StageRequestOpts {
  method: string;
  path: string;
  query?: Record<string, string | number | boolean | undefined>;
  body?: unknown;
  contentType?: string;
  rawBody?: boolean;
  bodyBase64?: string;
}

export interface UpstreamRequestResult {
  success: boolean;
  status: number;
  result: unknown;
  errors?: Array<{ code: number; message: string }>;
  /** Post-write warnings the handler added after an approved write
   *  (`SurfaceReviewEntry.afterApprovedWrite`). */
  warnings?: string[];
}

/** The capability's answer: the store's result, plus the handler's post-write
 *  `warnings` when it had any (passed on, success or not: the write happened). */
export type StageFromUpstreamJsonResult = PutFileResult & { warnings?: string[] };

export type StageFromUpstreamJsonDeps = StageFromUpstreamJsonBaseDeps & TransferGateDeps;

export interface StageFromUpstreamJsonBaseDeps {
  /** Pass an UNGATED putFile (built without `transferGate`): the slot for
   *  this transfer is the lease handed to `upstreamRequest`, held until the
   *  store finishes; a second acquisition for the same run would wait on it. */
  putFile: (
    bytesBase64: string,
    contentType: string,
    filename: string | null,
    alphabet?: "std" | "url",
  ) => Promise<PutFileResult>;
  /** Closure constructed by mcp-agent-factory. Receives the full request ctx
   *  (including the internal `bypassTruncate: true`) and returns the parsed
   *  upstream envelope WITHOUT truncation. */
  upstreamRequest: (
    ctx: StageRequestOpts & { bypassTruncate: true },
    lease: TransferLease,
  ) => Promise<UpstreamRequestResult>;
}

export type StageFromUpstreamJsonCapability = (
  requestOpts: StageRequestOpts,
  dataField: string,
  dataEncoding?: "base64url" | "base64",
  filenameOverride?: string | null,
  contentTypeOverride?: string | null,
) => Promise<StageFromUpstreamJsonResult>;

/** The declared StageRequestOpts fields — the only ones forwarded to the
 *  upstream handler (F-24). Anything else on the sandbox-supplied object
 *  (`headers`, `returnAs`, `multipart`, `relatedRequestId`, …) is dropped. */
const DECLARED_REQUEST_FIELDS = [
  "method",
  "path",
  "query",
  "body",
  "contentType",
  "rawBody",
  "bodyBase64",
] as const satisfies ReadonlyArray<keyof StageRequestOpts>;

function pickDeclaredRequestOpts(
  requestOpts: Record<string, unknown>,
): StageRequestOpts & { bypassTruncate: true } {
  const picked: Record<string, unknown> = {};
  for (const field of DECLARED_REQUEST_FIELDS) {
    // Own properties only, and only when defined (exactOptionalPropertyTypes).
    if (Object.hasOwn(requestOpts, field) && requestOpts[field] !== undefined) {
      picked[field] = requestOpts[field];
    }
  }
  return { ...(picked as unknown as StageRequestOpts), bypassTruncate: true };
}

/** The fixed message of an approval refusal envelope this capability should
 *  pass on verbatim, or `undefined` for anything else. The handler resolves
 *  (never throws) with `status: 0` and a string error code; an upstream error
 *  code is a number, so the two cannot be confused. */
function approvalRefusal(r: UpstreamRequestResult): string | undefined {
  if (r.status !== 0 || !Array.isArray(r.errors)) return undefined;
  const first = r.errors[0] as { code?: unknown; message?: unknown } | undefined;
  if ((first?.code as unknown) !== "approval_needs_request") return undefined;
  return typeof first?.message === "string" && first.message !== "" ? first.message : undefined;
}

export function createStageFromUpstreamJsonCapability(
  deps: StageFromUpstreamJsonDeps,
): StageFromUpstreamJsonCapability {
  return async function stageFromUpstreamJson(
    requestOpts,
    dataField,
    dataEncoding = "base64url",
    filenameOverride = null,
    contentTypeOverride = null,
  ) {
    if (!dataField || typeof dataField !== "string") {
      return { ok: false, status: 400, message: "dataField must be a non-empty string" };
    }
    if (dataEncoding !== "base64url" && dataEncoding !== "base64") {
      return { ok: false, status: 400, message: 'dataEncoding must be "base64url" or "base64"' };
    }

    if (
      requestOpts === null ||
      typeof requestOpts !== "object" ||
      Array.isArray(requestOpts)
    ) {
      return { ok: false, status: 400, message: "requestOpts must be an object" };
    }

    // One transfer-gate slot (D8) covers the upstream response, the parse and
    // the store. It is not taken here: the request handler acquires the lease
    // after approval and token mint, so no slot is held while an elicitation
    // waits on the user (D7). Released here, after the store.
    const lease = createTransferLease(deps);
    try {
      let r: UpstreamRequestResult;
      try {
        r = await deps.upstreamRequest(
          pickDeclaredRequestOpts(requestOpts as unknown as Record<string, unknown>),
          lease,
        );
      } catch (err) {
        const refused = lease.refusal();
        if (refused) return { ok: false, status: 429, message: refused.message };
        const msg = err instanceof Error ? err.message : String(err);
        return { ok: false, status: 502, message: `upstream request failed: ${msg}` };
      }

      // Every answer from here on carries the handler's post-write warnings
      // (plan xero-approve-and-pay §10, review S1): the write may already
      // have happened even when this capability then fails.
      const warnings = Array.isArray(r.warnings) ? r.warnings.filter((w): w is string => typeof w === "string") : [];
      const pass = (out: PutFileResult): StageFromUpstreamJsonResult =>
        warnings.length > 0 ? { ...out, warnings } : out;

      if (!r.success) {
        // A gated operation with no grant to redeem: this capability never
        // creates an approval, so say so instead of reporting an upstream
        // failure that never happened (CR finding 2). The handler's envelope
        // carries `status: 0` (nothing was sent) and the code below.
        const refusal = approvalRefusal(r);
        if (refusal !== undefined) return pass({ ok: false, status: 0, message: refusal });
        return pass({ ok: false, status: r.status || 502, message: "upstream non-2xx" });
      }

      if (!r.result || typeof r.result !== "object") {
        return pass({ ok: false, status: 502, message: "upstream result is not an object" });
      }

      const result = r.result as Record<string, unknown>;
      const raw = result[dataField];
      if (typeof raw !== "string" || raw.length === 0) {
        return pass({ ok: false, status: 502, message: `field "${dataField}" missing or not a non-empty string` });
      }

      const overrideTrimmed = typeof contentTypeOverride === "string" ? contentTypeOverride.trim() : "";
      const envelopeTrimmed = typeof result.mimeType === "string" ? result.mimeType.trim() : "";
      const mime =
        overrideTrimmed.length > 0
          ? overrideTrimmed
          : envelopeTrimmed.length > 0
            ? envelopeTrimmed
            : "application/octet-stream";

      // The parsed string is decoded block by block straight into the
      // encrypter (putFile → stageFromBlocks); the putFile length bound refuses
      // an over-cap string before any decoding.
      return pass(await deps.putFile(raw, mime, filenameOverride ?? null, dataEncoding === "base64url" ? "url" : "std"));
    } finally {
      lease.release();
    }
  };
}
