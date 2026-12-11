// Description fragments shared by the execute-addendum builder
// (mcp-agent-factory.ts), the docs builder (./docs.ts), and the compact
// description builders (./compact.ts). Moved verbatim out of
// mcp-agent-factory.ts (Task 1 of the description-budget plan); the factory
// re-exports the public names so existing import sites keep working.

import { SURFACE_REVIEW_MARKER } from "../annotate-spec";

// Always-included envelope contract block. The library's base description
// (openApiMcpServer) declares `request(): Promise<unknown>` and its example
// returns the raw call result, so without this block clients routinely read
// the upstream payload off the envelope's top level instead of `.result`.
export const ENVELOPE_BLOCK =
  "## Response envelope — codemode.request() never resolves to the raw API payload\n\n" +
  "Every codemode.request() call resolves to this envelope (it does NOT throw on non-2xx):\n\n" +
  "  {\n" +
  "    success: boolean,  // true iff upstream status is 2xx\n" +
  "    status: number,    // upstream HTTP status\n" +
  "    result: unknown,   // upstream response body (JSON-parsed when possible) — the API payload is ALWAYS here\n" +
  "    errors: { code: number, message: string }[],  // empty on success\n" +
  "  }\n\n" +
  "Always check `.success` and read the API data from `.result` — fields like messages/items/Invoices live under `.result`, never at the top level:\n\n" +
  "  const r = await codemode.request({ method: \"GET\", path: \"/...\" });\n" +
  "  if (!r.success) throw new Error(`HTTP ${r.status}: ${r.errors[0]?.message}`);\n" +
  "  return r.result;  // return the unwrapped payload, not `r`\n\n";

// Appended to the envelope block only for providers that parse upstream
// rate-limit headers (`ApiProvider.readRateLimit`). Without it the LLM sees the
// extra envelope key with no idea what to do with it, and retries a 429
// immediately — the one behaviour the upstream is asking it not to do.
export const RATE_LIMIT_BLOCK =
  "This server also reports the upstream API's rate-limit state on the envelope:\n\n" +
  "    rateLimit?: {\n" +
  "      problem?: string,             // which limit was hit (429 only), e.g. \"minute\"\n" +
  "      limit?: string,               // human-readable expansion of `problem`\n" +
  "      retryAfterSeconds?: number,   // how long upstream asked you to wait (429 only)\n" +
  "      remaining?: Record<string, number>,  // remaining calls per window, e.g. { day, minute, appMinute }\n" +
  "      message?: string,             // one-line explanation (also prefixed onto errors[0].message)\n" +
  "    }\n\n" +
  "On `status === 429` read `r.rateLimit` and report it — do NOT retry immediately, and never retry in a tight loop. " +
  "If `retryAfterSeconds` is small (a few seconds) you may wait it out once before retrying the SAME call; otherwise stop and tell the user which limit was hit and when to try again. " +
  "`rateLimit.remaining` is present on successful calls too — when a counter approaches 0, batch or stop rather than fanning out more calls.\n\n";

// Splice into the codemode `execute` tool's description when this server has
// staging bindings (STAGING_D1 + STAGING_R2 + STAGING_UPLOAD_ORIGIN). Documents
// the register_file_handle → bytes-out-of-band → send-by-reference (`composed`
// / `multipart[].staged`) workflow, the capped `__stagingHost.getFile` read
// path, and the three modes for returning large binary payloads from execute().
export const STAGING_BLOCK =
  "\n## Attachments / file uploads — ALWAYS use `register_file_handle` first (upload direction: sending bytes TO the upstream API)\n\n" +
  "When the user wants to attach, upload, or send a file TO the upstream API, " +
  "this workflow is fixed and non-negotiable:\n\n" +
  "  1. Call the `register_file_handle` tool (NOT codemode.request) → get { upload_url, token, file_handle }.\n" +
  "  2. POST the file bytes to upload_url out-of-band, with `Authorization: Bearer <token>` (your runtime/host does this — bytes never enter execute()).\n" +
  "  3. Inside execute(), SEND the file by reference — the host reads, decrypts and assembles the bytes itself; they never enter execute():\n" +
  "       await codemode.request({ method: \"POST\", path: \"/...\", contentType: \"…\",\n" +
  "         composed: { segments: [\n" +
  "           { text: \"…headers / MIME preamble you write…\" },\n" +
  "           { staged: { file_handle, token }, encoding: \"base64-lines\" },  // or \"base64\" / \"identity\"\n" +
  "           { text: \"…closing boundary…\" },\n" +
  "         ] },\n" +
  "       });\n" +
  "       // \"base64-lines\": 76-char lines, CRLF after every line incl. the last (MIME attachments). \"base64\": one unbroken run.\n" +
  "       // \"identity\": the raw file bytes — allowed only as the SOLE segment (the whole body is the file).\n" +
  "       // multipart/form-data endpoints: `multipart: [{ name: \"file\", staged: { file_handle, token } }]` instead.\n" +
  "       // `composed` excludes body / bodyBase64 / rawBody / multipart. Up to 32 segments and 4 MiB of text in total; text must not contain U+FFFC.\n" +
  "       // The assembled body is capped at 72 MiB by default — a larger one is refused (composed-too-large) before any file is read.\n" +
  "       // An inspected operation that does not accept staged files (e.g. a JSON send endpoint taking `body`) refuses `composed` and\n" +
  "       // `multipart[].staged` with staged-not-supported; use the endpoint the provider snippet names (often an /upload/ media variant).\n" +
  "  4. Use the provider-specific snippet below (docs \"attachments\") for the exact endpoint and segments.\n\n" +
  "To READ a small staged file's contents inside execute() (parse a CSV, extract a PDF's text) — not to send it:\n" +
  "       const f = await __stagingHost.getFile(file_handle, token);   // capped at 8 MiB by default; larger files → 413\n" +
  "       // f = { ok: true, contentType, byteLength, filename, bytesBase64 } | { ok: false, status, message }\n" +
  "       // __stagingHost is a sandbox-scope local (NOT on codemode.*, NOT on globalThis).\n\n" +
  "Downloading or exporting bytes FROM the upstream API is the opposite direction — skip `register_file_handle` entirely and use one of the three modes documented below instead.\n\n" +
  "Do NOT try to read files from disk, embed bytes literally in code, fetch URLs into Uint8Array, or pass Uint8Array/ArrayBuffer through codemode.request — none of those paths reach the host as binary. A Uint8Array/ArrayBuffer anywhere in codemode.request `body`, `query` or `multipart` (with or without `rawBody`) is rejected by the host with an error. Use `register_file_handle` (above) or `bodyBase64`/`multipart` (below) instead.\n\n" +
  "## Returning large binary payloads from execute() — three modes\n\n" +
  "When upstream responses contain multi-MB binary, DO NOT return the bytes inline (`r.result.data`); they will be truncated to ~64KB by the response budget AND flood your context on the next turn. Use one of the three modes below.\n\n" +
  "**Mode A — JSON envelope with base64 field (e.g. Gmail attachments.get returns `{size, attachmentId, data: <base64url>}` — no MIME type in the envelope at all). Also callable as `__stagingHost.stageFromAttachment` — same function, task-shaped alias:**\n\n" +
  "  const f = await __stagingHost.stageFromUpstreamJson(\n" +
  "    { method: \"GET\", path: \"/<endpoint>\" },\n" +
  "    \"data\",            // field name in the JSON envelope\n" +
  "    \"base64url\",       // \"base64url\" (default, Gmail) or \"base64\"\n" +
  "    filename ?? null,  // staged filename; null lets the host omit it\n" +
  "    contentType ?? null,  // pass the MIME type you already have (e.g. from the parent message part) — the envelope usually has no MIME type at all; Gmail's never does\n" +
  "  );\n" +
  "  if (!f.ok) throw new Error(`stage: ${f.status} ${f.message}`);\n" +
  "  return { file_handle: f.file_handle, token: f.token, fetch_url: f.fetch_url, byte_length: f.byte_length };\n\n" +
  "Host extracts the field server-side (no 64KB cap, no base64url→base64 conversion needed). Content-Type precedence: your `contentType` arg → envelope `result.mimeType` → `application/octet-stream`.\n\n" +
  "**Mode B — Raw upstream body (e.g. Xero `/api.xro/2.0/Invoices/{id}/Attachments/{name}` with `Accept: application/octet-stream`):**\n\n" +
  "  const r = await codemode.request({\n" +
  "    method: \"GET\",\n" +
  "    path: \"/<endpoint>\",\n" +
  "    headers: { Accept: \"application/octet-stream\" },\n" +
  "    returnAs: \"stage\",   // bytes go upstream→R2 server-side; r.result is the file-handle envelope\n" +
  "  });\n" +
  "  if (!r.success) throw new Error(`stage: ${r.status}`);\n" +
  "  return { file_handle: r.result.file_handle, token: r.result.token, fetch_url: r.result.fetch_url, byte_length: r.result.byte_length };\n\n" +
  "On 2xx upstream the bytes are staged automatically; Content-Type and filename are taken from the upstream response headers (Content-Disposition). On non-2xx, the normal error envelope is returned (no staging).\n\n" +
  "**Mode C — Bytes you computed in execute() (fallback when neither A nor B applies):**\n\n" +
  "  const f = await __stagingHost.putFile(bytesAsBase64, contentType, filename ?? null);\n" +
  "  if (!f.ok) throw new Error(`stage: ${f.status} ${f.message}`);\n" +
  "  return { file_handle: f.file_handle, token: f.token, fetch_url: f.fetch_url, byte_length: f.byte_length };\n\n" +
  "Use this only when the bytes originate inside execute() (e.g. you computed them, decompressed something, merged multiple sources). For upstream payloads, prefer Mode A or B — they avoid pulling the bytes through your context entirely.\n\n" +
  "The client (or user) downloads any staged file with:\n" +
  "  curl -H \"Authorization: Bearer <token>\" <fetch_url> -o file.bin\n\n" +
  "That response carries `Content-Type` and `Content-Disposition: attachment`; when the staging recorded a filename, it also carries `X-Filename` and a `filename=` clause.\n\n" +
  "Notes:\n" +
  "- The fetch_url allows a limited number of downloads (the deployment's limit, default 5) before it expires. Every GET counts, including one that failed part-way; past the limit a GET returns 410. To download it again after that, re-stage it (putFile or returnAs: \"stage\") and use the new fetch_url.\n" +
  "- The token is short-lived (default 60 min, matches getFile). After expiry the row is swept and the URL returns 410.\n" +
  "- A later turn in this same conversation can send the same file again (or read it, if small) with the same file_handle and token until it expires.\n\n";

// Always-included codemode.request body-modes block. Documents the JSON / text
// rawBody / bodyBase64 / multipart escape hatches and the host-assembled
// staged-file channels (`composed`, `multipart[].staged`). A Uint8Array/ArrayBuffer in
// `body`, `query` or `multipart` is rejected by the host with an error (with
// or without rawBody; see request-handler.ts); use bodyBase64/multipart.
export const BODY_MODES_BLOCK =
  "## codemode.request body modes (binary / non-JSON)\n\n" +
  "A Uint8Array/ArrayBuffer in codemode.request `body`, `query` or `multipart` is rejected by the host with an error, so use the explicit binary modes below. " +
  "`rawBody: true` only suppresses JSON serialisation of `body` — it does NOT enable Uint8Array/ArrayBuffer passthrough. " +
  "The host-side modes (handled by this server, forwarded verbatim upstream):\n\n" +
  "  • Default (JSON):       `body: {...}` → serialised; Content-Type defaults to application/json.\n" +
  "  • Text body:            `body: \"…\", rawBody: true, contentType: \"…\"` (e.g. application/xml). Do NOT use rawBody with binary.\n" +
  "  • Binary octet-stream:  `bodyBase64: \"<base64>\", contentType: \"…\"` — host decodes base64 before fetching.\n" +
  "  • multipart/form-data:  `multipart: [{ name, filename?, contentType?, value? | bodyBase64? | staged? }, …]` — host generates the boundary and Content-Type; do NOT set `contentType` yourself.\n" +
  "  • Staged file (servers with staging only): `composed: { segments: [{ text } | { staged: { file_handle, token }, encoding }] }`, or a multipart part's `staged: { file_handle, token }` — the host assembles the body from a file uploaded via `register_file_handle`; the bytes never enter execute(). See 'Staging'.\n" +
  "  • contentType is forwarded (edge whitespace trimmed) for body / bodyBase64 / rawBody; only `multipart` overrides it.\n" +
  "  • Use exactly one of `body`, `bodyBase64`, `multipart` and `composed`. `composed` alongside any of the others (or `rawBody`) is refused on every operation; on operations that are inspected or need approval, any two are refused, and bytes under a JSON content-type (including text/json) must parse: they are judged and sent as that parsed JSON.\n\n";

/**
 * codemode truncates every `search` / `execute` result at this many characters
 * and appends only a footer — the excess is gone, and the model is not told
 * WHICH operations it lost. Mirrors `MAX_TOKENS (6e3) * CHARS_PER_TOKEN (4)` in
 * `@cloudflare/codemode/dist/mcp.js` (see the `const` block at the top of that
 * file). Not imported because codemode does not export it; kept honest by
 * __tests__/codemode-cap-drift.test.ts, which reads the installed bundle and
 * fails if either constant moves.
 */
export const RESPONSE_CHAR_CAP = 24_000;

/** Operations in a spec, flattened. */
function specOperations(
  spec: unknown,
): Array<{ operationId: string; description?: string }> {
  const out: Array<{ operationId: string; description?: string }> = [];
  const paths = (spec as { paths?: Record<string, Record<string, unknown>> })?.paths ?? {};
  for (const item of Object.values(paths)) {
    if (typeof item !== "object" || item === null) continue;
    for (const op of Object.values(item)) {
      const o = op as { operationId?: unknown; description?: unknown };
      if (typeof o?.operationId === "string") {
        out.push({
          operationId: o.operationId,
          ...(typeof o.description === "string" ? { description: o.description } : {}),
        });
      }
    }
  }
  return out;
}

/** How many leading rows fit under the cap, measured the way codemode measures
 *  it: `JSON.stringify(content, null, 2)`, so per-row punctuation and indent
 *  count. */
function fitCount(rows: unknown[]): number {
  let n = 0;
  for (let i = 1; i <= rows.length; i++) {
    if (JSON.stringify(rows.slice(0, i), null, 2).length <= RESPONSE_CHAR_CAP) n = i;
    else break;
  }
  return n;
}

/**
 * Scan-then-drill guidance, with THIS spec's real sizes measured at build time.
 *
 * The numbers are computed, never hardcoded: they differ per provider (Xero 283
 * operations, Gmail 116, optical 33) and would rot as specs are regenerated.
 * Computed once per Durable Object in `init()`, not per request.
 */
export function buildSearchStrategyBlock(annotatedSpec: unknown): string {
  const ops = specOperations(annotatedSpec);
  if (ops.length === 0) return "";
  const idFit = fitCount(ops.map((o) => o.operationId));
  const descFit = fitCount(ops.map((o) => ({ operationId: o.operationId, description: o.description })));

  return (
    "## Searching this spec — scan ids first, then drill\n\n" +
    `Results are truncated at ${RESPONSE_CHAR_CAP} chars (~6,000 tokens): the overflow is dropped and a ` +
    "`--- TRUNCATED ---` footer added that does NOT say what you lost. If you see it, narrow the " +
    "query and re-run.\n\n" +
    `This spec has ${ops.length} operations. operationIds alone fit ${idFit} of ${ops.length} in one ` +
    `call; operationId + description fits only ~${descFit}, so a broad description sweep silently ` +
    "drops the rest. Scan ids, pick the few you need, then fetch their detail:\n\n" +
    "  // 1. every id, one call\n" +
    "  async () => { const s = await codemode.spec();\n" +
    "    return Object.values(s.paths).flatMap(i => Object.values(i).map(o => o.operationId).filter(Boolean)); }\n\n" +
    "  // 2. detail for the ones you picked\n" +
    "  async () => { const s = await codemode.spec(), want = new Set([\"op.one\",\"op.two\"]);\n" +
    "    return Object.entries(s.paths).flatMap(([p,i]) => Object.values(i)\n" +
    "      .filter(o => want.has(o.operationId)).map(o => ({ path: p, description: o.description }))); }\n\n"
  );
}

// Always included, because every provider's spec is annotated by
// `annotateSpecWithSurfaceReview` and therefore every provider's client sees
// `[ACCESS: …]` markers. Without this the convention is only explained where a
// provider happens to hand-write it into its executeHint — and the load-bearing
// half is what ABSENCE means: an unmarked operation is plainly available, which
// is why the large majority of operations carry no marker and cost nothing.
export function buildAccessConventionBlock(approvalsEnabled: boolean): string {
  // Without the APPROVALS binding these two clauses are today's text, byte
  // for byte (the Card 1 parity goldens pin it). With it, approval is no
  // longer impossible on form-less clients: it arrives out of band, and a
  // pending approval stops the rest of the run just as a decline does.
  const approvalClause = approvalsEnabled
    ? "needs the user's approval (which may arrive out of band: the call returns `approval_pending`; " +
      'see docs "approvals"), '
    : "needs interactive approval (which most clients, Claude.ai included, cannot give — the call " +
      "then just fails), ";
  const stopClause = approvalsEnabled
    ? "Once a request in a run comes back as `approval_pending`, is declined or cannot be approved, "
    : "Once an approval in a run is declined or cannot be given, ";
  return (
    `## Operation availability — the \`${SURFACE_REVIEW_MARKER}\` line\n\n` +
    "Not every operation in this spec is callable. Each one that is restricted says so in its " +
    `own \`description\`, after an \`${SURFACE_REVIEW_MARKER}\` line: whether it is denied outright, ` +
    approvalClause +
    "or is allowed but inspected at call time, along with what that inspection " +
    `requires of your request. Where an operation also has a \`summary\`, a short ` +
    "`[ACCESS: …]` tag is appended there too, pointing at the same detail.\n\n" +
    `An operation with NO \`${SURFACE_REVIEW_MARKER}\` line is plainly available — most are. Read the ` +
    "line before planning a call, and prefer reporting an operation as unavailable over calling " +
    "it and hoping.\n\n" +
    "Put each operation that needs approval in its own `execute` call. " +
    stopClause +
    "later requests in that run are not sent: they resolve, without " +
    "throwing, to `success: false` with error code `approval_run_stopped`. Only requests this " +
    "server classifies as reads are still sent, and many GET requests are not, so you cannot tell " +
    "in advance which will go through. Each refusal counts toward the run's refused-call limit; " +
    "past it every request fails, reads included, so stop making calls in that code. The envelope's `sentEarlier` lists what this run already sent " +
    "(operationId, method, status); those requests may have changed state, so check the current " +
    "state before repeating any of them.\n\n"
  );
}

export const ACCESS_CONVENTION_BLOCK = buildAccessConventionBlock(false);

// The `approvals` docs section (Papers Please phase 2; integration design
// §4.6, §4.9). Present ONLY when the deployment has the APPROVALS binding —
// without it nothing in the docs mentions out-of-band approval. The status
// meanings mirror the fixed `next` texts of the `await_approval` tool, and
// the codes mirror the request handler's envelope; neither is interpolated
// from anything at run time.
export const APPROVALS_BLOCK =
  "## Approvals — `approval_pending` and `await_approval`\n\n" +
  `Operations whose \`${SURFACE_REVIEW_MARKER}\` line says they need the user's approval are approved out of ` +
  "band on this server: the user approves on their own device, not in this conversation. The first time " +
  "you send such a request it is NOT sent upstream; `codemode.request()` resolves (it does not throw) to:\n\n" +
  "  { success: false, status: 0, result: null,\n" +
  '    errors: [{ code: "approval_pending", message: "…" }],\n' +
  '    approval: { status: "pending", approvalId, action, url, expiresAt, tier } }\n\n' +
  "`status: 0` means no upstream request was made. Then:\n\n" +
  "1. Tell the user what is waiting: repeat `approval.action` to them word for word (it is the sentence " +
  "they see on their device), and give them `approval.url` if they want to open the approval page.\n" +
  "2. Call the `await_approval` tool with `{ approvalId }` (optional `waitSeconds`, 1–25, default 20). It " +
  "waits for the decision and returns `{ status, approvalId, action?, expiresAt?, retryAfterSeconds?, next }`. " +
  "Follow `next`:\n" +
  "   - `pending`: still waiting; call `await_approval` again, or tell the user the request is waiting for their approval.\n" +
  "   - `approved`: send exactly the same request again.\n" +
  "   - `denied`: the user declined; do not request it again in this session, and tell the user what you were trying to do.\n" +
  "   - `expired`: ask the user before sending the request again.\n" +
  "   - `failed`: the approval could not be completed; tell the user, do not retry automatically.\n" +
  "   - `cancelled`: do not send the request again unless the user asks.\n" +
  "   - `not_found`: there is no such approval in this session.\n" +
  "3. Replay, not resume: after `approved`, send exactly the same request again (same method, path, query " +
  "and body) in a new `execute` call. The approval covers that exact request, once. Any change, even one " +
  "byte of the body, or a change upstream in what the request would act on, asks for a new approval instead. " +
  "So build a body that needs approval so that it is byte-identical when you re-send it: never put a random " +
  "or time-based value (`Math.random()`, `Date.now()`, a fresh MIME boundary, a nonce, a timestamp) in it.\n\n" +
  "One approval per run: an `execute` run can create one approval (the default; set per deployment). " +
  "Further requests in that run that need approval are not sent: they resolve to `approval_run_stopped` " +
  "(see below), or, when sent together (for example with `Promise.all`), to `approval_one_per_run`, with " +
  "no `approval` object. A loop over twenty deletes raises one approval, not twenty.\n\n" +
  "Other outcomes use the same envelope, with these codes:\n" +
  "  - `approval_link_required`: the user must first link this account; give them `approval.linkUrl` and `approval.userCode`.\n" +
  "  - `approval_not_enrolled`: the user has no approval device set up; give them `approval.enrolUrl`.\n" +
  "  - `approval_cooling_down`, `approval_rate_limited`, `approval_session_locked`: too many requests or " +
  "recent declines; `approval.retryAfterSeconds` says how long to wait. Tell the user; do not retry in a loop.\n\n" +
  "An `approval_pending` result does not count toward the run's refused-call limit; " +
  "`approval_one_per_run` and the other `approval_*` codes do.\n\n" +
  "Gates in the middle of a run: requests sent earlier in the same run have already happened and are not " +
  "rolled back. Put each operation that needs approval in its own `execute` call. After a request comes " +
  "back as `approval_pending` (or any outcome other than sent), later requests in that run that are not " +
  "reads resolve to `approval_run_stopped`, with `sentEarlier` listing what the run already sent. After " +
  "approval, re-send only the request that needed it; never re-run the whole script, and check the current " +
  "state before repeating anything listed in `sentEarlier`.\n\n";

// Provider-agnostic Step-3 fallback for the staging upload workflow. Consumed
// by BOTH the `register_file_handle` tool description (staging/register-tool.ts,
// when the provider sets no attachmentHint) and the docs builder's
// `attachments` section — single source, so the docs section always matches
// the live tool text. Lives here (not in register-tool.ts) because
// register-tool → descriptions/compact → descriptions/docs would otherwise
// close an import cycle back into register-tool.
export const GENERIC_STEP_THREE =
  "Step 3 — send the file to the upstream API by reference in one execute() call; the host reads and assembles the bytes, which never enter the sandbox.\n" +
  "  • Binary endpoints (PUT/POST raw bytes, the whole body is the file): `composed: { segments: [{ staged: { file_handle, token }, encoding: \"identity\" }] }` and set `contentType`.\n" +
  "  • Text bodies that embed the file (e.g. a MIME message): alternate `{ text }` segments with `{ staged: { file_handle, token }, encoding: \"base64-lines\" }` (or \"base64\").\n" +
  "  • multipart/form-data endpoints: `multipart: [{ name, staged: { file_handle, token } }, ...]` — filename/contentType default from the upload; the host generates the boundary, so do NOT set contentType yourself.\n" +
  "  • JSON endpoints that take base64 inline (e.g. an attachment field) have no by-reference form: read the file with `__stagingHost.getFile(file_handle, token)` (8 MiB cap by default) and place `f.bytesBase64` in the JSON body.";
