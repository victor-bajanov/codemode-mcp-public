## Overview

code is a JavaScript async arrow function that returns a JSON-serialisable result. Inside it you get three capabilities:

  • `codemode.spec()` — returns this API's OpenAPI spec, with `$ref` pointers already resolved, so you can inspect any operation's parameters and schema directly.
  • `codemode.request(options)` — performs one upstream API call via this server. See 'Response envelope' for what it resolves to, and 'Request options' for the complete options shape.
  • `codemode.docs(section?)` — returns this document. The argument is a BARE STRING section name (`codemode.docs("search-strategy")`), not an options object — `{ section: "…" }` will not match any section. No argument returns the complete document.

This server also registers a `search` tool for browsing the spec without executing anything: search first, then execute — see 'Search strategy' for the retrieval pattern this spec needs.

Authentication (API keys, OAuth tokens, bearer credentials) is held by this server and NEVER enters the sandbox — you cannot see it, and you never construct an Authorization header yourself.

Tool results over 24000 characters are truncated, with a `--- TRUNCATED ---` footer appended; the excess is silently dropped with no indication of what was lost. Narrow your query rather than requesting broad data in one call — see 'Search strategy'.

Each execute run has a wall-clock deadline and a budget of upstream calls (1,000 by default, set per deployment); a call past the budget throws. For bulk work (say, fetching hundreds of messages or paging a long list), process it in batches across several execute runs.


## Response envelope — codemode.request() never resolves to the raw API payload

Every codemode.request() call resolves to this envelope (it does NOT throw on non-2xx):

  {
    success: boolean,  // true iff upstream status is 2xx
    status: number,    // upstream HTTP status
    result: unknown,   // upstream response body (JSON-parsed when possible) — the API payload is ALWAYS here
    errors: { code: number, message: string }[],  // empty on success
  }

Always check `.success` and read the API data from `.result` — fields like messages/items/Invoices live under `.result`, never at the top level:

  const r = await codemode.request({ method: "GET", path: "/..." });
  if (!r.success) throw new Error(`HTTP ${r.status}: ${r.errors[0]?.message}`);
  return r.result;  // return the unwrapped payload, not `r`


## Request options

This is the COMPLETE shape accepted by `codemode.request(options)` — treat any other listing of this interface (including codemode's own built-in description) as incomplete; this section is authoritative.

  interface RequestOptions {
    method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
    path: string;                        // appended to this API's base URL
    query?: Record<string, string | number | boolean | undefined>;
    body?: unknown;                      // JSON-serialised by default
    contentType?: string;                // a media type such as application/json or text/xml (≤100 chars); multipart overrides it.
                                          // On operations that are inspected or need approval a JSON `body` is always sent as
                                          // exactly application/json — omit contentType there
    rawBody?: boolean;                   // suppress JSON serialisation of `body` (text bodies only — see 'Body modes')
    headers?: Record<string, string>;    // extra outbound request headers (e.g. Accept). Merged as the BASE of the outbound header set —
                                          // never overrides Authorization, the computed Content-Type (set that via `contentType`, not here),
                                          // or provider-set headers. Security-sensitive headers (method-override, authorization, cookie,
                                          // host, and similar) are REJECTED with a loud error — never silently dropped.
    bodyBase64?: string;                 // binary body as base64; host decodes before fetching upstream
    multipart?: Array<{ name: string; filename?: string; contentType?: string; value?: string; bodyBase64?: string; staged?: { file_handle: string; token: string } }>;
                                          // host builds multipart/form-data and sets the boundary/Content-Type — never set contentType yourself alongside this
    composed?: { segments: Array<{ text: string } | { staged: { file_handle: string; token: string }; encoding: "base64-lines" | "base64" | "identity" }> };
                                          // host-assembled body: text you write + staged files sent by reference — see 'Staging'
    returnAs?: "stage";                  // bytes stream upstream → R2 server-side; the call resolves to a file-handle envelope instead of the JSON body — see 'Staging'
  }

`method`, `path`, `query`, `body`, `contentType`, and `rawBody` are codemode's own base fields. `headers`, `bodyBase64`, `multipart`, `composed`, and `returnAs` are extensions this server adds on top of them.

See 'Body modes' for how `rawBody` / `bodyBase64` / `multipart` / `composed` interact, and 'Staging' for `composed`, `multipart[].staged` and `returnAs: "stage"`. This interface only covers the call's input — what `codemode.request()` resolves to (success or failure) is described in 'Response envelope'.



## Attachments / file uploads — ALWAYS use `register_file_handle` first (upload direction: sending bytes TO the upstream API)

When the user wants to attach, upload, or send a file TO the upstream API, this workflow is fixed and non-negotiable:

  1. Call the `register_file_handle` tool (NOT codemode.request) → get { upload_url, token, file_handle }.
  2. POST the file bytes to upload_url out-of-band, with `Authorization: Bearer <token>` (your runtime/host does this — bytes never enter execute()).
  3. Inside execute(), SEND the file by reference — the host reads, decrypts and assembles the bytes itself; they never enter execute():
       await codemode.request({ method: "POST", path: "/...", contentType: "…",
         composed: { segments: [
           { text: "…headers / MIME preamble you write…" },
           { staged: { file_handle, token }, encoding: "base64-lines" },  // or "base64" / "identity"
           { text: "…closing boundary…" },
         ] },
       });
       // "base64-lines": 76-char lines, CRLF after every line incl. the last (MIME attachments). "base64": one unbroken run.
       // "identity": the raw file bytes — allowed only as the SOLE segment (the whole body is the file).
       // multipart/form-data endpoints: `multipart: [{ name: "file", staged: { file_handle, token } }]` instead.
       // `composed` excludes body / bodyBase64 / rawBody / multipart. Up to 32 segments and 4 MiB of text in total; text must not contain U+FFFC.
       // The assembled body is capped at 72 MiB by default — a larger one is refused (composed-too-large) before any file is read.
       // An inspected operation that does not accept staged files (e.g. a JSON send endpoint taking `body`) refuses `composed` and
       // `multipart[].staged` with staged-not-supported; use the endpoint the provider snippet names (often an /upload/ media variant).
  4. Use the provider-specific snippet below (docs "attachments") for the exact endpoint and segments.

To READ a small staged file's contents inside execute() (parse a CSV, extract a PDF's text) — not to send it:
       const f = await __stagingHost.getFile(file_handle, token);   // capped at 8 MiB by default; larger files → 413
       // f = { ok: true, contentType, byteLength, filename, bytesBase64 } | { ok: false, status, message }
       // __stagingHost is a sandbox-scope local (NOT on codemode.*, NOT on globalThis).

Downloading or exporting bytes FROM the upstream API is the opposite direction — skip `register_file_handle` entirely and use one of the three modes documented below instead.

Do NOT try to read files from disk, embed bytes literally in code, fetch URLs into Uint8Array, or pass Uint8Array/ArrayBuffer through codemode.request — none of those paths reach the host as binary. A Uint8Array/ArrayBuffer anywhere in codemode.request `body`, `query` or `multipart` (with or without `rawBody`) is rejected by the host with an error. Use `register_file_handle` (above) or `bodyBase64`/`multipart` (below) instead.

## Returning large binary payloads from execute() — three modes

When upstream responses contain multi-MB binary, DO NOT return the bytes inline (`r.result.data`); they will be truncated to ~64KB by the response budget AND flood your context on the next turn. Use one of the three modes below.

**Mode A — JSON envelope with base64 field (e.g. Gmail attachments.get returns `{size, attachmentId, data: <base64url>}` — no MIME type in the envelope at all). Also callable as `__stagingHost.stageFromAttachment` — same function, task-shaped alias:**

  const f = await __stagingHost.stageFromUpstreamJson(
    { method: "GET", path: "/<endpoint>" },
    "data",            // field name in the JSON envelope
    "base64url",       // "base64url" (default, Gmail) or "base64"
    filename ?? null,  // staged filename; null lets the host omit it
    contentType ?? null,  // pass the MIME type you already have (e.g. from the parent message part) — the envelope usually has no MIME type at all; Gmail's never does
  );
  if (!f.ok) throw new Error(`stage: ${f.status} ${f.message}`);
  return { file_handle: f.file_handle, token: f.token, fetch_url: f.fetch_url, byte_length: f.byte_length };

Host extracts the field server-side (no 64KB cap, no base64url→base64 conversion needed). Content-Type precedence: your `contentType` arg → envelope `result.mimeType` → `application/octet-stream`.

**Mode B — Raw upstream body (e.g. Xero `/api.xro/2.0/Invoices/{id}/Attachments/{name}` with `Accept: application/octet-stream`):**

  const r = await codemode.request({
    method: "GET",
    path: "/<endpoint>",
    headers: { Accept: "application/octet-stream" },
    returnAs: "stage",   // bytes go upstream→R2 server-side; r.result is the file-handle envelope
  });
  if (!r.success) throw new Error(`stage: ${r.status}`);
  return { file_handle: r.result.file_handle, token: r.result.token, fetch_url: r.result.fetch_url, byte_length: r.result.byte_length };

On 2xx upstream the bytes are staged automatically; Content-Type and filename are taken from the upstream response headers (Content-Disposition). On non-2xx, the normal error envelope is returned (no staging).

**Mode C — Bytes you computed in execute() (fallback when neither A nor B applies):**

  const f = await __stagingHost.putFile(bytesAsBase64, contentType, filename ?? null);
  if (!f.ok) throw new Error(`stage: ${f.status} ${f.message}`);
  return { file_handle: f.file_handle, token: f.token, fetch_url: f.fetch_url, byte_length: f.byte_length };

Use this only when the bytes originate inside execute() (e.g. you computed them, decompressed something, merged multiple sources). For upstream payloads, prefer Mode A or B — they avoid pulling the bytes through your context entirely.

The client (or user) downloads any staged file with:
  curl -H "Authorization: Bearer <token>" <fetch_url> -o file.bin

That response carries `Content-Type` and `Content-Disposition: attachment`; when the staging recorded a filename, it also carries `X-Filename` and a `filename=` clause.

Notes:
- The fetch_url allows a limited number of downloads (the deployment's limit, default 5) before it expires. Every GET counts, including one that failed part-way; past the limit a GET returns 410. To download it again after that, re-stage it (putFile or returnAs: "stage") and use the new fetch_url.
- The token is short-lived (default 60 min, matches getFile). After expiry the row is swept and the URL returns 410.
- A later turn in this same conversation can send the same file again (or read it, if small) with the same file_handle and token until it expires.


## Attachments

Step 3 — send the staged file to Xero by reference in one execute() call. Pass `{ file_handle, token }`; the host reads, decrypts and assembles the bytes itself, so they never enter the sandbox (no `getFile` needed).

Invoice attachment by filename (raw octet-stream PUT — the whole body is the file, so one `identity` segment):
  await codemode.request({
    method: "PUT",
    path: `/api.xro/2.0/Invoices/${invoiceId}/Attachments/${encodeURIComponent(fileName)}`,
    contentType: "application/pdf",   // the file's MIME type; forwarded verbatim
    composed: { segments: [{ staged: { file_handle, token }, encoding: "identity" }] },
  });

Files API upload (multipart/form-data POST /files.xro/1.0/Files):
  await codemode.request({
    method: "POST",
    path: "/files.xro/1.0/Files",
    multipart: [
      { name: "Name", value: fileName },
      { name: "file", staged: { file_handle, token } },   // filename/contentType default from the upload
    ],
    // Do NOT set contentType here — the host generates the multipart boundary + Content-Type header.
  });

Notes:
- `file_handle` and `token` are what register_file_handle returned. `fileName` is the name Xero should show for the attachment — normally the `filename` you passed to register_file_handle (it is URL-encoded into the path; Files API `Name` must match it).
- Xero refuses a request body of 10,240,000 bytes or more with 413 (attachments and Files alike), so check the file size before sending. A Files upload has about 1 KB less room, because the multipart framing counts toward the limit.
- Xero rejects some file extensions, such as .bin (Files returns 400; an invoice attachment fails with a generic 500), so keep the file's real extension.
- Both operations are allowed by the Xero surface review (createInvoiceAttachmentByFileName, its credit-note twin createCreditNoteAttachmentByFileName, and xero.files.uploadFile). Replacing an existing attachment's bytes (the POST to the same path) is not available; upload the new version under a new file name.
- `composed` and `multipart` are mutually exclusive with `body`/`bodyBase64`/`rawBody`; never pass file bytes through `rawBody` — that path is for text/XML and corrupts binary.
## Downloading an attachment FROM Xero

Xero's attachment endpoints return raw bytes when `Accept: application/octet-stream` is set: `GET /api.xro/2.0/Invoices/{InvoiceId}/Attachments/{FileName}` and `GET /files.xro/1.0/Files/{FileId}/Content`. Use `codemode.request` with `returnAs: "stage"` — the host streams the bytes straight from upstream into R2 server-side; you get back a file-handle envelope without the bytes ever entering your context.

  const r = await codemode.request({
    method: "GET",
    path: `/api.xro/2.0/Invoices/${invoiceId}/Attachments/${encodeURIComponent(fileName)}`,
    headers: { Accept: "application/octet-stream" },
    returnAs: "stage",
  });
  if (!r.success) throw new Error(`stage: ${r.status}`);
  return {
    file_handle: r.result.file_handle,
    token: r.result.token,
    fetch_url: r.result.fetch_url,
    byte_length: r.result.byte_length,
  };

Notes:
- Content-Type comes from the upstream response header; filename, if present in `Content-Disposition`, is also passed through to the stage row.
- On non-2xx upstream (e.g. 404), the normal error envelope is returned — staging only runs on success.
- The surface review must permit the read endpoint (Invoices/Attachments by-name, Files/Content) — check `surface-review.ts` if `codemode.request` rejects the path.
## Searching this spec — scan ids first, then drill

Results are truncated at 24000 chars (~6,000 tokens): the overflow is dropped and a `--- TRUNCATED ---` footer added that does NOT say what you lost. If you see it, narrow the query and re-run.

This spec has 283 operations. operationIds alone fit 283 of 283 in one call; operationId + description fits only ~98, so a broad description sweep silently drops the rest. Scan ids, pick the few you need, then fetch their detail:

  // 1. every id, one call
  async () => { const s = await codemode.spec();
    return Object.values(s.paths).flatMap(i => Object.values(i).map(o => o.operationId).filter(Boolean)); }

  // 2. detail for the ones you picked
  async () => { const s = await codemode.spec(), want = new Set(["op.one","op.two"]);
    return Object.entries(s.paths).flatMap(([p,i]) => Object.values(i)
      .filter(o => want.has(o.operationId)).map(o => ({ path: p, description: o.description }))); }

### OpenApiSpec / PathItem / OperationObject reference

  interface OperationObject {
    summary?: string;
    description?: string;
    operationId?: string;
    tags?: string[];
    parameters?: Array<{
      name: string;
      in: "query" | "header" | "path" | "cookie";
      required?: boolean;
      schema?: unknown;
      description?: string;
    }>;
    requestBody?: {
      required?: boolean;
      description?: string;
      content?: Record<string, { schema?: unknown }>;
    };
    responses?: Record<string, {
      description?: string;
      content?: Record<string, { schema?: unknown }>;
    }>;
    security?: Array<Record<string, string[]>>;
    deprecated?: boolean;
  }

  interface PathItem {
    summary?: string;
    description?: string;
    get?: OperationObject;
    post?: OperationObject;
    put?: OperationObject;
    patch?: OperationObject;
    delete?: OperationObject;
    head?: OperationObject;
    options?: OperationObject;
    trace?: OperationObject;
    parameters?: OperationObject["parameters"];
  }

  interface OpenApiSpec {
    openapi: string;
    info: { title: string; version: string; description?: string };
    paths: Record<string, PathItem>;
    servers?: Array<{ url: string; description?: string }>;
    components?: Record<string, unknown>;
    tags?: Array<{ name: string; description?: string }>;
  }


## Operation availability — the `ACCESS: ` line

Not every operation in this spec is callable. Each one that is restricted says so in its own `description`, after an `ACCESS: ` line: whether it is denied outright, needs interactive approval (which most clients, Claude.ai included, cannot give — the call then just fails), or is allowed but inspected at call time, along with what that inspection requires of your request. Where an operation also has a `summary`, a short `[ACCESS: …]` tag is appended there too, pointing at the same detail.

An operation with NO `ACCESS: ` line is plainly available — most are. Read the line before planning a call, and prefer reporting an operation as unavailable over calling it and hoping.

Put each operation that needs approval in its own `execute` call. Once an approval in a run is declined or cannot be given, later requests in that run are not sent: they resolve, without throwing, to `success: false` with error code `approval_run_stopped`. Only requests this server classifies as reads are still sent, and many GET requests are not, so you cannot tell in advance which will go through. Each refusal counts toward the run's refused-call limit; past it every request fails, reads included, so stop making calls in that code. The envelope's `sentEarlier` lists what this run already sent (operationId, method, status); those requests may have changed state, so check the current state before repeating any of them.


## codemode.request body modes (binary / non-JSON)

A Uint8Array/ArrayBuffer in codemode.request `body`, `query` or `multipart` is rejected by the host with an error, so use the explicit binary modes below. `rawBody: true` only suppresses JSON serialisation of `body` — it does NOT enable Uint8Array/ArrayBuffer passthrough. The host-side modes (handled by this server, forwarded verbatim upstream):

  • Default (JSON):       `body: {...}` → serialised; Content-Type defaults to application/json.
  • Text body:            `body: "…", rawBody: true, contentType: "…"` (e.g. application/xml). Do NOT use rawBody with binary.
  • Binary octet-stream:  `bodyBase64: "<base64>", contentType: "…"` — host decodes base64 before fetching.
  • multipart/form-data:  `multipart: [{ name, filename?, contentType?, value? | bodyBase64? | staged? }, …]` — host generates the boundary and Content-Type; do NOT set `contentType` yourself.
  • Staged file (servers with staging only): `composed: { segments: [{ text } | { staged: { file_handle, token }, encoding }] }`, or a multipart part's `staged: { file_handle, token }` — the host assembles the body from a file uploaded via `register_file_handle`; the bytes never enter execute(). See 'Staging'.
  • contentType is forwarded (edge whitespace trimmed) for body / bodyBase64 / rawBody; only `multipart` overrides it.
  • Use exactly one of `body`, `bodyBase64`, `multipart` and `composed`. `composed` alongside any of the others (or `rawBody`) is refused on every operation; on operations that are inspected or need approval, any two are refused, and bytes under a JSON content-type (including text/json) must parse: they are judged and sent as that parsed JSON.


## Rate limit

This server also reports the upstream API's rate-limit state on the envelope:

    rateLimit?: {
      problem?: string,             // which limit was hit (429 only), e.g. "minute"
      limit?: string,               // human-readable expansion of `problem`
      retryAfterSeconds?: number,   // how long upstream asked you to wait (429 only)
      remaining?: Record<string, number>,  // remaining calls per window, e.g. { day, minute, appMinute }
      message?: string,             // one-line explanation (also prefixed onto errors[0].message)
    }

On `status === 429` read `r.rateLimit` and report it — do NOT retry immediately, and never retry in a tight loop. If `retryAfterSeconds` is small (a few seconds) you may wait it out once before retrying the SAME call; otherwise stop and tell the user which limit was hit and when to try again. `rateLimit.remaining` is present on successful calls too — when a counter approaches 0, batch or stop rather than fanning out more calls.


## Xero tenant scoping

Every call is scoped to the single authorised tenant: the scaffold injects the `xero-tenant-id` header server-side from the connection's props. Never set it yourself — sandbox-supplied auth-adjacent headers are rejected, and there is no multi-tenant switching at request time (re-authorise to change tenants).

Xero enforces per-minute and per-day rate caps; every response envelope carries `rateLimit` (remaining calls per window), and a 429 names the limit hit and how long to wait — see docs section "rate-limit".