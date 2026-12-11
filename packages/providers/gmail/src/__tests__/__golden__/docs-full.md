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

Step 3 — send the staged file through Gmail's media-upload endpoint. Write the RFC 822 headers and MIME structure as text, and put a `{ staged }` segment where the attachment's base64 goes; the host splices the file in, so its bytes never enter execute():

  // UTF-8-safe base64 for SHORT header text only (never for file data). btoa() THROWS on code points > 255,
  // so convert text -> UTF-8 bytes EXACTLY ONCE; never also wrap with encodeURIComponent/unescape.
  const b64 = (text) => { const u = new TextEncoder().encode(text); let s = ""; for (const x of u) s += String.fromCharCode(x); return btoa(s); };
  // Non-ASCII HEADER values (Subject, display names) MUST be RFC 2047 encoded-words; a raw UTF-8 byte
  // in an unlabelled header is what a mail client re-reads as CP1252 (mojibake). ASCII passes through.
  const encHeader = (text) => /[^\x00-\x7F]/.test(text) ? `=?UTF-8?B?${b64(text)}?=` : text;
  const boundary = "----cm-mime-boundary";   // a FIXED literal: a re-sent request must be byte-identical
  const head = [
    `From: me`,
    `To: recipient@example.com`,
    `Subject: ${encHeader(subject)}`,   // subject is your plain string; encHeader RFC 2047-encodes it only if non-ASCII
    `MIME-Version: 1.0`,
    `Content-Type: multipart/mixed; boundary="${boundary}"`,
    ``,                                  // blank line: the header block MUST end here, before the first staged segment
    `--${boundary}`,
    `Content-Type: text/plain; charset="UTF-8"`,
    ``,
    `<email body text>`,
    ``,
    `--${boundary}`,
    `Content-Type: application/pdf; name="q.pdf"`,   // the type and filename you registered
    `Content-Disposition: attachment; filename="q.pdf"`,
    `Content-Transfer-Encoding: base64`,
    ``,
    ``,                                  // ends in a blank line + CRLF: the base64 starts on the next line
  ].join("\r\n");
  await codemode.request({
    method: "POST",
    path: "/upload/gmail/v1/users/me/messages/send",   // drafts: POST /upload/gmail/v1/users/me/drafts, PUT /upload/gmail/v1/users/me/drafts/{id}
    query: { uploadType: "media" },
    contentType: "message/rfc822",
    composed: { segments: [
      { text: head },
      { staged: { file_handle, token }, encoding: "base64-lines" },   // 76-char lines, CRLF after every line incl. the last
      { text: `--${boundary}--\r\n` },
    ] },
  });

Notes:
- The body is the raw RFC 822 message: no base64url, no `{ raw }`, no JSON. `composed` cannot be combined with `body`, `rawBody`, `bodyBase64` or `multipart`, and the JSON endpoint /gmail/v1/users/me/messages/send refuses it — use the /upload/ path.
- Every header, including all of To/Cc/Bcc, and the blank line that ends them must come before the first staged segment; a staged segment before the header block ends is denied.
- Keep the message reproducible: the boundary stays a fixed literal, and nothing in the body may come from `Math.random()`, `Date.now()` or anything else that differs between runs. A request may be re-sent from a new execute() call and must then be byte-identical. Check that your body text does not contain the boundary string; if it does, pick another fixed literal (never a random one).
- Recipients must pass the send inspector's allowlist (see the gmail.users.messages.send.media surface entry). Drafts are not recipient-checked until they are sent.
- Several attachments: repeat the `--${boundary}` part headers as text, each followed by its own staged segment (at most 32 segments in all).
- For an HTML body, change the first inner part to `Content-Type: text/html; charset="UTF-8"`. For both, wrap text+html in a nested `multipart/alternative`.
- UNICODE (don't ship mojibake): non-ASCII in HEADERS (Subject, display names) must be wrapped with `encHeader` (RFC 2047 encoded-word) as shown — an unlabelled UTF-8 byte in a header is re-read as CP1252 and renders as mojibake (an em dash — becomes "Ã¢Â€Â"). Non-ASCII in the BODY text is fine as long as the part declares `charset="UTF-8"`; text segments are sent as UTF-8 exactly once. Never base64 an already-base64'd string.
- `__stagingHost.getFile` is for reading small files in code (parse a CSV, read a PDF's text), not for sending them: it is capped at 8 MiB by default, while the composed path above is limited only by the 35 MiB message cap below.

## Send size limit

The whole assembled message (headers, text and the base64 attachment, about 1.37x the file's size) may be at most 35 MiB (36 700 160 bytes, Gmail's media-upload limit); a larger send is denied before anything is uploaded. That makes the practical ceiling about 25 MiB of original attachment content. If a send is denied for size, shrink or drop the attachment. The JSON `{ raw }` send still works for messages without attachments.
## Downloading an attachment FROM Gmail (gmail.users.messages.attachments.get)

This endpoint returns `{ size, data: <base64url>, attachmentId }`. Use `__stagingHost.stageFromUpstreamJson` (also callable as `__stagingHost.stageFromAttachment`) — the host extracts the `data` field server-side (no 64KB truncation cap, no base64url→base64 conversion needed) and stages the bytes into R2 in one round trip:

  const f = await __stagingHost.stageFromUpstreamJson(
    { method: "GET", path: `/gmail/v1/users/me/messages/${messageId}/attachments/${attachmentId}` },
    "data",            // field name
    "base64url",       // Gmail returns base64url (this is the default; can be omitted)
    filename ?? null,  // optional override; otherwise null
    mimeType ?? null,  // from the parent messages.get part headers — the attachments.get envelope has NO mimeType field
  );
  if (!f.ok) throw new Error(`stage: ${f.status} ${f.message}`);
  return { file_handle: f.file_handle, token: f.token, fetch_url: f.fetch_url, byte_length: f.byte_length };

Gmail's attachments.get envelope never includes a `mimeType` field, so ALWAYS pass the part's mimeType — read it from the parent `messages.get` payload's part headers — as the 5th argument above; skip it and the staged file serves as `application/octet-stream`. Pass `filename` through too, so the eventual `/staging/fetch/*` response carries `X-Filename` and `Content-Disposition: attachment; filename=...`.
## Searching this spec — scan ids first, then drill

Results are truncated at 24000 chars (~6,000 tokens): the overflow is dropped and a `--- TRUNCATED ---` footer added that does NOT say what you lost. If you see it, narrow the query and re-run.

This spec has 119 operations. operationIds alone fit 119 of 119 in one call; operationId + description fits only ~42, so a broad description sweep silently drops the rest. Scan ids, pick the few you need, then fetch their detail:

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


## This connection serves TWO Google APIs on one identity: Gmail AND Google Calendar

Both are reachable through the same `codemode.request()` — Gmail under `/gmail/v1/users/me/...`, Google Calendar under `/calendar/v3/...`. Meetings, availability, invitations and scheduling are in scope on this connection, not just mail. `search` covers both specs at once — operationIds are prefixed `gmail.` and `calendar.`.

Availability varies per operation — see the ACCESS convention above; it applies to both APIs.
