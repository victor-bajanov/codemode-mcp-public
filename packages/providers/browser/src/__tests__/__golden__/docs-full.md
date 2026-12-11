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
                                          // requires staging bindings — NOT enabled on this server
    returnAs?: "stage";                  // requires staging bindings — NOT enabled on this server
  }

`method`, `path`, `query`, `body`, `contentType`, and `rawBody` are codemode's own base fields. `headers`, `bodyBase64`, `multipart`, `composed`, and `returnAs` are extensions this server adds on top of them.

See 'Body modes' for how `rawBody` / `bodyBase64` / `multipart` interact. This interface only covers the call's input — what `codemode.request()` resolves to (success or failure) is described in 'Response envelope'.


## Searching this spec — scan ids first, then drill

Results are truncated at 24000 chars (~6,000 tokens): the overflow is dropped and a `--- TRUNCATED ---` footer added that does NOT say what you lost. If you see it, narrow the query and re-run.

This spec has 637 operations. operationIds alone fit 637 of 637 in one call; operationId + description fits only ~226, so a broad description sweep silently drops the rest. Scan ids, pick the few you need, then fetch their detail:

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


## Provider notes

Browser: raw Chrome DevTools Protocol (CDP) on a Cloudflare Browser Run browser in your own account.

Commands: `POST /cdp/<Domain.method>` with the command's parameters as the JSON body; add `sessionId` to send on a target session (Page.screencastFrameAck, Target.detachFromTarget and Target.sendMessageToTarget take it as `cdpSessionId`). Typical start: `Target.createTarget { url }`, `Target.attachToTarget { targetId, flatten: true }`, then `Page.enable`, `Page.navigate`, `Runtime.evaluate` with that `sessionId`. The answer is `{ result }`.

Events: enable a domain first (`Page.enable`, `Network.enable`, ...), then `POST /events/poll { max?, waitMs?, methods?, sessionId? }` returns `{ events, dropped }` (oldest first; the buffer keeps 500 events or 2 MiB).

Signing in with a stored credential (the owner approves each release on their phone):
1. `GET /credentials/<host>` → `{ host, ref, version? }`.
2. `POST /credentials/<host>/release { ref, version }` in its own execute call → approval_pending; call await_approval, then re-run the same request → `{ status: "injected", host, kinds, expiresAt }`.
3. Drive the browser against `https://<host>/`. Access is read-only: the stored credential is added only to GET and HEAD requests to that host, never to WebSocket connections; credential cookies never enter the browser's cookie jar.
Use https:// URLs for the granted host; other schemes and ports to it are blocked while a credential is live.
While a credential is live, the granted host and every host sharing its registrable domain per the Public Suffix List (for app.example.com, any *.example.com; example.com.au covers only *.example.com.au; separate sites on shared hosting such as *.github.io are not included) accept only GET and HEAD over https on the default port.
While a credential is live, the browser loads pages (top-level, iframes, popups, redirects) only from the granted site (the registrable domain, e.g. any *.example.com, or the exact host for a public suffix); any other page fails with net::ERR_BLOCKED_BY_CLIENT, and `GET /browser/status` then lists `pageSites` with a `note`. A release closes every page not on the granted site, blank pages included, and opens a fresh about:blank if none is left, so attach to your pages again afterwards; it fails with OFF_SITE_PAGES_OPEN only if a worker from another site will not stop. No request to the granted host, page loads included, gets the credential while a page or worker from another site is open: it is refused and such pages (and blank ones) are closed, except a tab navigating itself back to the granted site while it is the only one off it. If a page from another site or a new blank page opens while a release runs, the browser is closed (OFF_SITE_PAGE_DURING_RELEASE); start again. `POST /browser/close` ends the credential.
Cross-origin fetch or XHR requests from other hosts do not get the credential.

Cookie, authorization and injected header values, cookie values and raw header text are always `[redacted]` in events and results; credential values never reach you. Cookie readers, interception (Fetch.*), tracing and Live View are not available. Screenshots and PDFs are allowed and show what the page shows.

`GET /browser/status` reports whether a browser is open and which hosts hold a credential. The browser closes after 4 minutes without a CDP command or event poll, 60 minutes after it opened, with `POST /browser/close`, or when a credential ends; closing drops every credential.