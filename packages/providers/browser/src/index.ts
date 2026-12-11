/**
 * The browser provider (plan §2.4–§2.7; card H assembly): raw Chrome
 * DevTools Protocol against a Cloudflare Browser Run browser in the user's
 * own account, through the ordinary permission surface, plus host operations
 * for events, status, close and approved credential release.
 */
import type { ApiProvider } from "@local/scaffold";
import type { SurfaceReview } from "@local/shared";
import specJson from "./spec.json" with { type: "json" };
import { cdpSurfaceReview } from "./surface-review";
import { credentialSurfaceReview } from "./credentials/surface";
import { hostOpSurfaceReview } from "./host-ops";
import {
  browserAudit,
  browserCompleteAuthHook,
  browserOAuth,
  browserRequestHeaders,
  browserTokenRotation,
  type BrowserProps,
} from "./oauth";
import { BROWSER_API_BASE_URL, createBrowserTransport } from "./transport";

const spec = specJson as unknown as ApiProvider["spec"];

const surfaceReview: SurfaceReview = Object.freeze({
  ...cdpSurfaceReview,
  ...credentialSurfaceReview,
  ...hostOpSurfaceReview,
});

/** Served as the `docs` tool's "provider" section. */
export const BROWSER_EXECUTE_HINT = [
  "Browser: raw Chrome DevTools Protocol (CDP) on a Cloudflare Browser Run browser in your own account.",
  "",
  "Commands: `POST /cdp/<Domain.method>` with the command's parameters as the JSON body; add `sessionId` to send on a target session (Page.screencastFrameAck, Target.detachFromTarget and Target.sendMessageToTarget take it as `cdpSessionId`). Typical start: `Target.createTarget { url }`, `Target.attachToTarget { targetId, flatten: true }`, then `Page.enable`, `Page.navigate`, `Runtime.evaluate` with that `sessionId`. The answer is `{ result }`.",
  "",
  "Events: enable a domain first (`Page.enable`, `Network.enable`, ...), then `POST /events/poll { max?, waitMs?, methods?, sessionId? }` returns `{ events, dropped }` (oldest first; the buffer keeps 500 events or 2 MiB).",
  "",
  "Signing in with a stored credential (the owner approves each release on their phone):",
  "1. `GET /credentials/<host>` → `{ host, ref, version? }`.",
  "2. `POST /credentials/<host>/release { ref, version }` in its own execute call → approval_pending; call await_approval, then re-run the same request → `{ status: \"injected\", host, kinds, expiresAt }`.",
  "3. Drive the browser against `https://<host>/`. Access is read-only: the stored credential is added only to GET and HEAD requests to that host, never to WebSocket connections; credential cookies never enter the browser's cookie jar.",
  "Use https:// URLs for the granted host; other schemes and ports to it are blocked while a credential is live.",
  "While a credential is live, the granted host and every host sharing its registrable domain per the Public Suffix List (for app.example.com, any *.example.com; example.com.au covers only *.example.com.au; separate sites on shared hosting such as *.github.io are not included) accept only GET and HEAD over https on the default port.",
  "While a credential is live, the browser loads pages (top-level, iframes, popups, redirects) only from the granted site (the registrable domain, e.g. any *.example.com, or the exact host for a public suffix); any other page fails with net::ERR_BLOCKED_BY_CLIENT, and `GET /browser/status` then lists `pageSites` with a `note`. A release closes every page not on the granted site, blank pages included, and opens a fresh about:blank if none is left, so attach to your pages again afterwards; it fails with OFF_SITE_PAGES_OPEN only if a worker from another site will not stop. No request to the granted host, page loads included, gets the credential while a page or worker from another site is open: it is refused and such pages (and blank ones) are closed, except a tab navigating itself back to the granted site while it is the only one off it. If a page from another site or a new blank page opens while a release runs, the browser is closed (OFF_SITE_PAGE_DURING_RELEASE); start again. `POST /browser/close` ends the credential.",
  "Cross-origin fetch or XHR requests from other hosts do not get the credential.",
  "",
  "Cookie, authorization and injected header values, cookie values and raw header text are always `[redacted]` in events and results; credential values never reach you. Cookie readers, interception (Fetch.*), tracing and Live View are not available. Screenshots and PDFs are allowed and show what the page shows.",
  "",
  "`GET /browser/status` reports whether a browser is open and which hosts hold a credential. The browser closes after 4 minutes without a CDP command or event poll, 60 minutes after it opened, with `POST /browser/close`, or when a credential ends; closing drops every credential.",
].join("\n");

export const BROWSER_COMPACT_HINT =
  "Raw CDP: POST /cdp/<Domain.method>, events via POST /events/poll. Stored sign-in: GET then POST /credentials/<host>/release (owner approval; read-only GET/HEAD).";

export const browserProvider: ApiProvider<BrowserProps> = {
  name: "browser",
  displayName: "Browser",
  oauth: browserOAuth,
  completeAuthHook: browserCompleteAuthHook,
  spec,
  surfaceReview,
  apiBaseUrl: BROWSER_API_BASE_URL,
  tokenRotation: browserTokenRotation,
  requestHeaders: browserRequestHeaders,
  audit: browserAudit,
  executeHint: BROWSER_EXECUTE_HINT,
  compactHint: BROWSER_COMPACT_HINT,
  createTransport: createBrowserTransport,
};

export { spec, surfaceReview, hostOpSurfaceReview };
export type { BrowserProps } from "./oauth";
export type { BrowserTransportEnv } from "./transport";
