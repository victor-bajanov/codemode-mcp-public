/**
 * The browser provider's fixed texts (plan §2.13). With the scaffold's
 * secret texts (`@local/scaffold/secrets`, re-exported here as
 * `SECRET_TEXTS`) and card F's `CF_TEXTS` (re-exported, never redefined),
 * these are the only words about a credential, the browser or a CDP failure
 * that reach the model. None is built from vault, Browser Run, Chrome or
 * request text, and none carries a value or a vault label.
 */
export { SECRET_TEXTS } from "@local/scaffold/secrets";
export { CF_TEXTS } from "./oauth";

export const BROWSER_TEXTS = Object.freeze({
  PASSWORD_REFUSED:
    "This vault entry holds a password field. The browser provider injects only fields tagged cookie: or header:; use an entry with only those fields",
  TEXT_REFUSED:
    "This vault entry holds an untagged field. The browser provider injects only fields tagged cookie: or header:",
  ENTRY_MALFORMED: "The stored credential is not a valid cookie or header value",
  RELEASE_BODY_INVALID: "The body must be { ref, version? } exactly as GET /credentials/{host} returned them",
  INTERCEPT_UNAVAILABLE:
    "The browser could not start request interception, so the credential was not released; try again later",
  BROWSER_START_FAILED: "Could not start a browser session",
  BROWSER_LOST: "The browser session ended (closed, idle, credential expired or revoked); start again",
  RESULT_TOO_LARGE: "The CDP result is too large to return",
  CDP_METHOD_NOT_FOUND: "This CDP method is not available on this browser",
  CDP_INVALID_PARAMS: "Invalid parameters for this CDP method",
  CDP_FAILED: "The CDP command failed",
  /** Card D: a page off the granted site was not loaded (status note and audit). */
  PAGE_OFF_SITE:
    "While a credential is live the browser only loads pages from the granted site; end the credential (POST /browser/close) to visit other sites. A tab left on a blocked site is closed at the next credentialed request from any tab unless it is navigated back to the granted site first",
  /** CR3 fix 4: a foreign or new blank page opened during the release; the purge closed the browser. */
  OFF_SITE_PAGE_DURING_RELEASE:
    "A page from another site, or a new blank page, opened while the credential was being released; the browser session was closed, start again",
  /** Card D: a release that could not close every page or worker it cannot vouch for. */
  OFF_SITE_PAGES_OPEN:
    "A page or worker from another site is still open after the release closed other sites' pages; POST /browser/close, then release again",
  /** Injector-internal: a reply to a paused request could not be sent. */
  PAUSED_REPLY_FAILED: "The browser did not accept the reply to a paused request",
});

export type BrowserTextKey = keyof typeof BROWSER_TEXTS;

/** `BROWSER_START_FAILED` with the HTTP status of the failed start, when known
 *  ("Could not start a browser session (status N)"). Only an integer status
 *  is ever added; nothing from the answer's body or status text. */
export function browserStartFailedText(status?: number): string {
  return typeof status === "number" && Number.isInteger(status) && status >= 100 && status <= 599
    ? `${BROWSER_TEXTS.BROWSER_START_FAILED} (status ${status})`
    : BROWSER_TEXTS.BROWSER_START_FAILED;
}

/**
 * The one error the browser code throws towards the sandbox (plan §2.8: the
 * channel rejects with it). Its message is always a `BROWSER_TEXTS` constant
 * chosen by `code` (plus an integer status for `BROWSER_START_FAILED`); no
 * CDP, Chrome or Browser Run text and no `cause` is ever attached.
 */
export class BrowserError extends Error {
  readonly code: BrowserTextKey;
  constructor(code: BrowserTextKey, opts: { status?: number } = {}) {
    // An unknown code (a bug, or `as` abuse) still yields fixed text.
    const known = Object.hasOwn(BROWSER_TEXTS, code);
    const c: BrowserTextKey = known ? code : "CDP_FAILED";
    super(c === "BROWSER_START_FAILED" ? browserStartFailedText(opts.status) : BROWSER_TEXTS[c]);
    this.name = "BrowserError";
    this.code = c;
  }
}

/** A CDP JSON-RPC error code as a `BrowserError` (plan §2.8, F9); Chrome's
 *  message is never read. */
export function cdpError(rpcCode: unknown): BrowserError {
  if (rpcCode === -32601) return new BrowserError("CDP_METHOD_NOT_FOUND");
  if (rpcCode === -32602) return new BrowserError("CDP_INVALID_PARAMS");
  return new BrowserError("CDP_FAILED");
}
