/**
 * Credential injection on paused requests (plan §2.6 "Fetch ownership and
 * injection", F7, F8; M-adj G1–G3; C-adj G-C1; G-adj fixes 2, 4–8).
 *
 * Arming (`armInterception`, run by the connection before any sandbox
 * command): `Fetch.enable` on the root browser session (pattern `*`, Request
 * stage, 10 s deadline), then a fresh `about:blank` page, then a close sent
 * to every other target, then `Target.getTargets` (default filter, explicit)
 * polled for up to 3 s until only the fresh page is left. Chromium
 * attaches the interceptor when a loader factory is created, so documents and
 * workers that existed before `Fetch.enable` would not pause; closing them
 * means everything the sandbox can reach was created under interception.
 * The connection's `interceptionArmed` is the result; a release is refused
 * unless it is true.
 *
 * Every `Fetch.requestPaused` gets exactly one reply (a rejected
 * `continueRequest` is followed by one `failRequest(Failed)`):
 *
 * 0. Pages (card D, owner answer to E-C1, option d): while any grant is
 *    live, a `Document` request (top-level navigation, iframe, popup or new
 *    target, a redirect hop) whose host is not on a live grant's granted
 *    site (`grantedSite`: the registrable domain and its subdomains, or the
 *    exact host for a public-suffix grant host) is failed `BlockedByClient`
 *    and reported `PAGE_OFF_SITE`, so no other site's page runs while the
 *    browser holds a credential. A page on the site still gets the
 *    credential only on the exact granted host (2). Unparseable URLs and
 *    data:/blob: documents are refused if they pause (they are served by
 *    non-network loaders and normally do not); about:blank and srcdoc frames
 *    never pause and run in their creator's origin. Workers are not
 *    `Document`s: service, shared and dedicated workers must be same-origin
 *    with the page that starts them, so a foreign worker needs a foreign
 *    page first. Targets that existed before arming were closed at arming;
 *    pages opened before a grant are checked at release (flow.ts).
 * 1. The URL is parsed with `new URL`; its hostname (lower-cased and
 *    punycoded by the parser; one trailing dot stripped for the lookup only)
 *    is compared with the live grants' hosts. The page origin is never read.
 * 2. Exact host:
 *    - not exactly `https://<host>/…` on the default port, without userinfo
 *      or a trailing dot → failed (`BlockedByClient`), nothing attached;
 *    - `holder.use(host)` (lease re-check); `undefined` → `AccessDenied` and
 *      the browser closed (F4);
 *    - a CORS preflight (`OPTIONS` with `Access-Control-Request-Method`, no
 *      method override) → continued untouched (held-value backstop), no
 *      budget; also for hosts in a grant's cookie scope (owner decision
 *      2026-12-09: X's pages on x.com call api.x.com);
 *    - method not GET/HEAD, a WebSocket handshake, or a method-override
 *      header → `BlockedByClient`;
 *    - a cross-site signal (an `Origin` that is not exactly `https://<h>`
 *      with `h` on the granted host's site (owner decision 2026-12-09), or
 *      `isSameSite: false`, which Chrome 152 never sets at the pause) →
 *      `BlockedByClient`, for cookie grants as well as header grants (no
 *      SameSite attribute guards a header-only cookie). Only cross-origin
 *      fetch/XHR carry an `Origin`: no-cors subresources, frames and
 *      navigations from another site are not refused (residual, E-C1);
 *    - a held header field named `cookie`, a cookie field, or a paused
 *      `Cookie` header that could not be put in one header safely (see
 *      `mergeCookie`) → `Failed`, nothing attached;
 *    - over `MAX_REQUESTS_PER_GRANT` → `BlockedByClient`;
 *    - otherwise header fields are merged in; a header-only grant's override
 *      carries no `Cookie` header, so Chrome builds the jar line itself
 *      (with user cookie blocking and partitioned cookies, which the paused
 *      line, Chrome's SameSite-filtered `FetchCookies` line, lacks); cookie
 *      fields are put in
 *      this one request's `Cookie` header (header-only cookies, owner
 *      decision 2026-12-08): ours first, then the paused jar line's other
 *      pairs, exactly one `Cookie` header; a name the site has rotated
 *      since the grant's first injected request passes as the jar holds it
 *      (card K, sticky per grant; memory in this closure only, dropped
 *      with the grant; grant ids are unique) (see `mergeCookie` for the rules
 *      and the Chrome behaviour they rest on: the paused header carries the
 *      jar line, a `continueRequest` Cookie header replaces it on the wire
 *      since M145, overrides are dropped on redirects). A credential cookie
 *      is never written to the browser's cookie jar (no `Storage.setCookies`
 *      / `Network.setCookie(s)`), so it rides only checked requests: never a
 *      WebSocket handshake, never another host.
 * 3. A host in a grant's cookie scope (`inCookieScope`: the grant's
 *    registrable domain per the Public Suffix List and every host under it,
 *    where a site may have set its own session cookie)
 *    gets the same limits (exact form, lease re-check, GET/HEAD, no
 *    WebSocket, no method override) but nothing is attached and no budget is
 *    spent; it is otherwise continued untouched. The limits stay because
 *    cookies the site sets itself still enter the jar.
 * 4. Any other request is continued untouched, unless a grant is live and a
 *    paused header value already contains a held value (backstop) → failed.
 *
 * Nothing here logs, and no error is built from CDP or request text:
 * failures are reported through `report` as fixed `BROWSER_TEXTS` keys.
 */
import type { HeldField, SecretHolder } from "@local/scaffold/secrets";
import type { CdpChannel } from "./cdp/channel";
import { COOKIE_NAME, COOKIE_VALUE } from "./credentials/syntax";
import { publicSuffix, registrableDomain } from "./psl";
import { BrowserError, type BrowserTextKey } from "./texts";

/** The `Fetch.enable` patterns: every URL, paused before it is sent. */
export const FETCH_PATTERNS: ReadonlyArray<{ urlPattern: string; requestStage: "Request" }> = Object.freeze([
  Object.freeze({ urlPattern: "*", requestStage: "Request" as const }),
]);

/** Requests to the granted host one grant may carry (F8). */
export const MAX_REQUESTS_PER_GRANT = 1000;

/** Deadline on `Fetch.enable` (the connection has its own 30 s per command). */
export const ENABLE_TIMEOUT_MS = 10_000;

/** Deadline on the target list a credentialed request waits for (DK-adj
 *  fix 2); within `ENABLE_TIMEOUT_MS`. */
export const TARGET_CHECK_TIMEOUT_MS = 5_000;

/** Arming polls `Target.getTargets` this often while closed targets go away… */
export const ARM_POLL_MS = 100;
/** …for at most this long (within `ENABLE_TIMEOUT_MS`), then fails closed. */
export const ARM_SETTLE_MS = 3_000;

/** The protocol's default `Target.getTargets` filter, passed explicitly: every
 *  target but `browser` and `tab` (`[{}]` would add them; omitting it would
 *  follow any `setDiscoverTargets` filter). */
export const TARGET_FILTER: ReadonlyArray<{ type?: string; exclude?: boolean }> = Object.freeze([
  Object.freeze({ type: "browser", exclude: true }),
  Object.freeze({ type: "tab", exclude: true }),
  Object.freeze({}),
]);

const ALLOWED_METHODS: ReadonlySet<string> = new Set(["GET", "HEAD"]);
const METHOD_OVERRIDE_HEADERS: ReadonlySet<string> = new Set([
  "x-http-method-override",
  "x-method-override",
  "x-http-method",
]);
const IPV4 = /^\d+\.\d+\.\d+\.\d+$/;
/** Never in any header value sent on. */
const UNSAFE_HEADER_VALUE = /[\r\n\0]/;

export interface InjectorDeps {
  holder: SecretHolder;
  channel: CdpChannel;
  /** Fixed-key failure reports (for an audit line); never a value or CDP text. */
  report?: (code: BrowserTextKey) => void;
}

export interface Injector {
  enable(): Promise<void>;
  onRequestPaused(e: unknown): Promise<void>;
}

/** Sends `Fetch.enable` on the root session under `ENABLE_TIMEOUT_MS`;
 *  rejects with `BrowserError("INTERCEPT_UNAVAILABLE")` on any failure. */
export async function enableInterception(channel: CdpChannel): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      channel.send("Fetch.enable", { patterns: FETCH_PATTERNS.map((p) => ({ ...p })) }),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("timeout")), ENABLE_TIMEOUT_MS);
      }),
    ]);
  } catch {
    throw new BrowserError("INTERCEPT_UNAVAILABLE");
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

function targetIds(answer: unknown): unknown[] | undefined {
  const infos = typeof answer === "object" && answer !== null ? (answer as { targetInfos?: unknown }).targetInfos : undefined;
  if (!Array.isArray(infos)) return undefined;
  return infos.map((t) => (typeof t === "object" && t !== null ? (t as { targetId?: unknown }).targetId : undefined));
}

function listTargets(channel: CdpChannel): Promise<unknown> {
  return channel.send("Target.getTargets", { filter: TARGET_FILTER.map((f) => ({ ...f })) });
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/**
 * Arms a fresh connection (G-adj fix 2; sec-g R1-1, R1-2): `Fetch.enable`, a
 * fresh `about:blank` page, a close sent to every other target (a rejected
 * close is ignored: workers cannot be closed and go with their page), then
 * `Target.getTargets` polled every `ARM_POLL_MS` until it lists only the
 * fresh page (`true`) or `ARM_SETTLE_MS` passes (`false`, fail closed: the
 * verdict rests only on that list). Never throws; never reads CDP text.
 */
export async function armInterception(channel: CdpChannel): Promise<boolean> {
  try {
    await enableInterception(channel);
    const created = await channel.send("Target.createTarget", { url: "about:blank" });
    const fresh = typeof created === "object" && created !== null ? (created as { targetId?: unknown }).targetId : undefined;
    if (typeof fresh !== "string" || fresh === "") return false;
    const before = targetIds(await listTargets(channel));
    if (before === undefined) return false;
    for (const id of before) {
      if (id === fresh) continue;
      if (typeof id !== "string" || id === "") return false;
      try {
        await channel.send("Target.closeTarget", { targetId: id });
      } catch {
        // ignored: the final list decides
      }
    }
    const polls = Math.floor(ARM_SETTLE_MS / ARM_POLL_MS);
    for (let i = 0; ; i++) {
      let after: unknown[] | undefined;
      try {
        after = targetIds(await listTargets(channel));
      } catch {
        after = undefined;
      }
      if (after !== undefined && after.length === 1 && after[0] === fresh) return true;
      if (i >= polls) return false;
      await sleep(ARM_POLL_MS);
    }
  } catch {
    return false;
  }
}

/**
 * Whether `reqHost` is in the cookie scope of `grantHost`: a host other than
 * the granted one where a cookie the granted host's site sets for itself can
 * also be sent (plan §9, card S; Public Suffix List via `./psl`, ICANN +
 * private sections, Chromium parity). Such hosts get the read-only limits.
 *
 * - The same host, or an IP-literal grant host → `false` (IP cookies are
 *   host-only).
 * - The grant host has a registrable domain R (`registrableDomain`) → in
 *   scope iff `reqHost` is R or ends with `.R`. A site can set a cookie for
 *   any ancestor up to R, never for a public suffix, and a cookie for R is
 *   sent to every host under it, so `foo.github.io` and `bar.github.io`, or
 *   `example.com.au` and `other.com.au`, share nothing. This is a string
 *   match, not a second lookup: it also covers a request host the list cannot
 *   classify, and a host under a deeper public suffix inside R
 *   (`bucket.s3.amazonaws.com` under `amazonaws.com`), which a Domain=R
 *   cookie still domain-matches. Over-blocking there is the safe direction.
 * - The grant host is itself a public suffix (`github.io`, `foo.kobe.jp`, a
 *   single label such as `intranet` under the default rule) → `false`:
 *   Chrome keeps a public suffix's cookies host-only, so no other host can
 *   receive them.
 * - The list cannot classify the grant host (`publicSuffix` is `undefined`
 *   but it is not an IP; e.g. `a$b.example.com`) → fail closed with the
 *   pre-PSL rule: every host under any suffix of it with at least two labels
 *   (and under the host itself) is limited.
 *
 * `reqHost` arrives in `parseUrl`'s bare form (one trailing dot stripped); any
 * further trailing dots are ignored here so such a host is limited rather
 * than missed (it then fails the exact-form check). `grantHost` is a
 * normalised grant host (`new URL` hostname form, no trailing dot).
 */
export function inCookieScope(reqHost: string, grantHost: string): boolean {
  if (reqHost === grantHost) return false;
  if (IPV4.test(grantHost) || grantHost.includes(":") || grantHost.includes("[")) return false;
  const req = reqHost.replace(/\.+$/, "");
  const under = (d: string): boolean => req === d || req.endsWith(`.${d}`);
  const domain = registrableDomain(grantHost);
  if (domain !== undefined) return under(domain);
  if (publicSuffix(grantHost) !== undefined) return false;
  // Unclassifiable grant host: fail closed (over-block).
  if (req.endsWith(`.${grantHost}`)) return true;
  const labels = grantHost.split(".");
  for (let k = 2; k <= labels.length; k++) {
    if (under(labels.slice(-k).join("."))) return true;
  }
  return false;
}

/**
 * The site pages may load from while a grant for `grantHost` is live (card
 * D, E-C1 option d): its registrable domain (Public Suffix List) and every
 * host under it; or, when it has none (a public suffix such as `github.io`
 * or a single label such as `intranet`, whose cookies Chrome keeps
 * host-only; an IP literal; a host the list cannot classify, which
 * `normaliseTargetHost` refuses to hold anyway), the exact host only.
 * Returned as `{ domain }` (that domain and its subdomains) or `{ exact }`.
 */
export function grantedSite(grantHost: string): { domain: string } | { exact: string } {
  const d = registrableDomain(grantHost);
  return d !== undefined ? { domain: d } : { exact: grantHost };
}

/** Whether a page on `host` (`new URL` hostname form, at most the one trailing
 *  dot `parseUrl` strips already gone; any other trailing dot makes it a
 *  different host and refused) is on the granted site of any of
 *  `grantHosts`: the exact grant host, or a host whose registrable domain
 *  is the grant's. This decides only whether a page may load: the credential
 *  itself still goes only to the exact granted host (`exact`). */
export function onGrantedSite(host: string, grantHosts: readonly string[]): boolean {
  for (const g of grantHosts) {
    if (host === g) return true;
    const site = grantedSite(g);
    // CR3 fix 1: the host's own registrable domain must be the grant's; a
    // host under a deeper (private) suffix, e.g. `x.s3.amazonaws.com` for a
    // grant on `sts.amazonaws.com`, is another site. (`inCookieScope` stays
    // a suffix match: it only limits.)
    if ("domain" in site && registrableDomain(host) === site.domain) return true;
  }
  return false;
}

/**
 * Whether a target's URL is one the host can vouch for while grants for
 * `grantHosts` are live (strict; DK-adj fixes 1 and 3): an `https:` URL in
 * the injector's exact form (default port, no userinfo, no trailing dot) on
 * the granted site, or a `blob:` whose origin is such a URL. Blank-class
 * URLs (`about:*`, `""`, `data:`) are not vouched for: an `about:blank`
 * popup inherits its opener's origin, which `TargetInfo` does not show.
 */
export function isAllowedPageUrl(url: string, grantHosts: readonly string[]): boolean {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  if (u.protocol === "blob:") {
    const origin = u.origin;
    return origin !== "null" && isAllowedPageUrl(`${origin}/`, grantHosts);
  }
  if (u.protocol !== "https:" || u.port !== "" || u.username !== "" || u.password !== "") return false;
  if (u.hostname.endsWith(".")) return false;
  return onGrantedSite(u.hostname, grantHosts);
}

/** The blank class (`about:*`, `""`, `data:`): no site's network content,
 *  but possibly written by whoever opened it. */
export function isBlankClassUrl(url: string): boolean {
  if (url === "") return true;
  try {
    const p = new URL(url).protocol;
    return p === "about:" || p === "data:";
  } catch {
    return false;
  }
}

interface TargetRow {
  id: string | undefined;
  type: unknown;
  url: string | undefined;
}

function readTargets(answer: unknown): TargetRow[] | undefined {
  const infos = typeof answer === "object" && answer !== null ? (answer as { targetInfos?: unknown }).targetInfos : undefined;
  if (!Array.isArray(infos)) return undefined;
  return infos.map((t) => {
    const o = typeof t === "object" && t !== null ? (t as { targetId?: unknown; type?: unknown; url?: unknown }) : {};
    return {
      id: typeof o.targetId === "string" && o.targetId !== "" ? o.targetId : undefined,
      type: o.type,
      url: typeof o.url === "string" ? o.url : undefined,
    };
  });
}

const vouched = (t: TargetRow, hosts: readonly string[]): boolean => t.url !== undefined && isAllowedPageUrl(t.url, hosts);

/** A blank-class target the host itself created or kept (re-check fix A):
 *  its id is trusted and its URL is still blank; a trusted id with any
 *  other URL counts for nothing. */
const trustedBlank = (t: TargetRow, trusted: ReadonlySet<string>): boolean =>
  t.id !== undefined && trusted.has(t.id) && t.url !== undefined && isBlankClassUrl(t.url);

/**
 * The release step (card D, DK-adj fix 1; re-check fixes A and B): close
 * every target the host cannot vouch for, then verify. On the root session,
 * with the arming command set: `Target.getTargets` (`TARGET_FILTER`);
 * `Target.closeTarget` for every target that is not `isAllowedPageUrl` on
 * the site of `grantHosts` (every `about:` URL, `""`, `data:`, foreign
 * `blob:`, `chrome-error:`, foreign, http, unparseable, no URL; a rejected
 * close is ignored, the final list decides); `Target.createTarget({url:
 * "about:blank"})` when no vouched page is left (its id is `fresh`); then the
 * list polled every `ARM_POLL_MS` for up to `ARM_SETTLE_MS` until every
 * target is vouched for or is `fresh` and still blank.
 *
 * If that window ends with an unvouched target still listed (a frame or
 * worker target that will not close on its own, re-check fix B), one second
 * pass: close every `page` target except `fresh`, on-site ones included
 * (frames and dedicated or shared workers go with their pages), create a
 * fresh about:blank if none is listed, and poll once more for up to
 * `ARM_SETTLE_MS`. A clean first window runs no second pass.
 *
 * Returns `{ ids }` (the ids then listed, `trusted` for
 * `targetsStillVouched`), `"deadline"` when something unvouched is still
 * listed after both windows, or `"cdp"` (CR3 fix 5) for a rejected or
 * malformed listing, a target without an id, or a rejected or id-less
 * `createTarget`. Never throws; never reads CDP text.
 */
export type VouchResult = { ids: ReadonlySet<string> } | "deadline" | "cdp";

export async function vouchTargetsForRelease(channel: CdpChannel, grantHosts: readonly string[]): Promise<VouchResult> {
  /** CR3 fix 5: a CDP failure is not "pages open". */
  class CdpFailure extends Error {}
  const list = async (): Promise<TargetRow[]> => {
    const rows = readTargets(await listTargets(channel));
    if (rows === undefined || rows.some((t) => t.id === undefined)) throw new CdpFailure();
    return rows;
  };
  const close = async (id: string): Promise<void> => {
    try {
      await channel.send("Target.closeTarget", { targetId: id });
    } catch {
      // ignored: the final list decides
    }
  };
  const create = async (): Promise<string> => {
    const created = await channel.send("Target.createTarget", { url: "about:blank" });
    const id = typeof created === "object" && created !== null ? (created as { targetId?: unknown }).targetId : undefined;
    if (typeof id !== "string" || id === "") throw new CdpFailure();
    return id;
  };
  /** Polls until every target passes; the passing list, or `"late"`. */
  const settle = async (fresh: string | undefined): Promise<TargetRow[] | "late"> => {
    const ok = new Set(fresh !== undefined ? [fresh] : []);
    const polls = Math.floor(ARM_SETTLE_MS / ARM_POLL_MS);
    for (let i = 0; ; i++) {
      const now = await list();
      if (now.every((t) => vouched(t, grantHosts) || trustedBlank(t, ok))) return now;
      if (i >= polls) return "late";
      await sleep(ARM_POLL_MS);
    }
  };
  const ids = (rows: TargetRow[]): ReadonlySet<string> => new Set(rows.flatMap((t) => (t.id !== undefined ? [t.id] : [])));
  try {
    const first = await list();
    for (const t of first) if (!vouched(t, grantHosts)) await close(t.id!);
    let fresh: string | undefined;
    if (!first.some((t) => t.type === "page" && vouched(t, grantHosts))) fresh = await create();
    const once = await settle(fresh);
    if (once !== "late") return { ids: ids(once) };
    // Re-check fix B: close every page but `fresh`; what remains goes with them.
    const listed = await list();
    for (const t of listed) if (t.type === "page" && t.id !== fresh) await close(t.id!);
    if (fresh === undefined || !listed.some((t) => t.id === fresh)) fresh = await create();
    const twice = await settle(fresh);
    return twice === "late" ? "deadline" : { ids: ids(twice) };
  } catch {
    return "cdp";
  }
}

/** The after-`hold` check (DK-adj fix 1.2, re-check fix A): every target is
 *  vouched for, or is one of `trusted` (the release step's survivors and
 *  fresh page) and still blank. `false` on a rejected or malformed answer. */
export async function targetsStillVouched(
  channel: CdpChannel,
  grantHosts: readonly string[],
  trusted: ReadonlySet<string>,
): Promise<boolean> {
  try {
    const now = readTargets(await listTargets(channel));
    return now !== undefined && now.every((t) => vouched(t, grantHosts) || trustedBlank(t, trusted));
  } catch {
    return false;
  }
}

/** The target type the per-request check skips (DK-adj fix 2, re-check
 *  fix C: every other type counts, unknown and new ones included, so the
 *  check fails closed). Not `iframe`: what a frame whose Document was
 *  refused lists is unknown (runbook L16), and a foreign frame cannot load
 *  in an on-site page anyway (a service-worker-served one is the documented
 *  residual). */
const REQUEST_CHECK_SKIPPED_TYPE = "iframe";

/**
 * The per-request check (card D, DK-adj fix 2): before a credential is
 * attached, list the targets (root session, `TARGET_FILTER`, within
 * `TARGET_CHECK_TIMEOUT_MS`) and look at every target but iframes. Non-strict: an
 * allowed page (`isAllowedPageUrl`) or the blank class passes (during a
 * grant only on-site pages or the sandbox can open a blank one). Returns
 * `undefined` on a rejected, malformed or late answer; else whether any is
 * off-site, and the ids to close on a hit: every off-site one and every
 * blank-class page (a foreign page may have written into it). This catches
 * a foreign page that committed without a `Document` pause (service-worker
 * served, bfcache, prerender activation) at its first credentialed request.
 */
async function requestTargetCheck(
  list: () => Promise<TargetRow[] | undefined>,
  grantHosts: readonly string[],
): Promise<{ off: boolean; close: string[]; offIds: string[]; offPages: string[] } | undefined> {
  try {
    const rows = await list();
    if (rows === undefined) return undefined;
    const considered = rows.filter((t) => t.type !== REQUEST_CHECK_SKIPPED_TYPE);
    const offRows = considered.filter((t) => t.url === undefined || !(isAllowedPageUrl(t.url, grantHosts) || isBlankClassUrl(t.url)));
    if (offRows.length === 0) return { off: false, close: [], offIds: [], offPages: [] };
    const blanks = considered.filter((t) => t.type === "page" && t.url !== undefined && isBlankClassUrl(t.url));
    const close = [...new Set([...offRows, ...blanks].flatMap((t) => (t.id !== undefined ? [t.id] : [])))];
    return {
      off: true,
      close,
      // An off-site target without an id stands for "someone else" (`undefined` never matches a frameId).
      offIds: offRows.map((t) => t.id ?? ""),
      offPages: offRows.filter((t) => t.type === "page" && t.id !== undefined).map((t) => t.id!),
    };
  } catch {
    return undefined;
  }
}

/** One `Target.getTargets` under `TARGET_CHECK_TIMEOUT_MS` (the timer always
 *  cleared); `undefined` on a rejected, malformed or late answer. */
async function timedListing(channel: CdpChannel): Promise<TargetRow[] | undefined> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const answer = await Promise.race([
      listTargets(channel),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("timeout")), TARGET_CHECK_TIMEOUT_MS);
      }),
    ]);
    return readTargets(answer);
  } catch {
    return undefined;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * Single-flight target listing for the per-request check (CR3 fix 7): at
 * most one `Target.getTargets` in flight. A caller that arrives while one is
 * in flight waits for the next listing, sent once the current one settles
 * and shared by every caller that arrived meanwhile, so a listing never
 * answers a pause that arrived after it was sent. A waiting caller may wait
 * for up to two listings (each under `TARGET_CHECK_TIMEOUT_MS`).
 */
function singleFlightLister(channel: CdpChannel): () => Promise<TargetRow[] | undefined> {
  let inflight: Promise<TargetRow[] | undefined> | undefined;
  let next: Promise<TargetRow[] | undefined> | undefined;
  const start = (): Promise<TargetRow[] | undefined> => {
    const p = timedListing(channel).finally(() => {
      if (inflight === p) inflight = undefined;
    });
    inflight = p;
    return p;
  };
  return () => {
    if (next !== undefined) return next;
    if (inflight === undefined) return start();
    const n = inflight.then(
      () => undefined,
      () => undefined,
    ).then(() => {
      next = undefined;
      return start();
    });
    next = n;
    return n;
  };
}

interface Paused {
  requestId: string;
  sessionId: string | undefined;
  url: unknown;
  method: unknown;
  headers: unknown;
  resourceType: unknown;
  /** The paused request's `frameId` (a navigation's own frame token). */
  frameId: unknown;
  isSameSite: boolean | undefined;
  responseStage: boolean;
}

function readPaused(e: unknown): Paused | undefined {
  if (typeof e !== "object" || e === null) return undefined;
  const { method, params, sessionId } = e as { method?: unknown; params?: unknown; sessionId?: unknown };
  if (method !== "Fetch.requestPaused" || typeof params !== "object" || params === null) return undefined;
  const p = params as Record<string, unknown>;
  if (typeof p.requestId !== "string" || p.requestId === "") return undefined;
  const req = typeof p.request === "object" && p.request !== null ? (p.request as Record<string, unknown>) : {};
  return {
    requestId: p.requestId,
    sessionId: typeof sessionId === "string" && sessionId !== "" ? sessionId : undefined,
    url: req.url,
    method: req.method,
    headers: req.headers,
    resourceType: p.resourceType,
    frameId: p.frameId,
    isSameSite: typeof req.isSameSite === "boolean" ? req.isSameSite : undefined,
    responseStage: p.responseStatusCode !== undefined || p.responseErrorReason !== undefined,
  };
}

/** The parsed URL and its hostname without one trailing dot, or `undefined`. */
function parseUrl(url: unknown): { u: URL; bare: string } | undefined {
  if (typeof url !== "string") return undefined;
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return undefined;
  }
  const h = u.hostname;
  if (h === "") return undefined;
  return { u, bare: h.endsWith(".") ? h.slice(0, -1) : h };
}

/** Exactly `https://<host>/…`: default port, no userinfo, no trailing dot. */
function isExactForm(u: URL, host: string): boolean {
  return u.protocol === "https:" && u.port === "" && u.hostname === host && u.username === "" && u.password === "";
}

/** The paused headers as `[name, value]` string pairs. */
function headerPairs(paused: unknown): Array<[string, string]> {
  if (typeof paused !== "object" || paused === null || Array.isArray(paused)) return [];
  return Object.entries(paused as Record<string, unknown>).filter((e): e is [string, string] => typeof e[1] === "string");
}

function hasMethodOverride(paused: unknown): boolean {
  return headerPairs(paused).some(([n]) => METHOD_OVERRIDE_HEADERS.has(n.trim().toLowerCase()));
}

/** A cross-site signal: an `Origin` other than the granted origin (the
 *  working signal), or `isSameSite: false`. Chrome 152 does not set
 *  `isSameSite` on `Fetch.requestPaused` and adds `Sec-Fetch-*` only after
 *  the pause, so that branch is a defensive check only. No-cors GETs and
 *  navigations carry no `Origin`, so pages, frames, images and scripts that
 *  another site loads from the granted host are not refused here (accepted
 *  residual, escalation E-C1). The `Origin` comparison is exact (scheme,
 *  host, default port): stricter than same-site, so it needs no Public
 *  Suffix List and stays so (card S). */
function isCrossSite(p: Paused, host: string): boolean {
  if (p.isSameSite === false) return true;
  return headerPairs(p.headers).some(([n, v]) => n.trim().toLowerCase() === "origin" && !isSameSiteOrigin(v, host));
}

/** An `Origin` on the granted host's site (owner decision 2026-12-09: X's
 *  pages on x.com call api.x.com): exactly `https://<h>` (no port, userinfo,
 *  path or trailing dot) with `h` on `host`'s granted site. */
function isSameSiteOrigin(origin: string, host: string): boolean {
  if (origin === `https://${host}`) return true;
  let u: URL;
  try {
    u = new URL(origin);
  } catch {
    return false;
  }
  if (origin !== `https://${u.hostname}` || u.hostname.endsWith(".")) return false;
  return onGrantedSite(u.hostname, [host]);
}

/** A CORS preflight: `OPTIONS` with `Access-Control-Request-Method` and no
 *  method override. Chrome sends it without cookies or credentials; it is
 *  passed on untouched (held-value backstop) and never spends the budget. */
function isPreflight(p: Paused): boolean {
  return (
    p.method === "OPTIONS" &&
    !hasMethodOverride(p.headers) &&
    headerPairs(p.headers).some(([n]) => n.trim().toLowerCase() === "access-control-request-method")
  );
}

/**
 * The one `Cookie` header value for a request: the grant's `cookies` first,
 * in grant order, as `name=value`; then the kept pairs of every paused
 * `cookie` header (name compared trimmed and case-insensitively), split on
 * `;` and trimmed, with empty pieces, `$`-prefixed pieces (`$Version`,
 * `$Path`: RFC 2965 attributes, never cookies) and pairs whose cookie name
 * equals one of ours (exact, case-sensitive: `Session` is not `session`)
 * dropped; joined with `; `. Kept pieces are otherwise passed as they are
 * (quoted values included). Ours come first so a server that reads the
 * first of two same-named cookies still sees ours.
 *
 * Rotation (card K, owner answer to E-CR1, B4): at the grant's first
 * injected request the jar's value for each of our names is remembered (or
 * "absent"). Later, when the jar holds that name with a value other than
 * the remembered one and other than ours, the site has rotated it: from then
 * on (sticky, per grant and name) the jar's pairs for that name pass
 * unchanged and ours is not sent, even if the jar later shows the
 * remembered value again (the vault value is retired for this grant; a
 * site that drops the cookie gets none, not the stale vault value).
 * Otherwise ours replaces same-named jar pairs (the owner rule): an
 * anonymous pre-sign-in cookie of the same name never displaces ours.
 * Detection reads the first jar pair of the name (Chrome orders the more
 * specific path first).
 *
 * Residual (DK-adj K1, cookie tossing): any script on the granted site, or
 * on a same-site sibling page, can set a cookie of the same name; from then
 * on the jar's value (possibly another account's session) is sent instead
 * of ours for the rest of the grant. The vault value does not leak. Nothing
 * in the paused header tells a tossed cookie from a site rotation (backlog
 * B2: tie rotation to a `Set-Cookie` from the granted host).
 *
 * Chrome facts this rests on (pinned 152): the paused `Cookie` header
 * carries the jar's line (since about M130); a `Cookie` header given to
 * `Fetch.continueRequest` replaces the jar's line on the wire (since M145);
 * overrides are dropped on redirects, so a redirect hop pauses again with
 * only its own jar line.
 *
 * Returns the line and the grant's next memory, which the caller records
 * when it hands the request to `continueRequest` (even if that call is then
 * rejected, which has no effect); a request refused before that records
 * nothing.
 *
 * `undefined` (fail closed) when a field's name is not a `COOKIE_NAME` (a
 * token not starting with `$`), its value is
 * not cookie-octets (the release-time class, `credentials/syntax.ts`), two
 * fields share a name, or a paused cookie header holds CR, LF or NUL. The
 * fields were validated at release (flow.ts); this is the backstop.
 */
/** Card K: per grant, what the jar held for each of the grant's cookie
 *  names at its first injected request (`undefined`: absent), and the names
 *  the site has since rotated (the jar wins for those, sticky). In memory
 *  only: never logged, audited, persisted or returned. */
interface CookieMemory {
  readonly first: ReadonlyMap<string, string | undefined>;
  readonly jarWins: ReadonlySet<string>;
}

function mergeCookie(
  paused: unknown,
  cookies: readonly HeldField[],
  memory: CookieMemory | undefined,
): { line: string; next: CookieMemory } | undefined {
  for (const c of cookies) {
    if (!COOKIE_NAME.test(c.name) || !COOKIE_VALUE.test(c.value)) return undefined;
  }
  const names = new Set(cookies.map((c) => c.name));
  if (names.size !== cookies.length) return undefined;
  const kept: Array<{ pair: string; name: string | undefined; value: string | undefined }> = [];
  for (const [name, value] of headerPairs(paused)) {
    if (name.trim().toLowerCase() !== "cookie") continue;
    if (UNSAFE_HEADER_VALUE.test(value)) return undefined;
    for (const piece of value.split(";")) {
      const pair = piece.trim();
      if (pair === "" || pair.startsWith("$")) continue;
      const eq = pair.indexOf("=");
      // A piece without `=` is a nameless cookie; it never matches ours.
      kept.push(eq >= 0 ? { pair, name: pair.slice(0, eq).trim(), value: pair.slice(eq + 1).trim() } : { pair, name: undefined, value: undefined });
    }
  }
  const jarValue = (n: string): string | undefined => kept.find((k) => k.name === n)?.value;
  let next: CookieMemory;
  if (memory === undefined) {
    next = { first: new Map(cookies.map((c) => [c.name, jarValue(c.name)])), jarWins: new Set() };
  } else {
    const jarWins = new Set(memory.jarWins);
    for (const c of cookies) {
      if (jarWins.has(c.name)) continue;
      const v = jarValue(c.name);
      if (v !== undefined && v !== memory.first.get(c.name) && v !== c.value) jarWins.add(c.name);
    }
    next = { first: memory.first, jarWins };
  }
  const ours = cookies.filter((c) => !next.jarWins.has(c.name));
  const replaced = new Set(ours.map((c) => c.name));
  const pairs = [
    ...ours.map((c) => `${c.name}=${c.value}`),
    ...kept.filter((k) => k.name === undefined || !replaced.has(k.name)).map((k) => k.pair),
  ];
  return { line: pairs.join("; "), next };
}

/** The override header list: the paused headers with `injected` merged in
 *  (same names, any case, replaced) and every paused `cookie` header (name
 *  trimmed, any case) left out; with `cookie`, one `Cookie` header, sent
 *  last.
 *
 *  The paused `Cookie` is Chrome's own SameSite-filtered jar line
 *  (`InterceptionJob::FetchCookies`, Chrome 152), built without user cookie
 *  blocking and without partitioned (CHIPS) cookies. A header-only grant
 *  therefore sends no `Cookie` override and leaves the line to Chrome, which
 *  builds it with both; a cookie grant must merge with it (`mergeCookie`),
 *  as the owner decision requires (C-adj R1).
 *
 *  Why leaving it out is enough (Chrome 152 source, CR-adj-cr2 finding 2):
 *  with no `Cookie` in the override, `HeadersOverride::overridden_cookie_`
 *  stays unset and the DevTools header client passes the network stack's
 *  headers through unchanged. The paused `Cookie` was only ever in the CDP
 *  view, never in the request, and the network stack has already set its
 *  own jar line in `URLRequestHttpJob::SetCookieHeaderAndStart` (user
 *  cookie blocking applied, partitioned cookies included) before the header
 *  client runs. */
function mergeHeaders(paused: unknown, injected: readonly HeldField[], cookie?: string): Array<{ name: string; value: string }> {
  const names = new Set(injected.map((f) => f.name.trim().toLowerCase()));
  names.add("cookie");
  const out: Array<{ name: string; value: string }> = [];
  for (const [name, value] of headerPairs(paused)) {
    if (names.has(name.trim().toLowerCase())) continue;
    out.push({ name, value });
  }
  for (const f of injected) out.push({ name: f.name, value: f.value });
  if (cookie !== undefined) out.push({ name: "Cookie", value: cookie });
  return out;
}

type FailReason = "BlockedByClient" | "AccessDenied" | "Failed";

export function createInjector(deps: InjectorDeps): Injector {
  const { holder, channel } = deps;
  const counts = new Map<string, number>();
  const memories = new Map<string, CookieMemory>();
  const listTargetsOnce = singleFlightLister(channel);

  const report = (code: BrowserTextKey): void => {
    try {
      deps.report?.(code);
    } catch {
      // a reporting failure changes nothing
    }
  };

  const send = async (p: Paused, method: string, params: object): Promise<boolean> => {
    try {
      await channel.send(method, { requestId: p.requestId, ...params }, p.sessionId);
      return true;
    } catch {
      return false;
    }
  };
  const fail = async (p: Paused, errorReason: FailReason): Promise<void> => {
    if (!(await send(p, "Fetch.failRequest", { errorReason }))) report("PAUSED_REPLY_FAILED");
  };
  /** A rejected continue is followed by one `failRequest(Failed)`; one report. */
  const proceed = async (p: Paused, params: object = {}): Promise<void> => {
    if (await send(p, "Fetch.continueRequest", params)) return;
    report("PAUSED_REPLY_FAILED");
    await send(p, "Fetch.failRequest", { errorReason: "Failed" });
  };
  /** Continue untouched, unless a grant is live and the paused headers
   *  already carry a held value (backstop). */
  const safeUntouched = async (p: Paused, anyLive: boolean): Promise<void> => {
    if (anyLive) {
      const values = holder.scrubValues();
      if (headerPairs(p.headers).some(([, v]) => values.some((x) => v.includes(x)))) return fail(p, "BlockedByClient");
    }
    return proceed(p);
  };
  const denyAndClose = async (p: Paused): Promise<void> => {
    await fail(p, "AccessDenied");
    try {
      await channel.close("revoked");
    } catch {
      // closing is best effort here; the holder's purge hook closes too
    }
  };
  const limited = (p: Paused): boolean =>
    typeof p.method !== "string" ||
    !ALLOWED_METHODS.has(p.method) ||
    p.resourceType === "WebSocket" ||
    hasMethodOverride(p.headers);

  const exact = async (p: Paused, u: URL, bare: string): Promise<void> => {
    if (!isExactForm(u, bare)) return fail(p, "BlockedByClient");
    const grant = await holder.use(bare);
    if (grant === undefined) return denyAndClose(p);
    if (isPreflight(p)) return safeUntouched(p, true);
    if (limited(p)) return fail(p, "BlockedByClient");
    const cookies = grant.fields.filter((f) => f.kind === "cookie");
    const headers = grant.fields.filter((f) => f.kind === "header");
    if (isCrossSite(p, bare)) return fail(p, "BlockedByClient");
    // Backstop (release refuses it): a header field named Cookie would add a
    // second Cookie header beside the merge.
    if (headers.some((f) => f.name.trim().toLowerCase() === "cookie")) return fail(p, "Failed");
    // DK-adj fix 2: no credential while a foreign page or worker is listed.
    const listed = await requestTargetCheck(listTargetsOnce, holder.live().map((g) => g.host));
    if (listed === undefined) return fail(p, "BlockedByClient");
    // Fix 8 (R3-4; narrows CR3 fix 3): only a tab navigating itself back is
    // let through: a Document whose `frameId` (the navigating frame's devtools
    // token, Chrome 152) is a listed page target that is the only off-site
    // target. Any other frame or popup, a second foreign context, a missing
    // or non-string frameId: refused as below. The skip closes every
    // blank-class page but the returning tab (R3-5): a blank popup a
    // slipped-in foreign page wrote into would otherwise outlive the return.
    const selfReturn =
      listed.off &&
      p.resourceType === "Document" &&
      typeof p.frameId === "string" &&
      p.frameId !== "" &&
      listed.offPages.includes(p.frameId) &&
      listed.offIds.every((id) => id === p.frameId);
    if (selfReturn) {
      for (const targetId of listed.close) {
        if (targetId === p.frameId) continue;
        try {
          await channel.send("Target.closeTarget", { targetId });
        } catch {
          // best effort
        }
      }
    }
    if (listed.off && !selfReturn) {
      report("PAGE_OFF_SITE");
      await fail(p, "BlockedByClient");
      for (const targetId of listed.close) {
        try {
          await channel.send("Target.closeTarget", { targetId });
        } catch {
          // best effort
        }
      }
      return;
    }
    let merged: { line: string; next: CookieMemory } | undefined;
    if (cookies.length > 0) {
      merged = mergeCookie(p.headers, cookies, memories.get(grant.grantId));
      if (merged === undefined) return fail(p, "Failed");
    }
    const used = counts.get(grant.grantId) ?? 0;
    if (used >= MAX_REQUESTS_PER_GRANT) return fail(p, "BlockedByClient");
    counts.set(grant.grantId, used + 1);
    if (merged === undefined && headers.length === 0) return proceed(p);
    // Recorded as the request is handed to `continueRequest` (CR3 fix 6): if
    // that call is then rejected the memory stays, which changes nothing.
    if (merged !== undefined) memories.set(grant.grantId, merged.next);
    const cookie = merged === undefined || merged.line === "" ? undefined : merged.line;
    return proceed(p, { headers: mergeHeaders(p.headers, headers, cookie) });
  };

  const scoped = async (p: Paused, u: URL, bare: string, hosts: readonly string[]): Promise<void> => {
    if (!isExactForm(u, bare)) return fail(p, "BlockedByClient");
    for (const h of hosts) {
      if ((await holder.use(h)) === undefined) return denyAndClose(p);
    }
    if (isPreflight(p)) return safeUntouched(p, true);
    if (limited(p)) return fail(p, "BlockedByClient");
    return safeUntouched(p, true);
  };

  /** Card D: a page (`Document`: top-level, frame, popup, redirect hop)
   *  off every live grant's site is refused while any grant is live. */
  const offSitePage = (p: Paused, parsed: { bare: string } | undefined, hosts: readonly string[]): boolean =>
    p.resourceType === "Document" && (parsed === undefined || !onGrantedSite(parsed.bare, hosts));

  const handle = async (p: Paused): Promise<void> => {
    if (p.responseStage) return proceed(p);
    const live = holder.live();
    // Card K: a grant's cookie memory goes with the grant.
    for (const id of memories.keys()) if (!live.some((g) => g.grantId === id)) memories.delete(id);
    const anyLive = live.length > 0;
    const parsed = parseUrl(p.url);
    if (anyLive && offSitePage(p, parsed, live.map((g) => g.host))) {
      report("PAGE_OFF_SITE");
      return fail(p, "BlockedByClient");
    }
    if (parsed === undefined) return safeUntouched(p, anyLive);
    const { u, bare } = parsed;
    if (live.some((g) => g.host === bare)) return exact(p, u, bare);
    const hosts = [...new Set(live.filter((g) => inCookieScope(bare, g.host)).map((g) => g.host))];
    if (hosts.length > 0) return scoped(p, u, bare, hosts);
    return safeUntouched(p, anyLive);
  };

  return {
    enable: () => enableInterception(channel),
    async onRequestPaused(e: unknown): Promise<void> {
      let p: Paused | undefined;
      try {
        p = readPaused(e);
      } catch {
        return;
      }
      if (p === undefined) return;
      try {
        await handle(p);
      } catch {
        // Unexpected: fail closed with nothing attached.
        await fail(p, "Failed");
      }
    },
  };
}
