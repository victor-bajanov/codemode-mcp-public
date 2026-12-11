/**
 * The browser provider's host operations other than the credential pair
 * (plan §2.7): `events.poll`, `browser.status`, `browser.close`. Answers are
 * JSON; failures carry a fixed text. `browser.status` reads only holder
 * metadata (`live()`): hosts and expiry, never a value or a vault label.
 */
import type { SurfaceReview } from "@local/shared";
import type { LiveGrant } from "@local/scaffold/secrets";
import type { EventBuffer } from "./cdp/events";
import { parsePollBody } from "./cdp/events";
import { grantedSite } from "./injector";
import { BROWSER_TEXTS } from "./texts";

export function jsonAnswer(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

/** `POST /events/poll`. With no browser open, the buffer is empty and a wait
 *  ends at once (nothing can arrive). */
export async function pollEvents(
  buffer: EventBuffer,
  body: unknown,
  connected: boolean,
  signal?: AbortSignal,
): Promise<Response> {
  const q = parsePollBody(body);
  if (q === null) {
    return jsonAnswer(400, { error: { code: "CDP_INVALID_PARAMS", message: BROWSER_TEXTS.CDP_INVALID_PARAMS } });
  }
  return jsonAnswer(200, await buffer.poll(connected ? q : { ...q, waitMs: 0 }, signal));
}

/** `GET /browser/status`: `{ connected, credentialHosts, credentialExpiresAt?,
 *  pageSites?, note? }`. While any credential is live, `pageSites` lists the
 *  granted sites pages may load from (a registrable domain covers its
 *  subdomains; a public-suffix grant host stands for itself) and `note` is
 *  the fixed `PAGE_OFF_SITE` text (card D): how the model learns why a page
 *  failed with net::ERR_BLOCKED_BY_CLIENT.
 *  `credentialExpiresAt` is the earliest `notAfter` over the live grants
 *  (ISO-8601), omitted when no grant has one (G-adj fix 12 / H-G4: a lease
 *  is renewed by checks, so it is not an expiry). */
export function browserStatus(connected: boolean, live: ReadonlyArray<LiveGrant>): Response {
  const hosts = [...new Set(live.map((g) => g.host))].sort();
  let earliest = Number.POSITIVE_INFINITY;
  for (const g of live) if (typeof g.notAfter === "number") earliest = Math.min(earliest, g.notAfter);
  const sites = [...new Set(hosts.map((h) => {
    const s = grantedSite(h);
    return "domain" in s ? s.domain : s.exact;
  }))].sort();
  return jsonAnswer(200, {
    connected,
    credentialHosts: hosts,
    ...(Number.isFinite(earliest) ? { credentialExpiresAt: new Date(earliest).toISOString() } : {}),
    ...(hosts.length > 0 ? { pageSites: sites, note: BROWSER_TEXTS.PAGE_OFF_SITE } : {}),
  });
}

/** `POST /browser/close`, after the shutdown has run. */
export function browserClosed(): Response {
  return jsonAnswer(200, { closed: true });
}

/** Surface review of the three host ops above: plain `allow` (plan §2.7).
 *  They run in the same pipeline (run guard, audit, exit scrub) as any op. */
export const hostOpSurfaceReview: SurfaceReview = Object.freeze({
  "events.poll": Object.freeze({ decision: "allow" as const }),
  "browser.status": Object.freeze({ decision: "allow" as const }),
  "browser.close": Object.freeze({ decision: "allow" as const }),
});
