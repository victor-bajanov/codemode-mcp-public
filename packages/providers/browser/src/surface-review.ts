// Surface review for the generated CDP operations (plan
// 2026-12-08-browser-provider §2.5). One entry per `cdp.*` operation in
// spec.json:
//   1. NEVER_ELICITABLE  → deny, reasoning, category, no inspect or approval;
//   2. DENIED_ORDINARY   → deny, reasoning, category (may later move to elicit);
//   3. inspected allow entries:
//      - Target.createBrowserContext: proxy parameters deny;
//      - Page.navigate, Target.createTarget, Network.loadNetworkResource: a
//        non-http(s) or loopback URL denies (about:blank and data: where the
//        policy accepts them);
//      - Input.dispatchDragEvent: dragging local files denies;
//      - Storage.clearDataForOrigin / clearDataForStorageKey: clearing cookies
//        (or "all") denies;
//      the transport mirrors all but the Storage inspectors
//      (isRefusedByTransport in cdp/policy.ts);
//   4. everything else   → allow (results are redacted and scrubbed, §2.6).
// Host operations (credentials.*, events.poll, browser.*) are reviewed by
// their own cards and merged in src/index.ts.

import type { InspectRequest, InspectResult, SurfaceReview, SurfaceReviewEntry } from "@local/shared";
import spec from "./spec.json";
import {
  createBrowserContextRefused,
  DENIED_ORDINARY_GROUPS,
  isRefusedDragEvent,
  isRefusedUrlEntryPoint,
  NEVER_ELICITABLE_GROUPS,
} from "./cdp/policy";

const PROXY_DENY_MESSAGE =
  "Target.createBrowserContext with proxyServer or proxyBypassList is refused: a proxied context could read injected credentials in transit. Create the context without them.";
const UNREADABLE_BODY_MESSAGE = "This CDP command takes a JSON object body.";
const NAV_URL_MESSAGE = "Only http(s) URLs to non-loopback hosts, about:blank and data: URLs are accepted here.";
const FETCH_URL_MESSAGE = "Only http(s) URLs to non-loopback hosts are accepted here.";
const DRAG_FILES_MESSAGE = "Dragging local files is not available.";
const CLEARS_COOKIES_MESSAGE = "Clearing cookies is not available; name the other storage types explicitly.";

function isObjectBody(body: unknown): body is Record<string, unknown> {
  return typeof body === "object" && body !== null && !Array.isArray(body);
}

/** A body the inspectors cannot read as JSON (raw, multipart, staged, or a
 *  JSON value that is not an object). Absent and null count as {}. */
function unreadable(req: InspectRequest): InspectResult | undefined {
  const opaque = req.rawBody !== undefined || req.multipart !== undefined || req.staged !== undefined;
  const nonObject = req.body !== undefined && req.body !== null && !isObjectBody(req.body);
  if (opaque || nonObject) {
    return { decision: "deny", reason: "body-unreadable", message: UNREADABLE_BODY_MESSAGE };
  }
  return undefined;
}

function inspectCreateBrowserContext(req: InspectRequest): InspectResult {
  const bad = unreadable(req);
  if (bad) return bad;
  if (createBrowserContextRefused(req.body)) {
    return { decision: "deny", reason: "browser-context-proxy", message: PROXY_DENY_MESSAGE };
  }
  return { decision: "allow" };
}

function urlInspector(method: string, message: string): (req: InspectRequest) => InspectResult {
  return (req) => {
    const bad = unreadable(req);
    if (bad) return bad;
    if (isRefusedUrlEntryPoint(method, req.body)) {
      return { decision: "deny", category: "url_safety", reason: "url-refused", message };
    }
    return { decision: "allow" };
  };
}

function inspectDragEvent(req: InspectRequest): InspectResult {
  const bad = unreadable(req);
  if (bad) return bad;
  if (isRefusedDragEvent(req.body)) {
    return { decision: "deny", category: "url_safety", reason: "drag-files", message: DRAG_FILES_MESSAGE };
  }
  return { decision: "allow" };
}

function inspectClearData(req: InspectRequest): InspectResult {
  const bad = unreadable(req);
  if (bad) return bad;
  const types = isObjectBody(req.body) && Object.hasOwn(req.body, "storageTypes") ? req.body.storageTypes : undefined;
  const clearsCookies =
    typeof types !== "string" ||
    types.split(",").some((t) => {
      const v = t.trim().toLowerCase();
      return v === "cookies" || v === "all";
    });
  if (clearsCookies) {
    return { decision: "deny", category: "external_data_flow", reason: "clears-cookies", message: CLEARS_COOKIES_MESSAGE };
  }
  return { decision: "allow" };
}

function buildCdpSurfaceReview(): SurfaceReview {
  const fixed = new Map<string, SurfaceReviewEntry>();
  for (const group of [...NEVER_ELICITABLE_GROUPS, ...DENIED_ORDINARY_GROUPS]) {
    for (const name of group.names) {
      fixed.set(name, Object.freeze({ decision: "deny", reasoning: group.reasoning, category: group.category }));
    }
  }
  const inspected: Array<[string, string, (req: InspectRequest) => InspectResult]> = [
    ["Target.createBrowserContext", "Refused when the body has proxyServer or proxyBypassList.", inspectCreateBrowserContext],
    ["Page.navigate", NAV_URL_MESSAGE, urlInspector("Page.navigate", NAV_URL_MESSAGE)],
    [
      "Target.createTarget",
      `${NAV_URL_MESSAGE} An empty url opens about:blank.`,
      urlInspector("Target.createTarget", NAV_URL_MESSAGE),
    ],
    ["Network.loadNetworkResource", FETCH_URL_MESSAGE, urlInspector("Network.loadNetworkResource", FETCH_URL_MESSAGE)],
    ["Input.dispatchDragEvent", DRAG_FILES_MESSAGE, inspectDragEvent],
    ["Storage.clearDataForOrigin", "Refused when storageTypes includes cookies or all; name the other storage types.", inspectClearData],
    ["Storage.clearDataForStorageKey", "Refused when storageTypes includes cookies or all; name the other storage types.", inspectClearData],
  ];
  for (const [name, clientNote, inspect] of inspected) {
    fixed.set(name, Object.freeze({ decision: "allow", clientNote, inspect }));
  }

  const allow: SurfaceReviewEntry = Object.freeze({ decision: "allow" });
  const review: Record<string, SurfaceReviewEntry> = {};
  for (const path of Object.keys(spec.paths)) {
    if (!path.startsWith("/cdp/")) continue;
    const name = path.slice("/cdp/".length);
    review[`cdp.${name}`] = fixed.get(name) ?? allow;
  }
  return Object.freeze(review);
}

export const cdpSurfaceReview: SurfaceReview = buildCdpSurfaceReview();
