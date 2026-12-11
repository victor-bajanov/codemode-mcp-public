// CDP command policy (plan 2026-12-08-browser-provider §2.5).
//
// NEVER_ELICITABLE: general bypasses of the host's credential handling. They
// are `deny` on the surface with no inspector or approval, and the transport
// refuses each by name whatever the surface review says (isRefusedByTransport).
// DENIED_ORDINARY: denied today, may later move to `elicit` (owner decision
// 2026-12-08); the surface review alone decides them.
// Both lists are the owner's lists (brief and plan §2.5) plus the adjudicated
// additions of reports/E-adj-e.md (DevTools frontends, local files and apps).
//
// The transport also refuses URL entry points (Page.navigate,
// Target.createTarget, Network.loadNetworkResource) with a non-http(s) or
// loopback URL, and Input.dispatchDragEvent with local files; the surface
// review mirrors both with inspectors.
//
// Deprecated names here stay on the generated surface (marked deprecated):
// keep scripts/build-spec.mjs DEPRECATED_KEPT_FOR_POLICY in sync (the tests
// check it).

import type { SurfaceReviewCategory } from "@local/shared";
import spec from "../spec.json";

export interface PolicyGroup {
  names: readonly string[];
  reasoning: string;
  category: SurfaceReviewCategory;
}

const FETCH = [
  "Fetch.disable",
  "Fetch.enable",
  "Fetch.failRequest",
  "Fetch.fulfillRequest",
  "Fetch.continueRequest",
  "Fetch.continueWithAuth",
  "Fetch.continueResponse",
  "Fetch.getResponseBody",
  "Fetch.takeResponseBodyAsStream",
] as const;

const TRACING = [
  "Tracing.end",
  "Tracing.getCategories",
  "Tracing.getTrackEventDescriptor",
  "Tracing.recordClockSyncMarker",
  "Tracing.requestMemoryDump",
  "Tracing.start",
] as const;

const EXTENSIONS = [
  "Extensions.triggerAction",
  "Extensions.loadUnpacked",
  "Extensions.getExtensions",
  "Extensions.uninstall",
  "Extensions.getStorageItems",
  "Extensions.removeStorageItems",
  "Extensions.clearStorageItems",
  "Extensions.setStorageItems",
] as const;

const TETHERING = ["Tethering.bind", "Tethering.unbind"] as const;

export const NEVER_ELICITABLE_GROUPS: readonly PolicyGroup[] = Object.freeze([
  {
    names: [
      ...FETCH,
      "Network.setRequestInterception",
      "Network.continueInterceptedRequest",
      "Network.getResponseBodyForInterception",
      "Network.takeResponseBodyForInterceptionAsStream",
    ],
    reasoning:
      "Request interception is owned by the host: it injects released credentials through Fetch. " +
      "A second interceptor could read or rewrite every paused request, injected headers included, " +
      "so it is a general bypass and never elicitable (A4 spike, owner decision 2026-12-08).",
    category: "external_data_flow",
  },
  {
    names: ["Target.exposeDevToolsProtocol"],
    reasoning:
      "Exposes a raw CDP binding to page JavaScript, which would let page or sandbox code send CDP " +
      "commands that bypass the host's method filter. Never elicitable.",
    category: "capability_escalation",
  },
  {
    names: ["Target.openDevTools", "Target.getDevToolsTarget"],
    reasoning:
      "A DevTools frontend holds its own CDP connection to the inspected page that never passes the " +
      "host's proxy, so the method filter, redaction and the event drop list would not apply. Same class " +
      "as Target.exposeDevToolsProtocol. Never elicitable.",
    category: "capability_escalation",
  },
  {
    names: [...TRACING],
    reasoning:
      "Traces cannot be redacted: netlog categories carry request headers, injected ones included. " +
      "Never elicitable.",
    category: "external_data_flow",
  },
  {
    names: [...EXTENSIONS],
    reasoning:
      "An extension can read httpOnly cookies and request headers, injected credentials included. " +
      "Never elicitable.",
    category: "capability_escalation",
  },
  {
    names: [
      "Security.setIgnoreCertificateErrors",
      "Security.setOverrideCertificateErrors",
      "Security.handleCertificateError",
    ],
    reasoning:
      "TLS interception combined with a proxied browser context would let a third party read injected " +
      "headers in transit. Never elicitable.",
    category: "external_data_flow",
  },
]);

export const DENIED_ORDINARY_GROUPS: readonly PolicyGroup[] = Object.freeze([
  {
    names: ["Network.getCookies", "Network.getAllCookies", "Storage.getCookies"],
    reasoning:
      "Credential cookies are never in the cookie jar, but the jar holds site-set session cookies (httpOnly " +
      "included, possibly a copy the site re-issued), which readers return in clear (A4 spike). Denied; may " +
      "later move to elicit.",
    category: "external_data_flow",
  },
  {
    names: [
      "Network.setCookie",
      "Network.setCookies",
      "Network.deleteCookies",
      "Network.clearBrowserCookies",
      "Storage.setCookies",
      "Storage.clearCookies",
      "Page.deleteCookie",
    ],
    reasoning:
      "Cookie writers and clearers could plant or clear site-set cookies on a granted host (credential " +
      "cookies are never in the jar). Denied; may later move to elicit.",
    category: "external_data_flow",
  },
  {
    names: ["Network.enableDeviceBoundSessions", "Network.deleteDeviceBoundSession"],
    reasoning:
      "Device-bound session cookies are session credentials the host does not manage. Denied; may later move to elicit.",
    category: "external_data_flow",
  },
  {
    names: ["Target.sendMessageToTarget"],
    reasoning:
      "Carries an opaque nested CDP command in `message`: the method filter, inspectors and an approver " +
      "cannot see the inner method, and replies arrive as Target.receivedMessageFromTarget, which is " +
      "dropped (a blind channel to cookie writers or a second Fetch.enable). Denied. Before any move to " +
      "elicit, an inspector must parse `message` and apply isRefusedByTransport and the surface review to " +
      "the inner method and params, and Target.attachToTarget / setAutoAttach must refuse flatten: false.",
    category: "capability_escalation",
  },
  {
    names: ["Target.attachToBrowserTarget", "Target.setRemoteLocations"],
    reasoning:
      "Browser-target sessions and remote target discovery widen the surface without a use here; their " +
      "commands still pass the host's proxy. Denied; may later move to elicit.",
    category: "capability_escalation",
  },
  {
    names: [...TETHERING],
    reasoning: "Port tethering opens a channel out of the browser that the host does not filter. Denied.",
    category: "capability_escalation",
  },
  {
    names: ["DOM.setFileInputFiles", "PWA.install", "PWA.launch", "PWA.launchFilesInApp"],
    reasoning:
      "Reads local files from the browser host, or installs and launches apps from a URL or local path the " +
      "host does not inspect. The browser profile on disk may hold site-set cookies. No use while access is " +
      "read-only. Denied; before any move to elicit, an inspector must restrict paths and URLs as " +
      "Page.navigate's does.",
    category: "url_safety",
  },
]);


/** A read-only view over a private Set: `Object.freeze` on a Set does not
 *  stop `add` or `delete`, and these sets are security policy. */
function frozenSet(values: Iterable<string>): ReadonlySet<string> {
  const inner = new Set(values);
  const view: ReadonlySet<string> = {
    has: (v: string) => inner.has(v),
    get size() {
      return inner.size;
    },
    forEach(cb: (value: string, key: string, set: ReadonlySet<string>) => void, thisArg?: unknown) {
      inner.forEach((v) => cb.call(thisArg, v, v, view));
    },
    entries: () => inner.entries(),
    keys: () => inner.keys(),
    values: () => inner.values(),
    [Symbol.iterator]: () => inner.values(),
  };
  return Object.freeze(view);
}

export const NEVER_ELICITABLE: ReadonlySet<string> = frozenSet(NEVER_ELICITABLE_GROUPS.flatMap((g) => g.names));
export const DENIED_ORDINARY: ReadonlySet<string> = frozenSet(DENIED_ORDINARY_GROUPS.flatMap((g) => g.names));

/** Domains refused whole by the transport, in any letter case, including
 *  names the pinned protocol does not know. */
const REFUSED_DOMAINS: ReadonlySet<string> = new Set(["fetch", "tracing", "extensions", "cloudflare"]);

/** Every CDP command on the generated surface (`/cdp/<Domain.method>`). */
export const SURFACE_COMMANDS: ReadonlySet<string> = frozenSet(
  new Set(
    Object.keys(spec.paths)
      .filter((p) => p.startsWith("/cdp/"))
      .map((p) => p.slice("/cdp/".length)),
  ),
);

/** Every domain with at least one command on the generated surface. */
export const SURFACE_DOMAINS: ReadonlySet<string> = frozenSet(
  new Set([...SURFACE_COMMANDS].map((m) => m.slice(0, m.indexOf(".")))),
);

const PROXY_PARAMS = ["proxyServer", "proxyBypassList"] as const;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

/** True when `params` for Target.createBrowserContext must be refused: not
 *  absent and not a plain object, or carrying a proxy parameter (present at
 *  all, whatever its value). */
export function createBrowserContextRefused(params: unknown): boolean {
  if (params === undefined || params === null) return false;
  if (!isPlainObject(params)) return true;
  return PROXY_PARAMS.some((k) => Object.hasOwn(params, k));
}

export interface NavigationUrlOptions {
  /** Accept exactly `about:blank` and any `data:` URL. */
  allowBlankAndData: boolean;
  /** Accept the empty string (Target.createTarget, where "" means about:blank). */
  allowEmpty: boolean;
}

/** Options per URL entry point; the inspectors in surface-review.ts use the same. */
export const URL_ENTRY_POINTS: Readonly<Record<string, NavigationUrlOptions>> = Object.freeze({
  "Page.navigate": Object.freeze({ allowBlankAndData: true, allowEmpty: false }),
  "Target.createTarget": Object.freeze({ allowBlankAndData: true, allowEmpty: true }),
  "Network.loadNetworkResource": Object.freeze({ allowBlankAndData: false, allowEmpty: false }),
});

const DOTTED_IPV4 = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;

/** A loopback or unspecified host, as the WHATWG URL parser normalised it
 *  (numeric and hex IPv4 forms are already dotted). */
function isLoopbackHost(hostname: string): boolean {
  let h = hostname.toLowerCase();
  if (h.endsWith(".")) h = h.slice(0, -1);
  if (h === "localhost" || h.endsWith(".localhost")) return true;
  if (DOTTED_IPV4.test(h)) return h.startsWith("127.") || h === "0.0.0.0";
  if (h === "[::1]" || h === "[::]" || h.startsWith("[::ffff:")) return true;
  return false;
}

/**
 * True when a URL must be refused at a URL entry point: not a string (the
 * empty string only passes with `allowEmpty`), unparseable, http(s) to a
 * loopback or unspecified host, or any other scheme except, with
 * `allowBlankAndData`, exactly `about:blank` and `data:`. This refuses
 * file:, chrome:, chrome-untrusted:, devtools:, view-source:, javascript:,
 * blob:, filesystem:, chrome-extension:, ws: and wss:.
 */
export function isRefusedNavigationUrl(url: unknown, opts: NavigationUrlOptions): boolean {
  if (typeof url !== "string") return true;
  if (url === "") return !opts.allowEmpty;
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return true;
  }
  if (parsed.protocol === "http:" || parsed.protocol === "https:") return isLoopbackHost(parsed.hostname);
  if (!opts.allowBlankAndData) return true;
  if (parsed.protocol === "about:") return parsed.href !== "about:blank";
  return parsed.protocol !== "data:";
}

/** True when Input.dispatchDragEvent params carry local files: `data` present
 *  and either not a plain object or with an own `files` that is not an empty
 *  array. Non-object params are refused too. */
export function isRefusedDragEvent(params: unknown): boolean {
  if (params === undefined || params === null) return false;
  if (!isPlainObject(params)) return true;
  if (!Object.hasOwn(params, "data")) return false;
  const data = params.data;
  if (!isPlainObject(data)) return true;
  if (!Object.hasOwn(data, "files")) return false;
  const files = data.files;
  return !(Array.isArray(files) && files.length === 0);
}

/** True when params for a URL entry point must be refused: not a plain object
 *  (absent counts as {} and so lacks `url`), or a refused `url`. */
export function isRefusedUrlEntryPoint(method: string, params: unknown): boolean {
  const opts = Object.hasOwn(URL_ENTRY_POINTS, method) ? URL_ENTRY_POINTS[method] : undefined;
  if (!opts) return false;
  const p = params === undefined || params === null ? {} : params;
  if (!isPlainObject(p)) return true;
  return isRefusedNavigationUrl(Object.hasOwn(p, "url") ? p.url : undefined, opts);
}

/**
 * The transport's own refusal, independent of the surface review: a
 * never-elicitable name, a refused domain (Fetch, Tracing, Extensions,
 * Cloudflare, any letter case), any method not on the generated surface (which
 * covers unknown domains and deprecated commands),
 * Target.createBrowserContext with proxy parameters, a URL entry point with a
 * refused URL, or Input.dispatchDragEvent with local files. `params` is the
 * CDP params (after splitCommandBody), never the raw body.
 */
export function isRefusedByTransport(method: string, params: unknown): boolean {
  if (typeof method !== "string") return true;
  if (NEVER_ELICITABLE.has(method)) return true;
  const dot = method.indexOf(".");
  if (dot <= 0) return true;
  if (REFUSED_DOMAINS.has(method.slice(0, dot).toLowerCase())) return true;
  if (!SURFACE_COMMANDS.has(method)) return true;
  if (method === "Target.createBrowserContext" && createBrowserContextRefused(params)) return true;
  if (isRefusedUrlEntryPoint(method, params)) return true;
  if (method === "Input.dispatchDragEvent" && isRefusedDragEvent(params)) return true;
  return false;
}

interface LooseOperation {
  requestBody?: { content?: Record<string, { schema?: { properties?: Record<string, unknown> } }> };
}
const SPEC_PATHS = spec.paths as unknown as Readonly<Record<string, Readonly<Record<string, LooseOperation>>>>;

/** Commands whose own parameters include `sessionId`; their routing key is
 *  `cdpSessionId` (scripts/build-spec.mjs ALT_ROUTING_KEY). */
const ALT_ROUTED: ReadonlySet<string> = frozenSet(
  [...SURFACE_COMMANDS].filter((m) => {
    const props = SPEC_PATHS[`/cdp/${m}`]?.post?.requestBody?.content?.["application/json"]?.schema?.properties;
    return props !== undefined && Object.hasOwn(props, "cdpSessionId");
  }),
);

/** The body key that names the CDP session a command is sent on. */
export function routingSessionKey(method: string): "sessionId" | "cdpSessionId" {
  return ALT_ROUTED.has(method) ? "cdpSessionId" : "sessionId";
}

const MAX_SESSION_ID_LENGTH = 64;

/**
 * Split a `POST /cdp/<method>` body into the CDP params and the routing
 * session id (§2.5). Returns null when the body is neither absent nor a plain
 * object, when it has `cdpSessionId` but the command routes by `sessionId`, or
 * the routing key is present but not a non-empty string of at most
 * 64 characters. Never mutates `body`.
 */
export function splitCommandBody(
  method: string,
  body: unknown,
): { params: Record<string, unknown>; sessionId?: string } | null {
  if (body === undefined || body === null) return { params: {} };
  if (!isPlainObject(body)) return null;
  const key = routingSessionKey(method);
  // A cdpSessionId on a command routed by sessionId is a caller mistake:
  // refuse it rather than forward it to Chrome as a parameter.
  if (key === "sessionId" && Object.hasOwn(body, "cdpSessionId")) return null;
  const params: Record<string, unknown> = {};
  let sessionId: string | undefined;
  for (const k of Object.keys(body)) {
    const v = body[k];
    if (k === key) {
      if (typeof v !== "string" || v.length === 0 || v.length > MAX_SESSION_ID_LENGTH) return null;
      sessionId = v;
      continue;
    }
    Object.defineProperty(params, k, { value: v, enumerable: true, writable: true, configurable: true });
  }
  return sessionId === undefined ? { params } : { params, sessionId };
}
