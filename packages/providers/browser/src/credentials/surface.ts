/**
 * Surface review of the credential host operations (plan §2.7).
 *
 * - `credentials.lookup` is a plain `allow` (no inspector), so the release
 *   entry's `inspectUpstream` may read it through the scaffold's lookup.
 * - `credentials.release` is `elicit` (capability `browser:credentials.release`):
 *   - `inspect`: the body is exactly `{ ref, version? }` (contract rules),
 *     the path host is normalised, and both `VAULT` and `APPROVALS` are
 *     bound (else NO_RELEASE, which also refuses the in-band form path);
 *   - `inspectUpstream`: re-reads `/credentials/{host}`; the same `ref` and
 *     `version` must come back (else ENTRY_CHANGED). The entry label goes to
 *     `summary` only, which reaches the approval Display, never the model;
 *   - `approval`: tier 2, once, target `{ kind: "host" }` from the path,
 *     `release` from the frozen body (so the request digest covers it).
 *
 * Deny messages are fixed texts; no lookup string is ever copied into one.
 */
import {
  encodeLookupPath,
  type ElicitRenderer,
  type InspectEnv,
  type InspectRequest,
  type InspectResult,
  type SurfaceReview,
  type SurfaceReviewEntry,
  type UpstreamLookup,
} from "@local/shared";
import { SECRET_TEXTS, isReleaseRef, isReleaseVersion, normaliseTargetHost } from "@local/scaffold/secrets";
import { BROWSER_TEXTS } from "../texts";

/** The Display's `access` fact (F8: the injector's action limits). The stored
 *  credential is added only to checked GET/HEAD requests to the granted host
 *  and never written to the cookie jar, so no WebSocket handshake carries it
 *  (header-only cookies, owner decision 2026-12-08); cookies the site sets
 *  itself do enter the jar and can ride a WebSocket (the residual named here).
 *  While the grant is live, pages from other sites do not load (card D).
 *  At most 200 code points (the Display's fact value bound). */
export const ACCESS_FACT =
  "read-only: GET and HEAD requests to this host only, never WebSocket connections (site-set cookies may still ride those); while live, pages from other sites are blocked";

const LOOKUP_TEMPLATE = "/credentials/{host}";

type DenyKey = keyof typeof SECRET_TEXTS | "RELEASE_BODY_INVALID";

/** Lookup error codes whose own fixed text is shown again on a deny. */
const LOOKUP_CODES: ReadonlySet<string> = new Set(["NO_SINGLE_ENTRY", "NO_RELEASE", "HOST_INVALID", "ENTRY_CHANGED"]);

function deny(key: DenyKey, reason: string): InspectResult {
  const message = key === "RELEASE_BODY_INVALID" ? BROWSER_TEXTS.RELEASE_BODY_INVALID : SECRET_TEXTS[key];
  return { decision: "deny", category: "capability_escalation", reason, message };
}

function bound(env: InspectEnv | undefined, name: string): boolean {
  return env !== undefined && env !== null && env[name] !== undefined && env[name] !== null;
}

/** `{ ref, version? }` when the body is exactly that, else `undefined`. */
function releaseBody(body: unknown): { ref: string; version?: string } | undefined {
  if (typeof body !== "object" || body === null || Array.isArray(body)) return undefined;
  if (Object.keys(body).some((k) => k !== "ref" && k !== "version")) return undefined;
  const { ref, version } = body as { ref?: unknown; version?: unknown };
  if (typeof ref !== "string" || !isReleaseRef(ref)) return undefined;
  if (version !== undefined && (typeof version !== "string" || !isReleaseVersion(version))) return undefined;
  return { ref, ...(version !== undefined ? { version } : {}) };
}

function pathHost(req: InspectRequest): string | undefined {
  const h = req.pathParams?.host;
  return typeof h === "string" && normaliseTargetHost(h) === h ? h : undefined;
}

function inspect(req: InspectRequest, env?: InspectEnv): InspectResult {
  if (!bound(env, "VAULT") || !bound(env, "APPROVALS")) return deny("NO_RELEASE", "no-release");
  if (req.rawBody !== undefined || req.multipart !== undefined || req.staged !== undefined) {
    return deny("RELEASE_BODY_INVALID", "release-body-invalid");
  }
  if (releaseBody(req.body) === undefined) return deny("RELEASE_BODY_INVALID", "release-body-invalid");
  if (pathHost(req) === undefined) return deny("HOST_INVALID", "host-invalid");
  return { decision: "allow" };
}

async function inspectUpstream(req: InspectRequest, lookup: UpstreamLookup): Promise<InspectResult> {
  const host = pathHost(req);
  const body = releaseBody(req.body);
  if (host === undefined) return deny("HOST_INVALID", "host-invalid");
  if (body === undefined) return deny("RELEASE_BODY_INVALID", "release-body-invalid");
  const res = await lookup.get(encodeLookupPath(LOOKUP_TEMPLATE, { host }));
  const b = res.body;
  if (res.status !== 200) {
    const code =
      typeof b === "object" && b !== null ? (b as { error?: { code?: unknown } }).error?.code : undefined;
    if (typeof code === "string" && LOOKUP_CODES.has(code)) {
      return deny(code as DenyKey, `lookup-${code.toLowerCase().replace(/_/g, "-")}`);
    }
    return deny("VAULT_UNAVAILABLE", "lookup-failed");
  }
  if (typeof b !== "object" || b === null || Array.isArray(b)) return deny("VAULT_UNAVAILABLE", "lookup-failed");
  const { host: h, ref, version, label } = b as Record<string, unknown>;
  if (h !== host || typeof ref !== "string" || typeof label !== "string") {
    return deny("VAULT_UNAVAILABLE", "lookup-failed");
  }
  if (ref !== body.ref || version !== body.version) return deny("ENTRY_CHANGED", "entry-changed");
  return { decision: "allow", summary: { entry: label, host, access: ACCESS_FACT } };
}

const renderRelease: ElicitRenderer = (input) => {
  const host = typeof input.pathParams?.host === "string" ? input.pathParams.host : "(unknown host)";
  const s = input.inspectorSummary ?? {};
  return {
    headline: `Release sign-in for ${host}`,
    facts: {
      entry: s.entry ?? "(unknown entry)",
      host,
      access: s.access ?? ACCESS_FACT,
    },
  };
};

const releaseEntry: SurfaceReviewEntry = Object.freeze({
  decision: "elicit",
  category: "capability_escalation",
  reasoning:
    "Releases a stored credential into the browser: the owner approves each release on their phone (Papers Please, tier 2, once).",
  clientNote:
    "Needs the owner's approval, so send it in its own execute call. ref and version must be exactly what GET /credentials/{host} returned.",
  inspect,
  inspectUpstream,
  elicit: renderRelease,
  approval: Object.freeze({
    tier: 2,
    minTier: 2,
    grant: "once",
    target: (req: InspectRequest) => ({ kind: "host", value: String(req.pathParams?.host ?? "") }),
    describe: "Sign in to {target} in the browser with a stored credential (read-only)",
    release: (req: InspectRequest) => {
      const body = req.body as { ref?: unknown; version?: unknown } | undefined;
      const ref = body?.ref as string;
      const version = body?.version;
      return { ref, ...(typeof version === "string" && version !== "" ? { version } : {}) };
    },
  }),
} as SurfaceReviewEntry);

export const credentialSurfaceReview: SurfaceReview = Object.freeze({
  "credentials.lookup": Object.freeze({ decision: "allow" }) as SurfaceReviewEntry,
  "credentials.release": releaseEntry,
});
