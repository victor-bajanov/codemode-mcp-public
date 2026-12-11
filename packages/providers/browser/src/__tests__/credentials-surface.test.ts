// Card G: the surface review of the credential host operations (plan §2.7
// "credentialSurfaceReview"). Dummy values only.
import { describe, expect, it, vi } from "vitest";
import type { ApiProvider } from "@local/scaffold";
import { providerSurfaceReviewTests } from "@local/scaffold/testing";
import type { InspectRequest, UpstreamLookup, UpstreamLookupResult } from "@local/shared";
import { SECRET_TEXTS } from "@local/scaffold/secrets";
import { BROWSER_TEXTS } from "../texts";
import spec from "../spec.json";
import { browserOAuth, type BrowserProps } from "../oauth";
import { cdpSurfaceReview } from "../surface-review";
import { ACCESS_FACT, credentialSurfaceReview } from "../credentials/surface";

const HOST = "app.example.com";
const LABEL = "LABEL-Secret-Bank-Login";
const ENV = { VAULT: {}, APPROVALS: {} };
const entry = credentialSurfaceReview["credentials.release"]!;

const provider: ApiProvider<BrowserProps> = {
  name: "browser",
  displayName: "Browser",
  oauth: browserOAuth,
  spec: spec as unknown as ApiProvider<BrowserProps>["spec"],
  surfaceReview: { ...cdpSurfaceReview, ...credentialSurfaceReview },
  apiBaseUrl: "https://cdp.browser.invalid",
};

providerSurfaceReviewTests(provider);

function req(body: unknown, host: string | undefined = HOST, extra: Partial<InspectRequest> = {}): InspectRequest {
  return { body, ...(host !== undefined ? { pathParams: { host } } : {}), ...extra };
}

function lookupAnswering(result: UpstreamLookupResult | (() => Promise<UpstreamLookupResult>)): UpstreamLookup & {
  get: ReturnType<typeof vi.fn>;
} {
  const get = vi.fn(async (_path: string) => (typeof result === "function" ? result() : result));
  return { get };
}

describe("credentials.lookup entry", () => {
  it("is a plain allow (so the inspector's own read may use it)", () => {
    expect(credentialSurfaceReview["credentials.lookup"]).toEqual({ decision: "allow" });
  });
});

describe("credentials.release entry: shape", () => {
  it("is elicit, capability_escalation, with inspect and inspectUpstream", () => {
    expect(entry.decision).toBe("elicit");
    expect(entry.category).toBe("capability_escalation");
    expect(typeof entry.inspect).toBe("function");
    expect(typeof entry.inspectUpstream).toBe("function");
  });

  it("approval: tier 2, minTier 2, once, host target from the path, release from the body", () => {
    const a = entry.approval!;
    expect(a.tier).toBe(2);
    expect(a.minTier).toBe(2);
    expect(a.grant).toBe("once");
    expect(a.describe).toBe("Sign in to {target} in the browser with a stored credential (read-only)");
    expect(a.target!({ pathParams: { host: HOST } })).toEqual({ kind: "host", value: HOST });
    expect(a.release!({ body: { ref: "entry-1", version: "v1" } })).toEqual({ ref: "entry-1", version: "v1" });
    expect(a.release!({ body: { ref: "entry-1" } })).toEqual({ ref: "entry-1" });
  });

  it("the describe template's static text fits the 160-unit action budget, leaving the target room and keeping (read-only)", () => {
    const describeText = entry.approval!.describe!;
    const pieces = describeText.split("{target}");
    const staticLen = pieces.join("").length;
    expect(staticLen).toBeLessThanOrEqual(70);
    const host = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(61)}`;
    expect(host).toHaveLength(253);
    // The scaffold cuts the target, never the static text, to fit 160.
    const action = pieces.join(host.slice(0, 160 - staticLen));
    expect(action.length).toBeLessThanOrEqual(160);
    expect(action.endsWith("(read-only)")).toBe(true);
    expect(160 - staticLen).toBeGreaterThanOrEqual(90);
  });

  it("the elicit renderer: headline names the host; facts entry, host, access", () => {
    const out = entry.elicit!({
      operationId: "credentials.release",
      method: "POST",
      path: `/credentials/${HOST}/release`,
      pathParams: { host: HOST },
      body: { ref: "entry-1" },
      inspectorSummary: { entry: LABEL, host: HOST, access: ACCESS_FACT },
    });
    expect(out).toEqual({
      headline: `Release sign-in for ${HOST}`,
      facts: { entry: LABEL, host: HOST, access: "read-only: GET and HEAD requests to this host only, never WebSocket connections (site-set cookies may still ride those); while live, pages from other sites are blocked" },
    });
  });
});

describe("credentials.release inspect", () => {
  it("allows a well-formed request (the entry stays elicit)", () => {
    expect(entry.inspect!(req({ ref: "entry-1", version: "v1" }), ENV).decision).toBe("allow");
    expect(entry.inspect!(req({ ref: "entry-1" }), ENV).decision).toBe("allow");
  });

  it.each([
    ["no env", undefined],
    ["no VAULT", { APPROVALS: {} }],
    ["no APPROVALS", { VAULT: {} }],
    ["null bindings", { VAULT: null, APPROVALS: null }],
  ])("denies with NO_RELEASE when %s", (_n, env) => {
    const r = entry.inspect!(req({ ref: "entry-1" }), env);
    expect(r.decision).toBe("deny");
    expect(r.message).toBe(SECRET_TEXTS.NO_RELEASE);
  });

  it.each([
    ["an extra key", { ref: "entry-1", label: "x" }],
    ["a bad ref", { ref: "../etc" }],
    ["an empty ref", { ref: "" }],
    ["a numeric ref", { ref: 7 }],
    ["a bad version", { ref: "entry-1", version: "v 1" }],
    ["a null version", { ref: "entry-1", version: null }],
    ["no ref", { version: "v1" }],
    ["an array", [{ ref: "entry-1" }]],
    ["no body", undefined],
  ])("denies %s", (_n, body) => {
    expect(entry.inspect!(req(body), ENV).decision).toBe("deny");
  });

  it.each<[string, Partial<InspectRequest>]>([
    ["rawBody", { rawBody: '{"ref":"entry-1"}' }],
    ["multipart", { multipart: [{ name: "ref", value: "entry-1" }] }],
    ["staged", { staged: [{ index: 0, byteLength: 1, contentType: "text/plain", filename: null, encoding: "identity" }] }],
  ])("denies an opaque body (%s) even beside a valid JSON body", (_n, extra) => {
    const r = entry.inspect!(req({ ref: "entry-1" }, HOST, extra), ENV);
    expect(r.decision).toBe("deny");
    expect(r.message).toBe(BROWSER_TEXTS.RELEASE_BODY_INVALID);
  });

  it.each(["APP.example.com", "app.example.com.", "app.example.com:443", "*.example.com", "a/b", ""])(
    "denies the unnormalised host %j with HOST_INVALID",
    (host) => {
      const r = entry.inspect!(req({ ref: "entry-1" }, host), ENV);
      expect(r.decision).toBe("deny");
      expect(r.message).toBe(SECRET_TEXTS.HOST_INVALID);
    },
  );

  it("denies when the path params are absent (a unit probe)", () => {
    expect(entry.inspect!({ body: { ref: "entry-1" } }, ENV).decision).toBe("deny");
  });
});

describe("ACCESS_FACT (header-only cookies, owner decision 2026-12-08)", () => {
  it("says the credential rides only checked GET/HEAD requests to the host and never a WebSocket, within the Display's 200 code points", () => {
    expect(ACCESS_FACT).toContain("GET and HEAD");
    expect(ACCESS_FACT).toContain("never WebSocket connections");
    // Card D: the page rule is on the approval screen.
    expect(ACCESS_FACT).toContain("pages from other sites are blocked");
    expect(ACCESS_FACT).not.toContain("WebSocket connections are not limited");
    expect([...ACCESS_FACT].length).toBeLessThanOrEqual(200);
  });
});

describe("credentials.release inspectUpstream", () => {
  const good = { status: 200, body: { host: HOST, ref: "entry-1", version: "v1", label: LABEL } };

  it("reads /credentials/{host} and allows, with the label in summary only", async () => {
    const lookup = lookupAnswering(good);
    const r = await entry.inspectUpstream!(req({ ref: "entry-1", version: "v1" }), lookup, ENV);
    expect(lookup.get).toHaveBeenCalledWith(`/credentials/${HOST}`);
    expect(r).toEqual({ decision: "allow", summary: { entry: LABEL, host: HOST, access: "read-only: GET and HEAD requests to this host only, never WebSocket connections (site-set cookies may still ride those); while live, pages from other sites are blocked" } });
  });

  it.each([
    ["a changed ref", { ref: "entry-2", version: "v1" }],
    ["a changed version", { ref: "entry-1", version: "v2" }],
    ["a version that disappeared", { ref: "entry-1" }],
  ])("denies ENTRY_CHANGED on %s, never quoting the label", async (_n, body) => {
    const r = await entry.inspectUpstream!(req(body), lookupAnswering(good), ENV);
    expect(r.decision).toBe("deny");
    expect(r.message).toBe(SECRET_TEXTS.ENTRY_CHANGED);
    expect(JSON.stringify(r)).not.toContain(LABEL);
  });

  it("denies ENTRY_CHANGED when the lookup now has a version the request lacks", async () => {
    const r = await entry.inspectUpstream!(
      req({ ref: "entry-1" }),
      lookupAnswering({ status: 200, body: { host: HOST, ref: "entry-1", version: "v9", label: LABEL } }),
      ENV,
    );
    expect(r.decision).toBe("deny");
    expect(r.message).toBe(SECRET_TEXTS.ENTRY_CHANGED);
  });

  it.each([
    ["NO_SINGLE_ENTRY", 409, SECRET_TEXTS.NO_SINGLE_ENTRY],
    ["NO_RELEASE", 403, SECRET_TEXTS.NO_RELEASE],
    ["VAULT_UNAVAILABLE", 503, SECRET_TEXTS.VAULT_UNAVAILABLE],
  ])("a %s lookup answer denies with that fixed text", async (code, status, text) => {
    const r = await entry.inspectUpstream!(
      req({ ref: "entry-1" }),
      lookupAnswering({ status, body: { error: { code, message: "LOOKUP-BODY-TEXT" } } }),
      ENV,
    );
    expect(r.decision).toBe("deny");
    expect(r.message).toBe(text);
    expect(JSON.stringify(r)).not.toContain("LOOKUP-BODY-TEXT");
  });

  it.each([
    ["an unknown error code", { status: 500, body: { error: { code: "WHATEVER", message: "LOOKUP-BODY-TEXT" } } }],
    ["a text body", { status: 502, body: "LOOKUP-BODY-TEXT" }],
    ["a 200 without a label", { status: 200, body: { host: HOST, ref: "entry-1", version: "v1" } }],
    ["a 200 for another host", { status: 200, body: { host: "other.test", ref: "entry-1", version: "v1", label: LABEL } }],
    ["a 200 that is not an object", { status: 200, body: "LOOKUP-BODY-TEXT" }],
  ])("%s denies with VAULT_UNAVAILABLE and no lookup text", async (_n, result) => {
    const r = await entry.inspectUpstream!(req({ ref: "entry-1", version: "v1" }), lookupAnswering(result), ENV);
    expect(r.decision).toBe("deny");
    expect(r.message).toBe(SECRET_TEXTS.VAULT_UNAVAILABLE);
    expect(JSON.stringify(r)).not.toContain("LOOKUP-BODY-TEXT");
    expect(JSON.stringify(r)).not.toContain(LABEL);
  });
});
