// Card E (plan §2.6): the redaction table and rule applied to every forwarded
// CDP event and command result, for every host, always. Dummy values only.

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import table from "../cdp/redaction.generated.json";
import { redactEvent, redactResult, isDroppedEvent, REDACTED } from "../cdp/redact";

const NONE: ReadonlySet<string> = new Set();
const R = "[redacted]";

interface TableEntry { path: string[]; kind: string }
const events = table.events as Record<string, TableEntry[]>;
const commands = table.commands as Record<string, TableEntry[]>;

describe("redaction table coverage (protocol sweep of 2026-12-08)", () => {
  it("covers the pinned events", () => {
    const want = [
      "Network.requestWillBeSent",
      "Network.requestWillBeSentExtraInfo",
      "Network.responseReceived",
      "Network.responseReceivedExtraInfo",
      "Network.responseReceivedEarlyHints",
      "Network.webSocketWillSendHandshakeRequest",
      "Network.webSocketHandshakeResponseReceived",
      "Network.signedExchangeReceived",
      "Network.deviceBoundSessionsAdded",
      "Network.deviceBoundSessionEventOccurred",
      "Audits.issueAdded",
      "Preload.prerenderStatusUpdated",
    ];
    expect(want.filter((e) => !(events[e]?.length))).toEqual([]);
  });

  it("covers the pinned command returns", () => {
    const want = [
      "CacheStorage.requestEntries",
      "Network.getCookies",
      "Network.getAllCookies",
      "Storage.getCookies",
      "Network.loadNetworkResource",
    ];
    expect(want.filter((c) => !(commands[c]?.length))).toEqual([]);
  });

  it("lists the expected paths for Network.requestWillBeSent and responseReceivedExtraInfo", () => {
    const rws = events["Network.requestWillBeSent"]!.map((e) => `${e.path.join(".")}:${e.kind}`);
    expect(rws).toEqual(
      expect.arrayContaining([
        "request.headers:headers",
        "redirectResponse.headers:headers",
        "redirectResponse.requestHeaders:headers",
        "redirectResponse.headersText:text",
        "redirectResponse.requestHeadersText:text",
      ]),
    );
    const rre = events["Network.responseReceivedExtraInfo"]!.map((e) => `${e.path.join(".")}:${e.kind}`);
    expect(rre).toEqual(
      expect.arrayContaining(["headers:headers", "headersText:text", "blockedCookies.[].cookieLine:text", "blockedCookies.[].cookie:cookie"]),
    );
    const cookies = commands["Network.getCookies"]!.map((e) => `${e.path.join(".")}:${e.kind}`);
    expect(cookies).toEqual(["cookies.[]:cookie"]);
  });

  // Meta-test: computed independently from the protocol, so a re-vendor that
  // adds an event or return reaching a sensitive type cannot silently drop
  // coverage.
  it("every protocol event or command return that reaches a listed type or raw-text property is in the table", () => {
    const dir = fileURLToPath(new URL("../../node_modules/devtools-protocol/json/", import.meta.url));
    interface Prop { name: string; type?: string; $ref?: string; items?: { type?: string; $ref?: string } }
    interface Type { id: string; type: string; properties?: Prop[]; items?: { type?: string; $ref?: string } }
    interface Dom { domain: string; types?: Type[]; events?: Array<{ name: string; parameters?: Prop[] }>; commands?: Array<{ name: string; returns?: Prop[] }> }
    const doms: Dom[] = ["browser_protocol.json", "js_protocol.json"].flatMap(
      (f) => (JSON.parse(readFileSync(dir + f, "utf8")) as { domains: Dom[] }).domains,
    );
    const types = new Map<string, { dom: string; t: Type }>();
    for (const d of doms) for (const t of d.types ?? []) types.set(`${d.domain}.${t.id}`, { dom: d.domain, t });
    const LISTED = new Set([
      "Network.Headers", "Network.Request", "Network.Response", "Network.WebSocketRequest",
      "Network.WebSocketResponse", "Network.Cookie", "Network.CookieParam", "Network.AssociatedCookie",
      "Network.BlockedSetCookieWithReason", "Network.ExemptedSetCookieWithReason",
      "Network.SignedExchangeHeader", "Network.DeviceBoundSession", "CacheStorage.Header",
      "Fetch.HeaderEntry", "Preload.PrerenderMismatchedHeaders", "Audits.CookieIssueDetails",
      "Network.ChallengeEventDetails",
    ]);
    const TEXT = new Set(["headersText", "requestHeadersText", "rawCookieLine", "cookieLine"]);
    const q = (dom: string, r: string) => (r.includes(".") ? r : `${dom}.${r}`);
    const memo = new Map<string, boolean>();
    const reachesType = (name: string, seen: Set<string>): boolean => {
      if (LISTED.has(name)) return true;
      if (memo.has(name)) return memo.get(name)!;
      if (seen.has(name)) return false;
      seen.add(name);
      const entry = types.get(name);
      const r = !!entry && reachesProps(entry.dom, entry.t.properties ?? [], seen, entry.t.items);
      seen.delete(name);
      if (seen.size === 0) memo.set(name, r);
      return r;
    };
    const reachesProp = (dom: string, p: { name?: string; type?: string; $ref?: string; items?: { type?: string; $ref?: string } }, seen: Set<string>): boolean => {
      if (p.type === "string" && p.name && TEXT.has(p.name)) return true;
      if (p.$ref) return reachesType(q(dom, p.$ref), seen);
      if (p.items) return reachesProp(dom, p.items, seen);
      return false;
    };
    const reachesProps = (dom: string, props: Prop[], seen: Set<string>, items?: { type?: string; $ref?: string }): boolean =>
      props.some((p) => reachesProp(dom, p, seen)) || (!!items && reachesProp(dom, items, seen));
    const missing: string[] = [];
    let reached = 0;
    for (const d of doms) {
      for (const e of d.events ?? []) {
        if (reachesProps(d.domain, e.parameters ?? [], new Set())) {
          reached++;
          if (!(events[`${d.domain}.${e.name}`]?.length)) missing.push(`event ${d.domain}.${e.name}`);
        }
      }
      for (const c of d.commands ?? []) {
        if (reachesProps(d.domain, c.returns ?? [], new Set())) {
          reached++;
          if (!(commands[`${d.domain}.${c.name}`]?.length)) missing.push(`return ${d.domain}.${c.name}`);
        }
      }
    }
    expect(reached).toBeGreaterThanOrEqual(17);
    expect(missing).toEqual([]);
  });
});

describe("redaction rule", () => {
  it("uses the fixed text", () => {
    expect(REDACTED).toBe(R);
  });

  it("redacts cookie, set-cookie, authorization and proxy-authorization header values, case-insensitively", () => {
    const params = {
      requestId: "1",
      request: {
        url: "https://app.example.com/",
        method: "GET",
        headers: {
          Cookie: "sid=dummy-cookie",
          AUTHORIZATION: "Bearer dummy-token",
          "Proxy-Authorization": "Basic ZHVtbXk=",
          "set-cookie": "a=b",
          Accept: "text/html",
        },
      },
    };
    const out = redactEvent("Network.requestWillBeSent", params, NONE) as typeof params;
    expect(out.request.headers).toEqual({
      Cookie: R,
      AUTHORIZATION: R,
      "Proxy-Authorization": R,
      "set-cookie": R,
      Accept: "text/html",
    });
    expect(out.request.url).toBe("https://app.example.com/");
    expect(out.requestId).toBe("1");
  });

  it("redacts the headers injected in this browser session, whatever the case on either side", () => {
    const params = { requestId: "1", headers: { "X-Api-Key": "dummy-key", "x-other": "keep" }, associatedCookies: [] };
    const out = redactEvent("Network.requestWillBeSentExtraInfo", params, new Set(["x-API-key"])) as typeof params;
    expect(out.headers).toEqual({ "X-Api-Key": R, "x-other": "keep" });
  });

  it("does not mutate its input", () => {
    const params = { requestId: "1", headers: { cookie: "dummy" }, associatedCookies: [] };
    const copy = structuredClone(params);
    redactEvent("Network.requestWillBeSentExtraInfo", params, NONE);
    expect(params).toEqual(copy);
  });

  it("redacts cookie values in events and command results", () => {
    const extra = {
      requestId: "1",
      headers: {},
      associatedCookies: [
        { cookie: { name: "sid", value: "dummy-cookie", domain: "app.example.com", path: "/" }, blockedReasons: [] },
      ],
    };
    const out = redactEvent("Network.requestWillBeSentExtraInfo", extra, NONE) as typeof extra;
    expect(out.associatedCookies[0]!.cookie).toEqual({ name: "sid", value: R, domain: "app.example.com", path: "/" });

    const result = { cookies: [{ name: "a", value: "v1" }, { name: "b", value: "v2", httpOnly: true }] };
    for (const m of ["Network.getCookies", "Network.getAllCookies", "Storage.getCookies"]) {
      const r = redactResult(m, result, NONE) as typeof result;
      expect(r.cookies).toEqual([{ name: "a", value: R }, { name: "b", value: R, httpOnly: true }]);
    }
  });

  it("redacts the raw-text fields", () => {
    const params = {
      requestId: "1",
      headers: { "content-type": "text/html" },
      headersText: "HTTP/1.1 200 OK\r\nSet-Cookie: sid=dummy\r\n",
      blockedCookies: [{ blockedReasons: [], cookieLine: "sid=dummy; Secure", cookie: { name: "sid", value: "dummy" } }],
      exemptedCookies: [{ exemptionReason: "None", cookieLine: "x=dummy", cookie: { name: "x", value: "dummy" } }],
    };
    const out = redactEvent("Network.responseReceivedExtraInfo", params, NONE) as typeof params;
    expect(out.headersText).toBe(R);
    expect(out.blockedCookies[0]).toEqual({ blockedReasons: [], cookieLine: R, cookie: { name: "sid", value: R } });
    expect(out.exemptedCookies[0]).toEqual({ exemptionReason: "None", cookieLine: R, cookie: { name: "x", value: R } });
    expect(out.headers).toEqual({ "content-type": "text/html" });

    const issue = {
      issue: {
        code: "CookieIssue",
        details: { cookieIssueDetails: { rawCookieLine: "sid=dummy", cookieWarningReasons: [], cookieExclusionReasons: [], operation: "SetCookie" } },
      },
    };
    const o2 = redactEvent("Audits.issueAdded", issue, NONE) as typeof issue;
    expect(o2.issue.details.cookieIssueDetails.rawCookieLine).toBe(R);
    expect(o2.issue.details.cookieIssueDetails.operation).toBe("SetCookie");
  });

  it("redacts header-entry lists (CacheStorage.Header) by name", () => {
    const result = {
      cacheDataEntries: [
        {
          requestURL: "https://app.example.com/",
          requestHeaders: [{ name: "Cookie", value: "dummy" }, { name: "accept", value: "*/*" }],
          responseHeaders: [{ name: "Set-Cookie", value: "dummy" }],
        },
      ],
      returnCount: 1,
    };
    const out = redactResult("CacheStorage.requestEntries", result, NONE) as typeof result;
    expect(out.cacheDataEntries[0]!.requestHeaders).toEqual([{ name: "Cookie", value: R }, { name: "accept", value: "*/*" }]);
    expect(out.cacheDataEntries[0]!.responseHeaders).toEqual([{ name: "Set-Cookie", value: R }]);
    expect(out.cacheDataEntries[0]!.requestURL).toBe("https://app.example.com/");
  });

  it("redacts a header entry or mismatched header whose name is missing or not a string (fail closed)", () => {
    const result = { cacheDataEntries: [{ requestHeaders: [{ value: "dummy" }, { name: 1, value: "dummy" }], responseHeaders: [] }] };
    const out = redactResult("CacheStorage.requestEntries", result, NONE) as typeof result;
    expect(out.cacheDataEntries[0]!.requestHeaders).toEqual([{ value: R }, { name: 1, value: R }]);
    const params = { mismatchedHeaders: [{ initialValue: "dummy", activationValue: "dummy" }] };
    const o2 = redactEvent("Preload.prerenderStatusUpdated", params, NONE) as typeof params;
    expect(o2.mismatchedHeaders).toEqual([{ initialValue: R, activationValue: R }]);
  });

  it("redacts Preload mismatched headers by name", () => {
    const params = {
      key: { loaderId: "l", action: "Prerender", url: "https://a/" },
      pipelineId: "p",
      status: "Failure",
      mismatchedHeaders: [
        { headerName: "authorization", initialValue: "Bearer dummy-a", activationValue: "Bearer dummy-b" },
        { headerName: "accept", initialValue: "a", activationValue: "b" },
      ],
    };
    const out = redactEvent("Preload.prerenderStatusUpdated", params, NONE) as typeof params;
    expect(out.mismatchedHeaders).toEqual([
      { headerName: "authorization", initialValue: R, activationValue: R },
      { headerName: "accept", initialValue: "a", activationValue: "b" },
    ]);
  });

  it("redacts headers in a loadNetworkResource result and a signed exchange", () => {
    const r = { resource: { success: true, httpStatusCode: 200, headers: { "Set-Cookie": "dummy", Server: "x" } } };
    expect((redactResult("Network.loadNetworkResource", r, NONE) as typeof r).resource.headers).toEqual({ "Set-Cookie": R, Server: "x" });
    const sx = {
      requestId: "1",
      info: { outerResponse: { headers: { authorization: "dummy" } }, header: { responseHeaders: { cookie: "dummy", a: "b" } } },
    };
    const o = redactEvent("Network.signedExchangeReceived", sx, NONE) as typeof sx;
    expect(o.info.outerResponse.headers).toEqual({ authorization: R });
    expect(o.info.header.responseHeaders).toEqual({ cookie: R, a: "b" });
  });

  it("redacts a device-bound session's cached challenge", () => {
    const params = { sessions: [{ key: { site: "https://a", id: "s" }, refreshUrl: "https://a/r", cachedChallenge: "dummy-challenge" }] };
    const out = redactEvent("Network.deviceBoundSessionsAdded", params, NONE) as typeof params;
    expect(out.sessions[0]!.cachedChallenge).toBe(R);
    expect(out.sessions[0]!.refreshUrl).toBe("https://a/r");
  });

  it("leaves unrelated fields, events and results untouched (same reference when nothing applies)", () => {
    const params = { frameId: "f", url: "https://a/" };
    expect(redactEvent("Page.frameNavigated", params, NONE)).toBe(params);
    const shot = { data: "iVBORw0KGgo=" };
    expect(redactResult("Page.captureScreenshot", shot, NONE)).toBe(shot);
    const resp = { requestId: "1", type: "Document", response: { url: "https://a/", status: 200, headers: { "content-type": "text/html" } } };
    expect(redactEvent("Network.responseReceived", resp, NONE)).toEqual(resp);
  });

  it("passes missing and null values through, and redacts mistyped containers and leaves (fail closed)", () => {
    expect(redactEvent("Network.requestWillBeSent", { requestId: "1" }, NONE)).toEqual({ requestId: "1" });
    expect(redactEvent("Network.requestWillBeSent", { request: null }, NONE)).toEqual({ request: null });
    expect(redactEvent("Network.requestWillBeSent", undefined, NONE)).toBeUndefined();
    expect(redactEvent("Network.requestWillBeSent", null, NONE)).toBeNull();
    expect(redactEvent("Network.requestWillBeSentExtraInfo", { associatedCookies: "x" }, NONE)).toEqual({ associatedCookies: R });
    expect(redactEvent("Network.requestWillBeSent", { request: "x" }, NONE)).toEqual({ request: R });
    expect(redactEvent("Network.requestWillBeSent", "x", NONE)).toBe(R);
    expect(redactResult("Network.getCookies", { cookies: [null, 1, { name: "a", value: "v" }] }, NONE)).toEqual({
      cookies: [null, R, { name: "a", value: R }],
    });
  });

  it("redacts the four wrong-shape payloads sec-e confirmed", () => {
    const cases: Array<[string, unknown]> = [
      ["Network.requestWillBeSentExtraInfo", { headers: [{ name: "cookie", value: "SECRET" }] }],
      ["Network.requestWillBeSentExtraInfo", { headers: "cookie: SECRET" }],
      ["Network.requestWillBeSentExtraInfo", { associatedCookies: [{ cookie: "name=SECRET" }] }],
      ["Network.requestWillBeSentExtraInfo", { associatedCookies: { cookie: { value: "SECRET" } } }],
    ];
    for (const [m, params] of cases) {
      expect(JSON.stringify(redactEvent(m, params, NONE)), JSON.stringify(params)).not.toContain("SECRET");
    }
  });

  it("redacts every leaf kind when it is not an object", () => {
    expect(redactResult("CacheStorage.requestEntries", { cacheDataEntries: [{ requestHeaders: ["SECRET"] }] }, NONE)).toEqual({
      cacheDataEntries: [{ requestHeaders: [R] }],
    });
    expect(redactEvent("Preload.prerenderStatusUpdated", { mismatchedHeaders: ["SECRET"] }, NONE)).toEqual({ mismatchedHeaders: [R] });
    expect(redactEvent("Network.deviceBoundSessionsAdded", { sessions: ["SECRET"] }, NONE)).toEqual({ sessions: [R] });
  });

  it("redacts a raw-text field even when it is not a string", () => {
    const out = redactEvent("Network.responseReceivedExtraInfo", { headersText: { x: "dummy" } }, NONE) as { headersText: unknown };
    expect(out.headersText).toBe(R);
  });

  it("trims header names before comparing them", () => {
    const out = redactEvent(
      "Network.requestWillBeSentExtraInfo",
      { headers: { "Cookie ": "SECRET", " authorization": "SECRET", "x-api-key": "SECRET", accept: "a" } },
      new Set([" X-Api-Key "]),
    ) as { headers: Record<string, unknown> };
    expect(out.headers).toEqual({ "Cookie ": R, " authorization": R, "x-api-key": R, accept: "a" });
    const entries = redactResult(
      "CacheStorage.requestEntries",
      { cacheDataEntries: [{ requestHeaders: [{ name: " Cookie", value: "SECRET" }] }] },
      NONE,
    );
    expect(JSON.stringify(entries)).not.toContain("SECRET");
    const mm = redactEvent("Preload.prerenderStatusUpdated", { mismatchedHeaders: [{ headerName: "cookie ", initialValue: "SECRET" }] }, NONE);
    expect(JSON.stringify(mm)).not.toContain("SECRET");
  });

  it("redacts a DBSC challenge in deviceBoundSessionEventOccurred", () => {
    const paths = events["Network.deviceBoundSessionEventOccurred"]!.map((e) => `${e.path.join(".")}:${e.kind}`);
    expect(paths).toEqual(expect.arrayContaining(["challengeEventDetails:challenge"]));
    const params = {
      eventId: "e",
      site: "https://a.example",
      succeeded: true,
      challengeEventDetails: { challengeResult: "Success", challenge: "SECRET-CHALLENGE" },
    };
    const out = redactEvent("Network.deviceBoundSessionEventOccurred", params, NONE) as typeof params;
    expect(out.challengeEventDetails.challenge).toBe(R);
    expect(out.challengeEventDetails.challengeResult).toBe("Success");
  });

  it("redacts a sensitive header value of any type", () => {
    const out = redactEvent("Network.requestWillBeSentExtraInfo", { headers: { cookie: ["a", "b"] } }, NONE) as { headers: unknown };
    expect(out.headers).toEqual({ cookie: R });
  });

  it("does not follow __proto__ or inherited properties", () => {
    const params = JSON.parse('{"requestId":"1","headers":{"__proto__":{"cookie":"dummy"},"cookie":"dummy"}}') as { headers: Record<string, unknown> };
    const out = redactEvent("Network.requestWillBeSentExtraInfo", params, NONE) as typeof params;
    expect(Object.getOwnPropertyDescriptor(out.headers, "cookie")?.value).toBe(R);
    expect(({} as Record<string, unknown>).cookie).toBeUndefined();
  });
});

describe("dropped events", () => {
  it("drops all Fetch.*, Tracing.* and Cloudflare.* events", () => {
    for (const m of ["Fetch.requestPaused", "Fetch.authRequired", "Tracing.dataCollected", "Tracing.tracingComplete", "Cloudflare.liveView", "cloudflare.x"]) {
      expect(isDroppedEvent(m), m).toBe(true);
    }
  });

  it("drops Network.requestIntercepted and Target.receivedMessageFromTarget", () => {
    expect(isDroppedEvent("Network.requestIntercepted")).toBe(true);
    expect(isDroppedEvent("Target.receivedMessageFromTarget")).toBe(true);
  });

  it("drops the Reporting API report events (untyped report bodies) but keeps the endpoints event", () => {
    expect(isDroppedEvent("Network.reportingApiReportAdded")).toBe(true);
    expect(isDroppedEvent("Network.reportingApiReportUpdated")).toBe(true);
    expect(isDroppedEvent("Network.reportingApiEndpointsChangedForOrigin")).toBe(false);
  });

  it("drops events of a domain not in the spec, and events the pinned protocol does not know", () => {
    for (const m of ["Nope.thing", "Network.brandNewEvent", "", "Network", 42 as unknown as string]) {
      expect(isDroppedEvent(m), String(m)).toBe(true);
    }
  });

  it("keeps ordinary events", () => {
    for (const m of ["Page.loadEventFired", "Network.requestWillBeSent", "Runtime.consoleAPICalled", "Target.attachedToTarget", "Network.responseReceivedExtraInfo"]) {
      expect(isDroppedEvent(m), m).toBe(false);
    }
  });
});
