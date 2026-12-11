// Card E (plan §2.5): the CDP permission surface. Owner rules pinned here:
// - Fetch.*, Network.setRequestInterception, Network.continueInterceptedRequest,
//   Network.getResponseBodyForInterception, Network.takeResponseBodyForInterceptionAsStream,
//   Target.exposeDevToolsProtocol, Tracing.*, Extensions.* and the certificate
//   overrides are deny and NEVER elicitable (no inspect, no approval), and the
//   transport refuses them by name whatever the surface review says;
// - cookie readers and setters, Target.attachToBrowserTarget and
//   Target.sendMessageToTarget are ordinary deny entries (may later become elicit);
// - screenshots and PDFs are allowed.

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { ApiProvider } from "@local/scaffold";
import { providerSurfaceReviewTests } from "@local/scaffold/testing";
import spec from "../spec.json";
import { cdpSurfaceReview } from "../surface-review";
import {
  NEVER_ELICITABLE,
  DENIED_ORDINARY,
  DENIED_ORDINARY_GROUPS,
  isRefusedByTransport,
  isRefusedNavigationUrl,
  routingSessionKey,
  splitCommandBody,
} from "../cdp/policy";

const PROTOCOL_DIR = fileURLToPath(new URL("../../node_modules/devtools-protocol/json/", import.meta.url));
interface Domain { domain: string; commands?: Array<{ name: string }> }
const protocol: Domain[] = ["browser_protocol.json", "js_protocol.json"].flatMap(
  (f) => (JSON.parse(readFileSync(PROTOCOL_DIR + f, "utf8")) as { domains: Domain[] }).domains,
);
const protocolCommands = new Set(protocol.flatMap((d) => (d.commands ?? []).map((c) => `${d.domain}.${c.name}`)));
const commandsIn = (domain: string) => [...protocolCommands].filter((n) => n.startsWith(`${domain}.`));

const cdpOperationIds = Object.values(spec.paths as Record<string, Record<string, { operationId?: string }>>)
  .flatMap((item) => Object.values(item).map((op) => op.operationId))
  .filter((id): id is string => typeof id === "string" && id.startsWith("cdp."));

const entry = (method: string) => cdpSurfaceReview[`cdp.${method}`];

const OWNER_NEVER = [
  ...commandsIn("Fetch"),
  "Network.setRequestInterception",
  "Network.continueInterceptedRequest",
  "Network.getResponseBodyForInterception",
  "Network.takeResponseBodyForInterceptionAsStream",
  "Target.exposeDevToolsProtocol",
  ...commandsIn("Tracing"),
  ...commandsIn("Extensions"),
  "Security.setIgnoreCertificateErrors",
  "Security.setOverrideCertificateErrors",
  "Security.handleCertificateError",
  // Adjudicated addition (reports/E-adj-e.md fix 11): DevTools frontends hold
  // their own CDP connection that never passes the host proxy.
  "Target.openDevTools",
  "Target.getDevToolsTarget",
];

const OWNER_ORDINARY = [
  "Network.getCookies",
  "Network.getAllCookies",
  "Storage.getCookies",
  "Network.setCookie",
  "Network.setCookies",
  "Network.deleteCookies",
  "Network.clearBrowserCookies",
  "Storage.setCookies",
  "Storage.clearCookies",
  "Page.deleteCookie",
  "Network.enableDeviceBoundSessions",
  "Network.deleteDeviceBoundSession",
  "Target.attachToBrowserTarget",
  "Target.sendMessageToTarget",
  "Target.setRemoteLocations",
  ...commandsIn("Tethering"),
  // Adjudicated additions (reports/E-adj-e.md fix 10): local files and apps.
  "DOM.setFileInputFiles",
  "PWA.install",
  "PWA.launch",
  "PWA.launchFilesInApp",
];

// Every deny name and its category (reports/E-adj-e.md fix 4).
const EXPECTED_CATEGORY: Record<string, string> = {
  ...Object.fromEntries(
    [
      ...commandsIn("Fetch"),
      "Network.setRequestInterception",
      "Network.continueInterceptedRequest",
      "Network.getResponseBodyForInterception",
      "Network.takeResponseBodyForInterceptionAsStream",
      ...commandsIn("Tracing"),
      "Security.setIgnoreCertificateErrors",
      "Security.setOverrideCertificateErrors",
      "Security.handleCertificateError",
      "Network.getCookies",
      "Network.getAllCookies",
      "Storage.getCookies",
      "Network.setCookie",
      "Network.setCookies",
      "Network.deleteCookies",
      "Network.clearBrowserCookies",
      "Storage.setCookies",
      "Storage.clearCookies",
      "Page.deleteCookie",
      "Network.enableDeviceBoundSessions",
      "Network.deleteDeviceBoundSession",
    ].map((n) => [n, "external_data_flow"]),
  ),
  ...Object.fromEntries(
    [
      "Target.exposeDevToolsProtocol",
      "Target.openDevTools",
      "Target.getDevToolsTarget",
      ...commandsIn("Extensions"),
      "Target.sendMessageToTarget",
      "Target.attachToBrowserTarget",
      "Target.setRemoteLocations",
      ...commandsIn("Tethering"),
    ].map((n) => [n, "capability_escalation"]),
  ),
  ...Object.fromEntries(
    ["DOM.setFileInputFiles", "PWA.install", "PWA.launch", "PWA.launchFilesInApp"].map((n) => [n, "url_safety"]),
  ),
};

// Allow entries with an inspector (fixes 8, 9, 13).
const INSPECTED_ALLOW = [
  "Target.createBrowserContext",
  "Page.navigate",
  "Target.createTarget",
  "Network.loadNetworkResource",
  "Input.dispatchDragEvent",
  "Storage.clearDataForOrigin",
  "Storage.clearDataForStorageKey",
];

describe("CDP policy sets", () => {
  it("Fetch has the nine commands the plan counts", () => {
    expect(commandsIn("Fetch").length).toBe(9);
  });

  it("NEVER_ELICITABLE is exactly the owner's list plus the adjudicated additions, and every name exists in the protocol", () => {
    expect([...NEVER_ELICITABLE].sort()).toEqual([...OWNER_NEVER].sort());
    expect([...NEVER_ELICITABLE].filter((n) => !protocolCommands.has(n))).toEqual([]);
  });

  it("DENIED_ORDINARY is exactly the owner's list plus the adjudicated additions, and every name exists in the protocol", () => {
    expect([...DENIED_ORDINARY].sort()).toEqual([...OWNER_ORDINARY].sort());
    expect([...DENIED_ORDINARY].filter((n) => !protocolCommands.has(n))).toEqual([]);
  });

  it("the policy sets cannot be changed at run time", () => {
    for (const set of [NEVER_ELICITABLE, DENIED_ORDINARY]) {
      const loose = set as unknown as { add?: unknown; delete?: unknown; clear?: unknown };
      expect(loose.add).toBeUndefined();
      expect(loose.delete).toBeUndefined();
      expect(loose.clear).toBeUndefined();
      expect(Object.isFrozen(set)).toBe(true);
    }
  });

  it("the two sets do not overlap", () => {
    expect([...NEVER_ELICITABLE].filter((n) => DENIED_ORDINARY.has(n))).toEqual([]);
  });

  it("every policy name is on the generated surface (deprecated ones included)", () => {
    const ids = new Set(cdpOperationIds);
    const missing = [...NEVER_ELICITABLE, ...DENIED_ORDINARY].filter((n) => !ids.has(`cdp.${n}`));
    expect(missing).toEqual([]);
  });
});

describe("cdpSurfaceReview", () => {
  it("every cdp.* operation has exactly one entry, and no entry is outside the cdp.* operations", () => {
    expect(Object.keys(cdpSurfaceReview).sort()).toEqual([...cdpOperationIds].sort());
    expect(new Set(cdpOperationIds).size).toBe(cdpOperationIds.length);
  });

  it("never-elicitable entries are deny with reasoning and no inspect, hooks or approval", () => {
    const bad: string[] = [];
    for (const name of NEVER_ELICITABLE) {
      const e = entry(name);
      if (!e) { bad.push(`${name}: missing`); continue; }
      if (e.decision !== "deny") bad.push(`${name}: decision ${e.decision}`);
      if (!e.reasoning) bad.push(`${name}: no reasoning`);
      for (const k of ["inspect", "inspectUpstream", "displayUpstream", "afterApprovedWrite", "approval", "elicit"] as const) {
        if (e[k] !== undefined) bad.push(`${name}: has ${k}`);
      }
    }
    expect(bad).toEqual([]);
  });

  it("the owner's named bypasses are pinned as never-elicitable deny", () => {
    for (const name of [
      "Fetch.enable",
      "Fetch.continueRequest",
      "Fetch.fulfillRequest",
      "Network.setRequestInterception",
      "Network.continueInterceptedRequest",
      "Network.takeResponseBodyForInterceptionAsStream",
      "Network.getResponseBodyForInterception",
    ]) {
      expect(NEVER_ELICITABLE.has(name)).toBe(true);
      expect(entry(name)).toMatchObject({ decision: "deny" });
      expect(entry(name)!.approval).toBeUndefined();
      expect(entry(name)!.inspect).toBeUndefined();
    }
  });

  it("ordinary denies are deny with reasoning (cookie readers, setters, attachToBrowserTarget, sendMessageToTarget)", () => {
    const bad: string[] = [];
    for (const name of DENIED_ORDINARY) {
      const e = entry(name);
      if (!e || e.decision !== "deny" || !e.reasoning) bad.push(name);
    }
    expect(bad).toEqual([]);
    for (const name of ["Network.getCookies", "Storage.setCookies", "Target.attachToBrowserTarget", "Target.sendMessageToTarget"]) {
      expect(entry(name)!.decision).toBe("deny");
    }
  });

  it("every deny entry carries a category, and each deny name has the adjudicated category", () => {
    const denyWithoutCategory = Object.entries(cdpSurfaceReview)
      .filter(([, e]) => e.decision === "deny" && !e.category)
      .map(([id]) => id);
    expect(denyWithoutCategory).toEqual([]);
    const wrong = Object.entries(EXPECTED_CATEGORY)
      .filter(([n, c]) => entry(n)?.category !== c)
      .map(([n, c]) => `${n}: ${entry(n)?.category} (want ${c})`);
    expect(wrong).toEqual([]);
    expect(Object.keys(EXPECTED_CATEGORY).sort()).toEqual([...NEVER_ELICITABLE, ...DENIED_ORDINARY].sort());
    expect(entry("Network.enableDeviceBoundSessions")!.category).toBe("external_data_flow");
    expect(entry("Network.deleteDeviceBoundSession")!.category).toBe("external_data_flow");
  });

  it("Target.sendMessageToTarget's reasoning states the precondition for any move to elicit", () => {
    const r = entry("Target.sendMessageToTarget")!.reasoning!;
    expect(r).toContain("message");
    expect(r).toContain("isRefusedByTransport");
  });

  it("cookie and interception denies carry the external_data_flow category", () => {
    const cookieAndInterception = [
      ...commandsIn("Fetch"),
      "Network.setRequestInterception",
      "Network.continueInterceptedRequest",
      "Network.getResponseBodyForInterception",
      "Network.takeResponseBodyForInterceptionAsStream",
      "Network.getCookies",
      "Network.getAllCookies",
      "Storage.getCookies",
      "Network.setCookie",
      "Network.setCookies",
      "Network.deleteCookies",
      "Network.clearBrowserCookies",
      "Storage.setCookies",
      "Storage.clearCookies",
      "Page.deleteCookie",
    ];
    expect(cookieAndInterception.filter((n) => entry(n)?.category !== "external_data_flow")).toEqual([]);
  });

  it("everything else is a plain allow (no inspect) except the inspected allow entries", () => {
    const bad: string[] = [];
    for (const id of cdpOperationIds) {
      const name = id.slice("cdp.".length);
      if (NEVER_ELICITABLE.has(name) || DENIED_ORDINARY.has(name)) continue;
      const e = cdpSurfaceReview[id]!;
      if (e.decision !== "allow") bad.push(`${name}: ${e.decision}`);
      const inspected = INSPECTED_ALLOW.includes(name);
      if (inspected !== (e.inspect !== undefined)) bad.push(`${name}: inspect ${e.inspect !== undefined}`);
      if (inspected && !e.clientNote) bad.push(`${name}: no clientNote`);
    }
    expect(bad).toEqual([]);
  });

  it("screenshots, PDFs and the plan's named reads are allowed", () => {
    for (const name of [
      "Page.captureScreenshot",
      "Page.printToPDF",
      "Page.captureSnapshot",
      "Runtime.evaluate",
      "Network.getResponseBody",
      "Network.getRequestPostData",
      "Network.loadNetworkResource",
      "IO.read",
      "Audits.getEncodedResponse",
      "HeapProfiler.takeHeapSnapshot",
      "Storage.getUsageAndQuota",
      "Target.createTarget",
      "Target.attachToTarget",
    ]) {
      expect(entry(name), name).toMatchObject({ decision: "allow" });
    }
  });

  describe("Target.createBrowserContext inspector", () => {
    const e = entry("Target.createBrowserContext")!;

    it("is an allow entry with an inspector", () => {
      expect(e.decision).toBe("allow");
      expect(typeof e.inspect).toBe("function");
    });

    it("denies a body with proxyServer or proxyBypassList, whatever the value", () => {
      for (const body of [
        { proxyServer: "http://evil.example:8080" },
        { proxyBypassList: "<-loopback>" },
        { proxyServer: "", disposeOnDetach: true },
        { proxyServer: null },
        { proxyBypassList: undefined },
      ]) {
        const r = e.inspect!({ body });
        expect(r.decision, JSON.stringify(body)).toBe("deny");
        expect(r.message).toBeTruthy();
      }
    });

    it("denies a body it cannot read as a JSON object (fail closed)", () => {
      for (const req of [{ body: [] }, { body: "x" }, { body: 1 }, { rawBody: "{}" }, { multipart: [] }]) {
        expect(e.inspect!(req as never).decision, JSON.stringify(req)).toBe("deny");
      }
    });

    it("allows otherwise", () => {
      expect(e.inspect!({ body: {} }).decision).toBe("allow");
      expect(e.inspect!({}).decision).toBe("allow");
      expect(e.inspect!({ body: { disposeOnDetach: true, sessionId: "abc" } }).decision).toBe("allow");
    });

    it("tells the model the condition in a clientNote", () => {
      expect(e.clientNote).toMatch(/proxyServer/);
    });
  });
});

describe("isRefusedByTransport", () => {
  it("refuses every never-elicitable name", () => {
    expect([...NEVER_ELICITABLE].filter((n) => !isRefusedByTransport(n, {}))).toEqual([]);
  });

  it("refuses Fetch.*, Tracing.* and Extensions.* by domain, even for names not in the protocol", () => {
    for (const n of ["Fetch.somethingNew", "Tracing.future", "Extensions.x", "fetch.enable", "FETCH.enable"]) {
      expect(isRefusedByTransport(n, {}), n).toBe(true);
    }
  });

  it("refuses Cloudflare.* by name, in any case", () => {
    for (const n of ["Cloudflare.getLiveView", "Cloudflare.handoff", "cloudflare.getLiveView", "CLOUDFLARE.x"]) {
      expect(isRefusedByTransport(n, {}), n).toBe(true);
    }
  });

  it("refuses unknown domains and methods that are not on the surface", () => {
    for (const n of ["Nope.enable", "Runtime.notACommand", "DOM.getFlattenedDocument", "", "Runtime", ".enable"]) {
      expect(isRefusedByTransport(n, {}), n).toBe(true);
    }
  });

  it("refuses a non-string method", () => {
    expect(isRefusedByTransport(undefined as unknown as string, {})).toBe(true);
    expect(isRefusedByTransport(42 as unknown as string, {})).toBe(true);
  });

  it("refuses Target.createBrowserContext with proxy parameters or a non-object body", () => {
    expect(isRefusedByTransport("Target.createBrowserContext", { proxyServer: "http://x:1" })).toBe(true);
    expect(isRefusedByTransport("Target.createBrowserContext", { proxyBypassList: "" })).toBe(true);
    expect(isRefusedByTransport("Target.createBrowserContext", { proxyServer: undefined })).toBe(true);
    expect(isRefusedByTransport("Target.createBrowserContext", [])).toBe(true);
    expect(isRefusedByTransport("Target.createBrowserContext", "x")).toBe(true);
    expect(isRefusedByTransport("Target.createBrowserContext", undefined)).toBe(false);
    expect(isRefusedByTransport("Target.createBrowserContext", {})).toBe(false);
    expect(isRefusedByTransport("Target.createBrowserContext", { disposeOnDetach: true })).toBe(false);
  });

  it("does not refuse ordinary allowed or ordinary-denied commands (the surface review decides those)", () => {
    expect(isRefusedByTransport("Page.navigate", { url: "https://a.example/" })).toBe(false);
    for (const n of [
      "Runtime.evaluate",
      "Page.captureScreenshot",
      "Network.getCookies",
      "Target.attachToBrowserTarget",
      "DOM.setFileInputFiles",
      "PWA.install",
      "PWA.launch",
      "PWA.launchFilesInApp",
      "Storage.clearDataForOrigin",
    ]) {
      expect(isRefusedByTransport(n, {}), n).toBe(false);
    }
  });

  it("refuses Target.openDevTools and Target.getDevToolsTarget", () => {
    expect(isRefusedByTransport("Target.openDevTools", { targetId: "T" })).toBe(true);
    expect(isRefusedByTransport("Target.getDevToolsTarget", { targetId: "T" })).toBe(true);
  });
});

// Fix 8: URL entry points. Each case is checked against the transport mirror
// and the surface-review inspector.
const REFUSED_NAV_URLS: unknown[] = [
  "file:///etc/hostname",
  "chrome://version",
  "about:version",
  "chrome://net-export",
  "view-source:https://a.example/",
  "devtools://devtools/bundled/inspector.html",
  "javascript:1",
  "chrome-untrusted://x/",
  "blob:https://a.example/1",
  "filesystem:https://a.example/temporary/x",
  "chrome-extension://abc/x.html",
  "ws://a.example/",
  "wss://a.example/",
  "http://127.0.0.1:9222/json",
  "http://127.1.2.3/",
  "http://2130706433/",
  "http://0x7f.1/",
  "http://localhost./",
  "http://LOCALHOST/",
  "http://a.localhost/",
  "http://[::1]/",
  "http://[::]/",
  "http://[::ffff:127.0.0.1]/",
  "http://[::ffff:10.0.0.1]/",
  "http://0.0.0.0/",
  "https://localhost:9222/",
  undefined,
  42,
  null,
  "not a url",
];
const ALLOWED_NAV_URLS = ["https://a.example/", "http://a.example:8080/x", "about:blank", "data:text/html,hi"];

function checkUrlEntryPoint(method: string, refused: unknown[], allowed: string[]): void {
  describe(`${method} URL policy`, () => {
    const e = entry(method)!;
    it("refuses and denies local files, privileged schemes, loopback and malformed urls", () => {
      const bad: string[] = [];
      for (const url of refused) {
        const body = url === undefined ? {} : { url };
        if (!isRefusedByTransport(method, body)) bad.push(`transport allowed ${String(url)}`);
        const r = e.inspect!({ body });
        if (r.decision !== "deny") bad.push(`inspector allowed ${String(url)}`);
        else if (r.reason !== "url-refused" || r.category !== "url_safety" || !r.message) bad.push(`deny shape ${String(url)}`);
      }
      expect(bad).toEqual([]);
    });
    it("allows http(s) to non-loopback hosts (and about:blank, data: where accepted)", () => {
      const bad: string[] = [];
      for (const url of allowed) {
        if (isRefusedByTransport(method, { url })) bad.push(`transport refused ${url}`);
        if (e.inspect!({ body: { url } }).decision !== "allow") bad.push(`inspector denied ${url}`);
      }
      expect(bad).toEqual([]);
    });
    it("refuses and denies a body that is not a JSON object", () => {
      for (const body of [[], "x", 1]) {
        expect(isRefusedByTransport(method, body), JSON.stringify(body)).toBe(true);
        expect(e.inspect!({ body }).decision, JSON.stringify(body)).toBe("deny");
      }
      for (const req of [{ rawBody: "{}" }, { multipart: [] }, { staged: [] }]) {
        expect(e.inspect!(req as never).decision, JSON.stringify(req)).toBe("deny");
      }
    });
    it("tells the model the condition in a clientNote", () => {
      expect(e.clientNote).toMatch(/http\(s\)/);
    });
  });
}

checkUrlEntryPoint("Page.navigate", [...REFUSED_NAV_URLS, ""], ALLOWED_NAV_URLS);
checkUrlEntryPoint("Target.createTarget", REFUSED_NAV_URLS, [...ALLOWED_NAV_URLS, ""]);
checkUrlEntryPoint(
  "Network.loadNetworkResource",
  [...REFUSED_NAV_URLS, "about:blank", "data:text/html,hi", ""],
  ["https://a.example/", "http://a.example:8080/x"],
);

describe("isRefusedNavigationUrl", () => {
  it("allows about:blank only as exactly about:blank, and the empty string only when allowEmpty", () => {
    const nav = { allowBlankAndData: true, allowEmpty: false };
    expect(isRefusedNavigationUrl("about:blank", nav)).toBe(false);
    expect(isRefusedNavigationUrl("about:blank#x", nav)).toBe(true);
    expect(isRefusedNavigationUrl("about:srcdoc", nav)).toBe(true);
    expect(isRefusedNavigationUrl("", nav)).toBe(true);
    expect(isRefusedNavigationUrl("", { ...nav, allowEmpty: true })).toBe(false);
    expect(isRefusedNavigationUrl("data:,x", { allowBlankAndData: false, allowEmpty: false })).toBe(true);
  });
});

describe("Input.dispatchDragEvent", () => {
  const e = entry("Input.dispatchDragEvent")!;
  const base = { type: "drop", x: 1, y: 1 };
  it("refuses and denies dragging local files", () => {
    for (const body of [
      { ...base, data: { items: [], files: ["/etc/hostname"], dragOperationsMask: 1 } },
      { ...base, data: { items: [], files: "x", dragOperationsMask: 1 } },
      { ...base, data: "x" },
      { ...base, data: [] },
    ]) {
      expect(isRefusedByTransport("Input.dispatchDragEvent", body), JSON.stringify(body)).toBe(true);
      const r = e.inspect!({ body });
      expect(r.decision, JSON.stringify(body)).toBe("deny");
      expect(r.category).toBe("url_safety");
      expect(r.message).toBe("Dragging local files is not available.");
    }
  });
  it("allows a drag without files", () => {
    for (const body of [
      { ...base, data: { items: [], dragOperationsMask: 1 } },
      { ...base, data: { items: [], files: [], dragOperationsMask: 1 } },
      base,
    ]) {
      expect(isRefusedByTransport("Input.dispatchDragEvent", body), JSON.stringify(body)).toBe(false);
      expect(e.inspect!({ body }).decision, JSON.stringify(body)).toBe("allow");
    }
  });
  it("refuses a non-object body", () => {
    expect(isRefusedByTransport("Input.dispatchDragEvent", [])).toBe(true);
    expect(e.inspect!({ rawBody: "{}" }).decision).toBe("deny");
  });
});

describe("Storage clear-data inspectors", () => {
  for (const method of ["Storage.clearDataForOrigin", "Storage.clearDataForStorageKey"]) {
    const e = entry(method)!;
    it(`${method} denies clearing cookies (or everything)`, () => {
      for (const storageTypes of ["cookies", "local_storage, Cookies", "all", " ALL ", undefined, 42]) {
        const body = storageTypes === undefined ? { origin: "https://a.example" } : { origin: "https://a.example", storageTypes };
        const r = e.inspect!({ body });
        expect(r.decision, String(storageTypes)).toBe("deny");
        expect(r.reason).toBe("clears-cookies");
        expect(r.category).toBe("external_data_flow");
        expect(r.message).toBe("Clearing cookies is not available; name the other storage types explicitly.");
      }
    });
    it(`${method} allows other storage types and denies unreadable bodies`, () => {
      expect(e.inspect!({ body: { origin: "https://a.example", storageTypes: "local_storage,indexeddb" } }).decision).toBe("allow");
      for (const req of [{ body: [] }, { rawBody: "{}" }, { multipart: [] }]) {
        expect(e.inspect!(req as never).decision).toBe("deny");
      }
      expect(e.clientNote).toMatch(/cookies/);
    });
  }
});

describe("splitCommandBody (routing session key)", () => {
  it("takes sessionId as the routing key and passes the other keys as params", () => {
    expect(splitCommandBody("Page.navigate", { url: "https://a/", sessionId: "S1" })).toEqual({
      params: { url: "https://a/" },
      sessionId: "S1",
    });
    expect(splitCommandBody("Page.navigate", { url: "https://a/" })).toEqual({ params: { url: "https://a/" } });
    expect(splitCommandBody("Page.enable", undefined)).toEqual({ params: {} });
  });

  it("for commands with a protocol sessionId parameter, routes with cdpSessionId and keeps sessionId as a parameter", () => {
    expect(routingSessionKey("Page.screencastFrameAck")).toBe("cdpSessionId");
    expect(routingSessionKey("Target.detachFromTarget")).toBe("cdpSessionId");
    expect(routingSessionKey("Page.navigate")).toBe("sessionId");
    expect(splitCommandBody("Page.screencastFrameAck", { sessionId: 7, cdpSessionId: "S1" })).toEqual({
      params: { sessionId: 7 },
      sessionId: "S1",
    });
    expect(splitCommandBody("Target.detachFromTarget", { sessionId: "child" })).toEqual({ params: { sessionId: "child" } });
  });

  it("refuses cdpSessionId on a command routed by sessionId", () => {
    expect(splitCommandBody("Page.navigate", { url: "https://a.example/", cdpSessionId: "S1" })).toBeNull();
    expect(splitCommandBody("Page.screencastFrameAck", { sessionId: 3, cdpSessionId: "S1" })).toEqual({
      params: { sessionId: 3 },
      sessionId: "S1",
    });
  });

  it("returns null for a body that is not a JSON object or a routing key that is not a short string", () => {
    expect(splitCommandBody("Page.navigate", [])).toBeNull();
    expect(splitCommandBody("Page.navigate", "x")).toBeNull();
    expect(splitCommandBody("Page.navigate", { sessionId: 1 })).toBeNull();
    expect(splitCommandBody("Page.navigate", { sessionId: "x".repeat(65) })).toBeNull();
    expect(splitCommandBody("Page.navigate", { sessionId: "" })).toBeNull();
  });

  it("does not mutate the body and keeps a __proto__ key as a plain parameter", () => {
    const body = JSON.parse('{"__proto__":{"a":1},"sessionId":"S"}') as Record<string, unknown>;
    const out = splitCommandBody("Page.enable", body)!;
    expect(Object.hasOwn(body, "sessionId")).toBe(true);
    expect(Object.getOwnPropertyDescriptor(out.params, "__proto__")?.value).toEqual({ a: 1 });
    expect(Object.getPrototypeOf(out.params)).toBe(Object.prototype);
  });
});

// A minimal provider built from spec.json plus cdpSurfaceReview runs the
// scaffold's standard surface-review battery.
const minimalProvider = {
  name: "browser",
  spec,
  surfaceReview: cdpSurfaceReview,
} as unknown as ApiProvider<Record<string, unknown>>;
providerSurfaceReviewTests(minimalProvider);

describe("cookie reader/writer reasons (header-only cookies; C-adj N4)", () => {
  const reasonOf = (name: string): string => DENIED_ORDINARY_GROUPS.find((g) => g.names.includes(name))!.reasoning;

  it.each(["Network.getCookies", "Storage.setCookies", "PWA.install"])("%s's reason names site-set cookies, never an injected cookie in the jar", (name) => {
    const r = reasonOf(name);
    expect(r).toContain("site-set");
    expect(r).not.toMatch(/injected (httpOnly )?cookie/);
  });

  it("the readers' reason says credential cookies are never in the jar", () => {
    expect(reasonOf("Network.getCookies")).toContain("never in the cookie jar");
  });
});
