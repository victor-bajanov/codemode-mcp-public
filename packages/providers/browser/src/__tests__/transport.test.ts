// Card H: the browser transport (plan §2.3, §2.4, §2.7; B-adj H1/H2, C-adj H-C1/H-C2,
// M-adj H1/H2, F-adj, D-adj H-D1, G-impl wiring notes).
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ReleaseCapableGate, TransportContext, TransportMeta } from "@local/scaffold";
import { createStubConsumerApi, type StubConsumerApi } from "@local/scaffold/secrets/testing";
import type { ConsumerEntry } from "@local/scaffold/secrets";
import { createBrowserSession, createBrowserTransport, type BrowserTransportEnv } from "../transport";
import { BROWSER_TEXTS, BrowserError, CF_TEXTS, SECRET_TEXTS } from "../texts";
import { ACCOUNT, TOKEN, fakeUpgrade, flush, sessionIdOf, type FakeUpgrade, type FakeWebSocket } from "./fake-browser-run";

const BASE = "https://cdp.browser.invalid";
const HOST = "app.example.com";
const HEADER_VALUE = "dummy-header-value-0123456789";
const COOKIE_VALUE = "dummy-cookie-value-0123456789";
const CALLER = { principal: "user-1", sessionRef: "0123456789abcdef" };
const ENTRY: ConsumerEntry = { ref: "entry-1", version: "v1", label: "Dummy label", locators: [{ host: HOST, match: "exact" }] };

let up: FakeUpgrade;
let audits: Array<Record<string, string | number | boolean>>;
let waits: Array<Promise<unknown>>;

interface GateFake {
  gate: ReleaseCapableGate;
  checkGrant: ReturnType<typeof vi.fn>;
  releaseGrants: ReturnType<typeof vi.fn>;
}

function fakeGate(o: { valid?: boolean; release?: boolean | ((ids?: readonly string[]) => boolean) } = {}): GateFake {
  const checkGrant = vi.fn(async () => ({ valid: o.valid ?? true, leaseSeconds: 15 }));
  const releaseGrants = vi.fn(async (ids?: readonly string[]) =>
    typeof o.release === "function" ? o.release(ids) : (o.release ?? true),
  );
  return { gate: { checkGrant, releaseGrants } as unknown as ReleaseCapableGate, checkGrant, releaseGrants };
}

function ctx(o: { env?: BrowserTransportEnv; gate?: ReleaseCapableGate } = {}): TransportContext<BrowserTransportEnv> {
  return {
    env: o.env ?? {},
    gate: o.gate,
    caller: () => ({ ...CALLER }),
    waitUntil: (p) => {
      waits.push(p);
    },
    audit: (f) => {
      audits.push(f);
    },
  };
}

const OPTS = () => ({
  fetch: up.fetch,
  setTimer: (fn: () => void, ms: number) => setTimeout(fn, ms),
  clearTimer: (h: unknown) => clearTimeout(h as ReturnType<typeof setTimeout>),
});

function init(body?: unknown, headers: Record<string, string> = {}): RequestInit {
  return {
    method: "POST",
    headers: { Authorization: `Bearer ${TOKEN}`, "x-browser-account-id": ACCOUNT, ...headers },
    redirect: "manual",
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  };
}

const meta = (operationId: string, extra: Partial<TransportMeta> = {}): TransportMeta => ({ operationId, lookup: false, ...extra });

async function json(r: Response): Promise<Record<string, unknown>> {
  return JSON.parse(await r.text()) as Record<string, unknown>;
}

function releaseSetup(fields = [{ name: "X-Api-Key", value: HEADER_VALUE, kind: "header" as const }], gate = fakeGate(), notAfter?: number) {
  const stub: StubConsumerApi = createStubConsumerApi({
    entries: [ENTRY],
    secrets: { "entry-1": { fields, leaseSeconds: 15, ...(notAfter !== undefined ? { notAfter } : {}) } },
  }).allowGrant("grant-1");
  const session = createBrowserSession(ctx({ env: { VAULT: stub, APPROVALS: {} }, gate: gate.gate }), OPTS());
  return { stub, session, gate };
}

async function release(session: ReturnType<typeof createBrowserSession>, grantId = "grant-1") {
  return session.transport.send(
    `${BASE}/credentials/${HOST}/release`,
    init({ ref: "entry-1", version: "v1" }),
    meta("credentials.release", { grantId }),
  );
}

beforeEach(() => {
  up = fakeUpgrade();
  audits = [];
  waits = [];
});
afterEach(() => {
  vi.useRealTimers();
});

describe("routing by operationId", () => {
  it("cdp.* goes to the browser as a CDP command, connecting on first use", async () => {
    const t = createBrowserTransport(ctx(), OPTS());
    up.responder = (f) => (f.method === "Page.navigate" ? { result: { frameId: "F1" } } : undefined);
    const r = await t.send(`${BASE}/cdp/Page.navigate`, init({ url: "https://a.example/", sessionId: "S1" }), meta("cdp.Page.navigate"));
    expect(r.status).toBe(200);
    expect(await json(r)).toEqual({ result: { frameId: "F1" } });
    expect(up.calls).toHaveLength(1);
    const f = up.sockets[0]!.frames.find((x) => x.method === "Page.navigate");
    expect(f).toMatchObject({ params: { url: "https://a.example/" }, sessionId: "S1" });
  });

  it("takes the method from operationId, never from the URL path", async () => {
    const t = createBrowserTransport(ctx(), OPTS());
    await t.send(`${BASE}/cdp/Fetch.enable`, init({}), meta("cdp.Page.enable"));
    expect(up.sockets[0]!.methods()).toContain("Page.enable");
    // Only the host's arming Fetch.enable; the sandbox's path segment is never used.
    expect(up.sockets[0]!.methods().filter((m) => m === "Fetch.enable")).toHaveLength(1);
  });

  it("refuses a malformed JSON body with a fixed text", async () => {
    const t = createBrowserTransport(ctx(), OPTS());
    const r = await t.send(`${BASE}/cdp/Page.enable`, { ...init(), body: "{not json" }, meta("cdp.Page.enable"));
    expect(r.status).toBe(400);
    expect(await json(r)).toEqual({ error: { code: "CDP_INVALID_PARAMS", message: BROWSER_TEXTS.CDP_INVALID_PARAMS } });
  });

  it("an unknown operation or another origin answers 404 with a fixed text and connects nothing", async () => {
    const t = createBrowserTransport(ctx(), OPTS());
    for (const [url, op] of [
      [`${BASE}/x`, "nope"],
      ["https://evil.example/cdp/Page.enable", "cdp.Page.enable"],
    ] as const) {
      const r = await t.send(url, init({}), meta(op));
      expect(r.status).toBe(404);
      expect(await json(r)).toEqual({ error: { code: "CDP_METHOD_NOT_FOUND", message: BROWSER_TEXTS.CDP_METHOD_NOT_FOUND } });
    }
    expect(up.calls).toHaveLength(0);
  });

  it("credentials.lookup goes to the credential service (NO_RELEASE without bindings)", async () => {
    const t = createBrowserTransport(ctx(), OPTS());
    const r = await t.send(`${BASE}/credentials/${HOST}`, init(), meta("credentials.lookup"));
    expect(r.status).toBe(403);
    expect(await json(r)).toEqual({ error: { code: "NO_RELEASE", message: SECRET_TEXTS.NO_RELEASE } });
    expect(up.calls).toHaveLength(0);
  });

  it("credentials.lookup with VAULT and a gate answers { host, ref, version } with no label", async () => {
    const { session } = releaseSetup();
    const r = await session.transport.send(`${BASE}/credentials/${HOST}`, init(), meta("credentials.lookup"));
    expect(await json(r)).toEqual({ host: HOST, ref: "entry-1", version: "v1" });
  });

  it("VAULT bound but no approval gate: credential operations refuse with NO_RELEASE and no vault call (G note)", async () => {
    const stub = createStubConsumerApi({ entries: [ENTRY] });
    const t = createBrowserTransport(ctx({ env: { VAULT: stub, APPROVALS: {} } }), OPTS());
    const r1 = await t.send(`${BASE}/credentials/${HOST}`, init(), meta("credentials.lookup"));
    const r2 = await t.send(`${BASE}/credentials/${HOST}/release`, init({ ref: "entry-1" }), meta("credentials.release", { grantId: "g" }));
    expect((await json(r1)).error).toMatchObject({ code: "NO_RELEASE" });
    expect((await json(r2)).error).toMatchObject({ code: "NO_RELEASE" });
    expect(stub.calls).toEqual([]);
    expect(up.calls).toHaveLength(0);
  });

  it("decodes the host path segment; a bad escape is HOST_INVALID", async () => {
    const { session } = releaseSetup();
    const r = await session.transport.send(`${BASE}/credentials/%E0%A4%A`, init(), meta("credentials.lookup"));
    expect(r.status).toBe(400);
    expect((await json(r)).error).toMatchObject({ code: "HOST_INVALID" });
  });

  it("credentials.release injects and answers { status, host, kinds, expiresAt }", async () => {
    const { session } = releaseSetup();
    const r = await release(session);
    expect(r.status).toBe(200);
    const b = await json(r);
    expect(b).toMatchObject({ status: "injected", host: HOST, kinds: ["header"] });
    expect(JSON.stringify(b)).not.toContain(HEADER_VALUE);
    expect(up.sockets[0]!.methods()).toContain("Fetch.enable");
  });
});

describe("connection credentials (F-adj, plan §2.4)", () => {
  it("connects with the handler's Authorization and account header, and sends neither over CDP", async () => {
    const t = createBrowserTransport(ctx(), OPTS());
    await t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    expect(up.calls[0]!.url).toContain(`/accounts/${ACCOUNT}/browser-run/devtools/browser`);
    expect(new Headers(up.calls[0]!.init.headers).get("authorization")).toBe(`Bearer ${TOKEN}`);
    const raw = up.sockets[0]!.raw.join("\n");
    expect(raw).not.toContain(TOKEN);
    expect(raw).not.toContain(ACCOUNT);
  });

  it("refuses a token that is not a bearer token before any Browser Run call", async () => {
    const t = createBrowserTransport(ctx(), OPTS());
    const r = await t.send(`${BASE}/cdp/Page.enable`, { ...init({}), headers: { "x-browser-account-id": ACCOUNT } }, meta("cdp.Page.enable"));
    expect(r.status).toBe(502);
    expect(await json(r)).toEqual({ error: { code: "BROWSER_START_FAILED", message: BROWSER_TEXTS.BROWSER_START_FAILED } });
    const r2 = await t.send(`${BASE}/cdp/Page.enable`, init({}, { Authorization: "Bearer has space" }), meta("cdp.Page.enable"));
    expect(r2.status).toBe(502);
    expect(up.calls).toHaveLength(0);
  });

  it("BROWSER_ACCOUNT_ID differing from the account header refuses with CF_PROPS_INVALID and opens nothing", async () => {
    const other = "fedcba9876543210fedcba9876543210";
    const t = createBrowserTransport(ctx({ env: { BROWSER_ACCOUNT_ID: other } }), OPTS());
    for (const [url, op] of [
      [`${BASE}/cdp/Page.enable`, "cdp.Page.enable"],
      [`${BASE}/browser/status`, "browser.status"],
      [`${BASE}/events/poll`, "events.poll"],
      [`${BASE}/credentials/${HOST}`, "credentials.lookup"],
    ] as const) {
      const r = await t.send(url, init({}), meta(op));
      expect(r.status).toBe(403);
      expect(await json(r)).toEqual({ error: { code: "CF_PROPS_INVALID", message: CF_TEXTS.CF_PROPS_INVALID } });
    }
    expect(up.calls).toHaveLength(0);
  });

  it("a matching or empty BROWSER_ACCOUNT_ID changes nothing", async () => {
    for (const pin of [ACCOUNT, ""]) {
      const t = createBrowserTransport(ctx({ env: { BROWSER_ACCOUNT_ID: pin } }), OPTS());
      expect((await t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"))).status).toBe(200);
    }
  });

  it("a non-101 start answers BROWSER_START_FAILED with the status only", async () => {
    up.status = 403;
    const t = createBrowserTransport(ctx(), OPTS());
    const r = await t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    expect(await json(r)).toEqual({
      error: { code: "BROWSER_START_FAILED", message: `${BROWSER_TEXTS.BROWSER_START_FAILED} (status 403)` },
    });
  });

  it("concurrent first commands share one connection", async () => {
    const t = createBrowserTransport(ctx(), OPTS());
    await Promise.all([
      t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable")),
      t.send(`${BASE}/cdp/Network.enable`, init({}), meta("cdp.Network.enable")),
    ]);
    expect(up.calls).toHaveLength(1);
  });

  it("an aborted meta.signal rejects the send with a fixed text (H-D1)", async () => {
    const t = createBrowserTransport(ctx(), OPTS());
    const ac = new AbortController();
    ac.abort(new Error("dummy reason"));
    for (const [url, op] of [
      [`${BASE}/cdp/Page.enable`, "cdp.Page.enable"],
      [`${BASE}/browser/status`, "browser.status"],
      [`${BASE}/credentials/${HOST}`, "credentials.lookup"],
    ] as const) {
      await expect(t.send(url, init({}), meta(op, { signal: ac.signal }))).rejects.toThrow(BROWSER_TEXTS.CDP_FAILED);
    }
  });

  it("a different Chrome major refuses releases, keeps plain CDP, audits level major with no Chrome text (fix 7a)", async () => {
    up.responder = (f) => (f.method === "Browser.getVersion" ? { result: { product: "Chrome/153.0.1.2", protocolVersion: "1.3" } } : undefined);
    const { session, stub } = releaseSetup();
    expect((await session.transport.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"))).status).toBe(200);
    const r = await release(session);
    expect(r.status).toBe(502);
    expect((await json(r)).error).toMatchObject({ code: "INTERCEPT_UNAVAILABLE" });
    expect(stub.callsOf("release")).toEqual([]);
    expect(audits.filter((a) => a.event === "browser-version-mismatch")).toEqual([
      { event: "browser-version-mismatch", level: "major", decision: "deny" },
    ]);
    expect(JSON.stringify(audits)).not.toContain("153");
  });

  it("the same major, another build: releases proceed, audits level minor (fix 7b)", async () => {
    up.responder = (f) => (f.method === "Browser.getVersion" ? { result: { product: "HeadlessChrome/152.0.9999.1" } } : undefined);
    const { session } = releaseSetup();
    expect((await release(session)).status).toBe(200);
    expect(audits.filter((a) => a.event === "browser-version-mismatch")).toEqual([
      { event: "browser-version-mismatch", level: "minor", decision: "allow" },
    ]);
  });

  it.each([
    ["rejected", { error: { code: -32000, message: "x" } }],
    ["no product", { result: { protocolVersion: "1.3" } }],
    ["unparseable product", { result: { product: "Firefox/152.0" } }],
  ])("getVersion %s is treated as a major mismatch (fix 7c)", async (_n, answer) => {
    let n = 0;
    up.responder = (f) => (f.method === "Browser.getVersion" && n++ === 0 ? (answer as never) : undefined);
    const { session } = releaseSetup();
    const r = await release(session);
    expect((await json(r)).error).toMatchObject({ code: "INTERCEPT_UNAVAILABLE" });
    expect(audits).toContainEqual({ event: "browser-version-mismatch", level: "major", decision: "deny" });
  });

  it("no audit when the version matches the pin", async () => {
    up.responder = (f) =>
      f.method === "Browser.getVersion" ? { result: { product: "HeadlessChrome/152.0.7977.64", protocolVersion: "1.3" } } : undefined;
    const t = createBrowserTransport(ctx(), OPTS());
    await t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    await flush(10);
    expect(audits).not.toContainEqual(expect.objectContaining({ event: "browser-version-mismatch" }));
  });
});

describe("events through the transport (M-adj H1)", () => {
  it.each([undefined, "S7"])("Fetch.requestPaused (sessionId %j) reaches the injector and never the poll", async (sid) => {
    const { session } = releaseSetup();
    await release(session);
    const ws = up.sockets[0]!;
    ws.deliver({
      method: "Fetch.requestPaused",
      params: { requestId: "r1", request: { url: `https://${HOST}/x`, method: "GET", headers: { Accept: "*/*" } }, resourceType: "Document" },
      ...(sid !== undefined ? { sessionId: sid } : {}),
    });
    await flush(20);
    const cont = ws.frames.find((f) => f.method === "Fetch.continueRequest");
    expect(cont).toBeDefined();
    expect(cont!.sessionId).toBe(sid);
    expect(JSON.stringify(cont!.params)).toContain(HEADER_VALUE);
    const r = await json(await session.transport.send(`${BASE}/events/poll`, init({ max: 200 }), meta("events.poll")));
    expect(r).toEqual({ events: [], dropped: 0 });
  });

  it("forwarded events are redacted with the injected header names and scrubbed", async () => {
    const { session } = releaseSetup();
    await release(session);
    up.sockets[0]!.deliver({
      method: "Network.requestWillBeSentExtraInfo",
      params: { requestId: "1", associatedCookies: [], headers: { "X-Api-Key": HEADER_VALUE, "x-other": `a${HEADER_VALUE}` }, connectTiming: { requestTime: 1 } },
      sessionId: "S1",
    });
    const text = await (await session.transport.send(`${BASE}/events/poll`, init({}), meta("events.poll"))).text();
    expect(text).not.toContain(HEADER_VALUE);
    expect(text).toContain("Network.requestWillBeSentExtraInfo");
  });

  it("header-only cookie: the injected Cookie header is merged on the paused request, and is [redacted] in requestWillBeSent, its ExtraInfo (headers and associatedCookies) and results", async () => {
    const { session } = releaseSetup([{ name: "sid", value: COOKIE_VALUE, kind: "cookie" as const }] as never);
    await release(session);
    const ws = up.sockets[0]!;
    ws.deliver({
      method: "Fetch.requestPaused",
      params: { requestId: "r1", request: { url: `https://${HOST}/x`, method: "GET", headers: { Cookie: "theme=dark" } }, resourceType: "Document" },
    });
    await flush(20);
    const cont = ws.frames.find((f) => f.method === "Fetch.continueRequest");
    expect(cont!.params).toEqual({ requestId: "r1", headers: [{ name: "Cookie", value: `sid=${COOKIE_VALUE}; theme=dark` }] });
    expect(ws.methods().some((m) => ["Storage.setCookies", "Network.setCookie", "Network.setCookies"].includes(m))).toBe(false);
    const sent = `sid=${COOKIE_VALUE}; theme=dark`;
    ws.deliver({
      method: "Network.requestWillBeSent",
      params: { requestId: "1", request: { url: `https://${HOST}/x`, method: "GET", headers: { Cookie: sent, Accept: "*/*" } } },
      sessionId: "S1",
    });
    ws.deliver({
      method: "Network.requestWillBeSentExtraInfo",
      params: {
        requestId: "1",
        headers: { cookie: sent, ":authority": HOST },
        associatedCookies: [{ cookie: { name: "sid", value: COOKIE_VALUE, domain: HOST, path: "/" }, blockedReasons: [], exemptionReason: "None" }],
        connectTiming: { requestTime: 1 },
      },
      sessionId: "S1",
    });
    const text = await (await session.transport.send(`${BASE}/events/poll`, init({}), meta("events.poll"))).text();
    expect(text).not.toContain(COOKIE_VALUE);
    expect(text).not.toContain("theme=dark");
    const events = (JSON.parse(text) as { events: Array<{ method: string; params: Record<string, any> }> }).events;
    const rws = events.find((e) => e.method === "Network.requestWillBeSent")!;
    expect(rws.params.request.headers).toEqual({ Cookie: "[redacted]", Accept: "*/*" });
    const extra = events.find((e) => e.method === "Network.requestWillBeSentExtraInfo")!;
    expect(extra.params.headers.cookie).toBe("[redacted]");
    expect(extra.params.associatedCookies[0].cookie.value).toBe("[redacted]");
    // A command result carrying the request's headers (a cached request entry).
    up.responder = (f) =>
      f.method === "CacheStorage.requestEntries"
        ? { result: { cacheDataEntries: [{ requestURL: `https://${HOST}/x`, requestHeaders: [{ name: "Cookie", value: sent }], responseHeaders: [] }], returnCount: 1 } }
        : undefined;
    const res = await session.transport.send(`${BASE}/cdp/CacheStorage.requestEntries`, init({ cacheId: "c" }), meta("cdp.CacheStorage.requestEntries"));
    const resText = await res.text();
    expect(resText).not.toContain(COOKIE_VALUE);
    expect(resText).toContain("[redacted]");
  });

  it("events.poll validates its body", async () => {
    const t = createBrowserTransport(ctx(), OPTS());
    const r = await t.send(`${BASE}/events/poll`, init({ max: 0 }), meta("events.poll"));
    expect(r.status).toBe(400);
    expect(await json(r)).toEqual({ error: { code: "CDP_INVALID_PARAMS", message: BROWSER_TEXTS.CDP_INVALID_PARAMS } });
  });

  it("events.poll with no browser answers an empty list without connecting", async () => {
    const t = createBrowserTransport(ctx(), OPTS());
    const r = await t.send(`${BASE}/events/poll`, init(), meta("events.poll"));
    expect(await json(r)).toEqual({ events: [], dropped: 0 });
    expect(up.calls).toHaveLength(0);
  });

  it("the target guard sees events: a devtools session takes no command", async () => {
    const t = createBrowserTransport(ctx(), OPTS());
    await t.send(`${BASE}/cdp/Target.setDiscoverTargets`, init({ discover: true }), meta("cdp.Target.setDiscoverTargets"));
    up.sockets[0]!.deliver({
      method: "Target.attachedToTarget",
      params: { sessionId: "DT", targetInfo: { targetId: "T", type: "page", url: "devtools://devtools/x" }, waitingForDebugger: false },
    });
    const r = await t.send(`${BASE}/cdp/Runtime.evaluate`, init({ expression: "1", sessionId: "DT" }), meta("cdp.Runtime.evaluate"));
    expect(r.status).toBe(403);
  });
});

describe("status and close (C-adj H-C2)", () => {
  it("browser.status reports connection and credential metadata, never a value", async () => {
    const { session } = releaseSetup();
    const before = await json(await session.transport.send(`${BASE}/browser/status`, init(), meta("browser.status")));
    expect(before).toEqual({ connected: false, credentialHosts: [] });
    await release(session);
    const r = await session.transport.send(`${BASE}/browser/status`, init(), meta("browser.status"));
    const text = await r.clone().text();
    const b = await json(r);
    expect(b.connected).toBe(true);
    expect(b.credentialHosts).toEqual([HOST]);
    // Card D: while a credential is live, the page rule and its sites are shown.
    expect(b.pageSites).toEqual(["example.com"]);
    expect(b.note).toBe(BROWSER_TEXTS.PAGE_OFF_SITE);
    // H-G4: no notAfter → no expiry key (a lease is renewed by checks).
    expect("credentialExpiresAt" in b).toBe(false);
    expect(text).not.toContain(HEADER_VALUE);
    expect(text).not.toContain("Dummy label");
  });

  it("card D: a foreign page paused while a credential is live is refused and audited as PAGE_OFF_SITE; status explains", async () => {
    const { session } = releaseSetup();
    await release(session);
    const ws = up.sockets[0]!;
    ws.deliver({
      method: "Fetch.requestPaused",
      params: { requestId: "nav", request: { url: "https://evil.test/", method: "GET", headers: {} }, resourceType: "Document" },
    });
    await flush(20);
    expect(ws.frames.find((f) => (f.params as { requestId?: string } | undefined)?.requestId === "nav")).toMatchObject({
      method: "Fetch.failRequest",
      params: { requestId: "nav", errorReason: "BlockedByClient" },
    });
    expect(audits).toContainEqual({ event: "injector", code: "PAGE_OFF_SITE", decision: "deny" });
    expect(JSON.stringify(audits)).not.toContain("evil.test");
  });

  it("browser.close shuts down: Browser.close, socket closed, credentials purged, buffer cleared", async () => {
    const { session, gate } = releaseSetup();
    await release(session);
    up.sockets[0]!.deliver({ method: "Page.loadEventFired", params: { timestamp: 1 } });
    const r = await session.transport.send(`${BASE}/browser/close`, init(), meta("browser.close"));
    expect(r.status).toBe(200);
    expect(await json(r)).toEqual({ closed: true });
    expect(up.sockets[0]!.methods()).toContain("Browser.close");
    expect(up.sockets[0]!.closedWith?.code).toBe(1000);
    expect(session.holder.live()).toEqual([]);
    expect(session.buffer.size).toBe(0);
    await Promise.all(waits);
    expect(gate.releaseGrants).toHaveBeenCalledWith(["grant-1"]);
  });

  it("close('session-end') purges, closes and calls releaseGrants() once with no arguments via waitUntil", async () => {
    const { session, gate } = releaseSetup();
    await release(session);
    await session.transport.close("session-end");
    await session.transport.close("session-end");
    expect(session.holder.live()).toEqual([]);
    expect(up.sockets[0]!.methods()).toContain("Browser.close");
    expect(waits.length).toBeGreaterThan(0);
    await Promise.all(waits);
    expect(gate.releaseGrants).toHaveBeenCalledTimes(1);
    expect(gate.releaseGrants.mock.calls[0]).toEqual([]);
    expect(audits).not.toContainEqual(expect.objectContaining({ event: "grants-release-failed" }));
  });

  it("session end: releaseGrants() resolving false is audited with fixed keys only", async () => {
    const { session } = releaseSetup(undefined, fakeGate({ release: false }));
    await release(session);
    await session.transport.close("session-end");
    await Promise.all(waits);
    const line = audits.find((a) => a.event === "grants-release-failed");
    expect(line).toEqual({ event: "grants-release-failed", decision: "deny" });
    expect(JSON.stringify(audits)).not.toContain("grant-1");
    expect(JSON.stringify(audits)).not.toContain(HEADER_VALUE);
  });

  it("session end with no gate closes cleanly and calls nothing", async () => {
    const t = createBrowserTransport(ctx(), OPTS());
    await t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    await t.close("session-end");
    expect(up.sockets[0]!.closedWith?.code).toBe(1000);
    const r = await t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    expect(r.status).toBe(502);
    expect((await json(r)).error).toMatchObject({ code: "BROWSER_LOST" });
    expect(up.calls).toHaveLength(1);
  });

  it("scrubValues and beginRun delegate to the holder (H-C1)", async () => {
    const { session } = releaseSetup();
    const run = session.transport.beginRun();
    await release(session);
    expect(session.transport.scrubValues()).toEqual([HEADER_VALUE]);
    expect(run.scrubValues()).toEqual([HEADER_VALUE]);
    await session.transport.send(`${BASE}/browser/close`, init(), meta("browser.close"));
    expect(session.transport.scrubValues()).toEqual([HEADER_VALUE]);
    expect(run.scrubValues()).toEqual([HEADER_VALUE]);
    run.end();
    expect(session.transport.scrubValues()).toEqual([]);
  });
});

describe("purge closes the browser and nothing survives a connection change (F4, M-adj H2)", () => {
  it("a socket loss purges every grant; the next browser is fresh and nothing is replayed", async () => {
    const { session } = releaseSetup([
      { name: "sid", value: COOKIE_VALUE, kind: "cookie" as const },
    ] as never);
    await release(session);
    expect(session.holder.live()).toHaveLength(1);
    up.sockets[0]!.drop();
    await flush(10);
    expect(session.holder.live()).toEqual([]);
    const status = await json(await session.transport.send(`${BASE}/browser/status`, init(), meta("browser.status")));
    expect(status).toMatchObject({ connected: false, credentialHosts: [] });
    await session.transport.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    expect(up.calls).toHaveLength(2);
    const fresh = up.sockets[1]!;
    // The fresh browser is armed afresh (H-G1); nothing of the old grant is replayed.
    expect(fresh.methods().slice(0, 1)).toEqual(["Fetch.enable"]);
    expect(fresh.methods()).not.toContain("Storage.setCookies");
    expect(fresh.raw.join("\n")).not.toContain(COOKIE_VALUE);
    // A paused request on the fresh browser gets nothing injected.
    fresh.deliver({ method: "Fetch.requestPaused", params: { requestId: "r", request: { url: `https://${HOST}/`, method: "GET", headers: {} }, resourceType: "Document" } });
    await flush(20);
    expect(fresh.frames.find((f) => f.method === "Fetch.continueRequest")?.params).toEqual({ requestId: "r" });
  });

  it("the idle close purges every grant", async () => {
    vi.useFakeTimers();
    const { session } = releaseSetup();
    await release(session);
    await vi.advanceTimersByTimeAsync(240_000 + 2_000);
    expect(up.sockets[0]!.closedWith?.code).toBe(1000);
    expect(session.holder.live()).toEqual([]);
  });

  it("a revoked grant purges, closes the whole browser and revokes the purged ids", async () => {
    vi.useFakeTimers();
    const gate = fakeGate({ valid: false });
    const { session } = releaseSetup(undefined, gate);
    await release(session);
    await vi.advanceTimersByTimeAsync(15_000);
    await flush(20);
    expect(session.holder.live()).toEqual([]);
    expect(up.sockets[0]!.methods()).toContain("Browser.close");
    await Promise.all(waits);
    expect(gate.releaseGrants).toHaveBeenCalledWith(["grant-1"]);
  });

  it("releaseGrants(ids) resolving false falls back to releaseGrants() and is audited", async () => {
    const gate = fakeGate({ release: (ids) => ids === undefined });
    const { session } = releaseSetup(undefined, gate);
    await release(session);
    await session.transport.send(`${BASE}/browser/close`, init(), meta("browser.close"));
    await Promise.all(waits);
    expect(gate.releaseGrants.mock.calls).toEqual([[["grant-1"]], []]);
    expect(audits).toContainEqual({ event: "grants-release-failed", scope: "grants", decision: "deny" });
    expect(audits).not.toContainEqual(expect.objectContaining({ scope: "session" }));
  });

  it("closing with no grant held revokes nothing", async () => {
    const gate = fakeGate();
    const t = createBrowserTransport(ctx({ gate: gate.gate }), OPTS());
    await t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    await t.send(`${BASE}/browser/close`, init(), meta("browser.close"));
    await Promise.all(waits);
    expect(gate.releaseGrants).not.toHaveBeenCalled();
  });

  it("a connection that finishes opening after a shutdown is closed and not used", async () => {
    let releaseFetch!: () => void;
    const gateOpen = new Promise<void>((r) => (releaseFetch = r));
    const slow = { ...OPTS(), fetch: async (u: string, i: RequestInit) => (await gateOpen, up.fetch(u, i)) };
    const t = createBrowserTransport(ctx(), slow);
    const p = t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    await flush();
    await t.send(`${BASE}/browser/close`, init(), meta("browser.close"));
    releaseFetch();
    const r = await p;
    expect(r.status).toBe(502);
    expect((await json(r)).error).toMatchObject({ code: "BROWSER_LOST" });
    await flush(10);
    expect(up.sockets[0]!.closedWith?.code).toBe(1000);
  });
});

describe("purge cuts the old browser off synchronously (I-adj H-I1, H-I3)", () => {
  it("before the browser close settles, a send gets BROWSER_LOST and the old browser's events never reach a poll", async () => {
    vi.useFakeTimers();
    const gate = fakeGate({ valid: false });
    const { session } = releaseSetup(undefined, gate);
    await release(session);
    const old = up.sockets[0]!;
    old.deliver({ method: "Page.loadEventFired", params: { timestamp: 1 } });
    // The browser never answers Browser.close, so the close stays pending for 2 s.
    up.responder = (f) => (f.method === "Browser.close" ? "hang" : undefined);
    await vi.advanceTimersByTimeAsync(15_000);
    expect(session.holder.live()).toEqual([]);
    expect(old.closedWith).toBeUndefined();
    old.deliver({ method: "Page.frameNavigated", params: { frame: { url: `https://${HOST}/?t=${HEADER_VALUE}` } } });
    const run = session.transport.beginRun();
    expect(run.scrubValues()).toEqual([]);
    const r = await session.transport.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    expect(r.status).toBe(502);
    expect((await json(r)).error).toMatchObject({ code: "BROWSER_LOST" });
    const polled = await json(await session.transport.send(`${BASE}/events/poll`, init({ max: 200 }), meta("events.poll")));
    expect(polled).toEqual({ events: [], dropped: 0 });
    expect(up.calls).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(2_000);
    expect(old.closedWith?.code).toBe(1000);
    // Once the old browser is gone, a new one may open.
    up.responder = () => undefined;
    expect((await session.transport.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"))).status).toBe(200);
    expect(up.calls).toHaveLength(2);
    run.end();
  });

  it("every audit line the transport writes carries an explicit decision", async () => {
    const gate = fakeGate({ release: false });
    const { session } = releaseSetup(undefined, gate);
    up.responder = (f) => (f.method === "Fetch.continueRequest" ? { error: { code: -32000, message: "x" } } : undefined);
    await release(session);
    up.sockets[0]!.deliver({
      method: "Fetch.requestPaused",
      params: { requestId: "r", request: { url: `https://${HOST}/`, method: "GET", headers: {} }, resourceType: "Document" },
    });
    await flush(20);
    await session.transport.send(`${BASE}/browser/close`, init(), meta("browser.close"));
    await session.transport.close("session-end");
    await Promise.all(waits);
    const mine = audits.filter((a) => a.event !== "credentials-release");
    expect(mine.length).toBeGreaterThan(2);
    for (const a of mine) expect(["allow", "deny"]).toContain(a.decision);
    expect(JSON.stringify(audits)).not.toContain(HEADER_VALUE);
  });
});

describe("browser.status expiry (G-adj H-G4)", () => {
  it("reports the earliest notAfter as ISO when a grant has one", async () => {
    const notAfter = Date.now() + 3_600_000;
    const { session } = releaseSetup(undefined, fakeGate(), notAfter);
    await release(session);
    const b = await json(await session.transport.send(`${BASE}/browser/status`, init(), meta("browser.status")));
    expect(b.credentialExpiresAt).toBe(new Date(notAfter).toISOString());
  });
});

describe("arming at connection setup (G-adj H-G1)", () => {
  it("the first frames arm interception, and a sandbox command sent during connect follows them", async () => {
    up.responder = (f) => {
      if (f.method === "Target.createTarget") return { result: { targetId: "FRESH" } };
      if (f.method === "Target.getTargets") {
        const second = up.sockets[0]!.frames.filter((x) => x.method === "Target.getTargets").length > 1;
        return {
          result: {
            targetInfos: second
              ? [{ targetId: "FRESH", type: "page", url: "about:blank" }]
              : [
                  { targetId: "OLD", type: "page", url: "https://pre.example/" },
                  { targetId: "W", type: "service_worker", url: "https://pre.example/sw.js" },
                  { targetId: "FRESH", type: "page", url: "about:blank" },
                ],
          },
        };
      }
      return undefined;
    };
    const t = createBrowserTransport(ctx(), OPTS());
    const r = await t.send(`${BASE}/cdp/Runtime.evaluate`, init({ expression: "1" }), meta("cdp.Runtime.evaluate"));
    expect(r.status).toBe(200);
    const frames = up.sockets[0]!.frames;
    expect(frames.map((f) => [f.method, f.params?.targetId ?? f.params?.url])).toEqual([
      ["Fetch.enable", undefined],
      ["Target.createTarget", "about:blank"],
      ["Target.getTargets", undefined],
      ["Target.closeTarget", "OLD"],
      ["Target.closeTarget", "W"],
      ["Target.getTargets", undefined],
      ["Browser.getVersion", undefined],
      ["Runtime.evaluate", undefined],
    ]);
  });

  it("a failed arming leaves the browser usable without credentials: releases answer INTERCEPT_UNAVAILABLE", async () => {
    const { session, stub } = releaseSetup();
    up.responder = (f) => (f.method === "Target.createTarget" ? { result: {} } : undefined);
    expect((await session.transport.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"))).status).toBe(200);
    const r = await release(session);
    expect(r.status).toBe(502);
    expect((await json(r)).error).toMatchObject({ code: "INTERCEPT_UNAVAILABLE" });
    expect(stub.callsOf("release")).toEqual([]);
    expect(session.holder.live()).toEqual([]);
  });

  it("an armed connection lets a release through", async () => {
    const { session } = releaseSetup();
    expect((await release(session)).status).toBe(200);
  });
});

// ---------------------------------------------------------------------------
// H-adj fix round 1
// ---------------------------------------------------------------------------

const SID1 = sessionIdOf(1);
const paused = (ws: FakeWebSocket, id: string, method = "GET") =>
  ws.deliver({
    method: "Fetch.requestPaused",
    params: { requestId: id, request: { url: `https://${HOST}/`, method, headers: {} }, resourceType: "Document" },
  });
const statusOf = async (s: ReturnType<typeof createBrowserSession>) =>
  json(await s.transport.send(`${BASE}/browser/status`, init(), meta("browser.status")));

describe("idle-close race (fix 1, sec-h P1)", () => {
  it("the idle close purges at once; no command reaches a new browser until the old one is gone, and nothing is injected there", async () => {
    vi.useFakeTimers();
    const { session } = releaseSetup();
    await release(session);
    const ws0 = up.sockets[0]!;
    // Page traffic is not sandbox activity (fix 2).
    for (let i = 0; i < 10; i++) paused(ws0, `p${i}`);
    up.responder = (f) => (f.method === "Browser.close" ? "hang" : undefined);
    await vi.advanceTimersByTimeAsync(240_000);
    expect(session.holder.live()).toEqual([]);
    expect(await statusOf(session)).toEqual({ connected: false, credentialHosts: [] });
    const r = await session.transport.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    expect(r.status).toBe(502);
    expect((await json(r)).error).toMatchObject({ code: "BROWSER_LOST" });
    expect(up.calls).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(2_000);
    up.responder = () => undefined;
    expect((await session.transport.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"))).status).toBe(200);
    expect(up.calls).toHaveLength(2);
    const ws1 = up.sockets[1]!;
    paused(ws1, "n1");
    await vi.advanceTimersByTimeAsync(10);
    const c = ws1.frames.find((f) => (f.params as { requestId?: string } | undefined)?.requestId === "n1");
    expect(c?.method).toBe("Fetch.continueRequest");
    expect(JSON.stringify(c?.params)).not.toContain(HEADER_VALUE);
  });
});

describe("idle is sandbox activity; max age (fix 2)", () => {
  it("(a) paused requests every 60 s with no sandbox call: closed at 240 s, holder empty, no value audited", async () => {
    vi.useFakeTimers();
    const { session } = releaseSetup();
    await release(session);
    const ws0 = up.sockets[0]!;
    for (let t = 1; t <= 4; t++) {
      await vi.advanceTimersByTimeAsync(60_000);
      paused(ws0, `q${t}`);
    }
    await vi.advanceTimersByTimeAsync(2_100);
    expect(ws0.methods()).toContain("Browser.close");
    expect(session.holder.live()).toEqual([]);
    expect(JSON.stringify(audits)).not.toContain(HEADER_VALUE);
  });

  it("(b) an events.poll every 60 s for 10 minutes keeps the browser open", async () => {
    vi.useFakeTimers();
    const t = createBrowserTransport(ctx(), OPTS());
    await t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    for (let i = 0; i < 10; i++) {
      await vi.advanceTimersByTimeAsync(60_000);
      await t.send(`${BASE}/events/poll`, init({}), meta("events.poll"));
    }
    expect(up.sockets[0]!.methods()).not.toContain("Browser.close");
  });

  it("(c) a CDP command every 60 s keeps it open until 60 minutes, then it closes with a purge; the next command opens a second browser", async () => {
    vi.useFakeTimers();
    const { session } = releaseSetup();
    await release(session);
    for (let i = 0; i < 59; i++) {
      await vi.advanceTimersByTimeAsync(60_000);
      expect((await session.transport.send(`${BASE}/cdp/Runtime.evaluate`, init({ expression: "1" }), meta("cdp.Runtime.evaluate"))).status).toBe(200);
    }
    expect(up.sockets[0]!.methods()).not.toContain("Browser.close");
    expect(session.holder.live()).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(up.sockets[0]!.methods()).toContain("Browser.close");
    expect(session.holder.live()).toEqual([]);
    await vi.advanceTimersByTimeAsync(2_100);
    expect((await session.transport.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"))).status).toBe(200);
    expect(up.calls).toHaveLength(2);
  });

  it("status, close and lookup do not count as activity", async () => {
    vi.useFakeTimers();
    const t = createBrowserTransport(ctx(), OPTS());
    await t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    for (let i = 0; i < 4; i++) {
      await vi.advanceTimersByTimeAsync(60_000);
      await t.send(`${BASE}/browser/status`, init(), meta("browser.status"));
      await t.send(`${BASE}/credentials/${HOST}`, init(), meta("credentials.lookup"));
    }
    expect(up.sockets[0]!.methods()).toContain("Browser.close");
  });
});

describe("session delete on every end (fix 3)", () => {
  async function opened() {
    const r = releaseSetup([{ name: "sid", value: COOKIE_VALUE, kind: "cookie" as const }] as never);
    await release(r.session);
    return r;
  }
  const settle = async () => {
    await flush(20);
    await Promise.all(waits);
  };

  it("(a) a socket drop deletes the session once through waitUntil, with the bearer, and no Browser.close", async () => {
    const { session } = await opened();
    up.sockets[0]!.drop();
    await settle();
    expect(up.deletes).toHaveLength(1);
    expect(up.deletes[0]!.url.endsWith(`/devtools/browser/${SID1}`)).toBe(true);
    expect(new Headers(up.deletes[0]!.init.headers).get("authorization")).toBe(`Bearer ${TOKEN}`);
    expect(up.sockets[0]!.methods()).not.toContain("Browser.close");
    expect(session.holder.live()).toEqual([]);
  });

  it.each(["idle", "browser.close", "revoked", "max-age", "session-end"] as const)("(b) %s: exactly one DELETE, after the Browser.close frame", async (how) => {
    vi.useFakeTimers();
    const gate = fakeGate({ valid: how !== "revoked" });
    const { session } = releaseSetup(undefined, gate);
    await release(session);
    if (how === "idle") await vi.advanceTimersByTimeAsync(240_000);
    else if (how === "browser.close") await session.transport.send(`${BASE}/browser/close`, init(), meta("browser.close"));
    else if (how === "revoked") await vi.advanceTimersByTimeAsync(15_000);
    else if (how === "max-age") {
      for (let i = 0; i < 60; i++) {
        await vi.advanceTimersByTimeAsync(60_000);
        if (i < 59) await session.transport.send(`${BASE}/events/poll`, init({}), meta("events.poll"));
      }
    } else await session.transport.close("session-end");
    await vi.advanceTimersByTimeAsync(5_000);
    await Promise.all(waits);
    expect(up.sockets[0]!.methods()).toContain("Browser.close");
    expect(up.deletes).toHaveLength(1);
  });

  it("(c) a DELETE failing twice audits one browser-orphaned deny line", async () => {
    vi.useFakeTimers();
    up.deleteStatuses = [500, 500];
    const t = createBrowserTransport(ctx(), OPTS());
    await t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    await t.send(`${BASE}/browser/close`, init(), meta("browser.close"));
    await vi.advanceTimersByTimeAsync(5_000);
    await Promise.all(waits);
    expect(audits.filter((a) => a.event === "browser-orphaned")).toEqual([{ event: "browser-orphaned", decision: "deny" }]);
  });

  it("(d) the session id never appears in an answer, error, audit line, CDP frame or polled event", async () => {
    const { session } = await opened();
    const texts: string[] = [];
    const ws0 = up.sockets[0]!;
    ws0.deliver({ method: "Page.loadEventFired", params: { timestamp: 1 } });
    for (const [url, op, body] of [
      [`${BASE}/cdp/Page.enable`, "cdp.Page.enable", {}],
      [`${BASE}/cdp/Fetch.enable`, "cdp.Fetch.enable", {}],
      [`${BASE}/events/poll`, "events.poll", {}],
      [`${BASE}/browser/status`, "browser.status", undefined],
      [`${BASE}/browser/close`, "browser.close", undefined],
      [`${BASE}/cdp/Page.enable`, "cdp.Page.enable", {}],
    ] as const) {
      texts.push(await (await session.transport.send(url, init(body), meta(op))).text());
    }
    await session.transport.close("session-end");
    await Promise.all(waits);
    const all = [...texts, JSON.stringify(audits), ...up.sockets.flatMap((w) => w.raw)].join("\n");
    for (const id of up.sessionIds) expect(all).not.toContain(id);
  });

  it("(g) a connection dropped by the generation check also deletes its session", async () => {
    let releaseFetch!: () => void;
    up.upgradeGate = new Promise<void>((r) => (releaseFetch = r));
    const t = createBrowserTransport(ctx(), OPTS());
    const p = t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    await flush(20);
    await t.send(`${BASE}/browser/close`, init(), meta("browser.close"));
    releaseFetch();
    expect((await p).status).toBe(502);
    await flush(20);
    await Promise.all(waits);
    expect(up.deletes).toHaveLength(1);
  });

  it("(h) the next browser acquires a new session and never connects to the old id", async () => {
    const { session } = await opened();
    up.sockets[0]!.drop();
    await settle();
    await session.transport.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    expect(up.acquires).toHaveLength(2);
    expect(up.calls.map((c) => c.url.split("/").pop())).toEqual([sessionIdOf(1), sessionIdOf(2)]);
  });
});

describe("heartbeat through the transport (fix 4)", () => {
  it("a heartbeat timeout ends the browser as lost, purges and deletes the session", async () => {
    vi.useFakeTimers();
    const { session } = releaseSetup();
    await release(session);
    up.responder = (f) => (f.method === "Browser.getVersion" ? "hang" : undefined);
    await vi.advanceTimersByTimeAsync(20_000);
    expect(session.holder.live()).toEqual([]);
    await Promise.all(waits);
    expect(up.deletes).toHaveLength(1);
  });
});

describe("inbound cap and in-flight limit (fix 6)", () => {
  it("(a) a 17 MiB answer: the command answers 502 RESULT_TOO_LARGE", async () => {
    const t = createBrowserTransport(ctx(), OPTS());
    await t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    up.responder = (f) => (f.method === "Page.captureScreenshot" ? "hang" : undefined);
    const p = t.send(`${BASE}/cdp/Page.captureScreenshot`, init({}), meta("cdp.Page.captureScreenshot"));
    await flush(20);
    const id = up.sockets[0]!.frames.at(-1)!.id;
    up.sockets[0]!.deliver(`{"id":${id},"result":{"data":"${"A".repeat(17 * 1024 * 1024)}"`);
    const r = await p;
    expect(r.status).toBe(502);
    expect((await json(r)).error).toMatchObject({ code: "RESULT_TOO_LARGE" });
  });

  it("(b) a 17 MiB event frame is counted as dropped in events.poll", async () => {
    const t = createBrowserTransport(ctx(), OPTS());
    await t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    up.sockets[0]!.deliver(`{"method":"Runtime.consoleAPICalled","params":{"x":"${"b".repeat(17 * 1024 * 1024)}"}}`);
    expect(await json(await t.send(`${BASE}/events/poll`, init({}), meta("events.poll")))).toEqual({ events: [], dropped: 1 });
  });

  it("(c, d) at most 4 sandbox commands in flight; an aborted fifth rejects CDP_FAILED and the queue proceeds", async () => {
    const t = createBrowserTransport(ctx(), OPTS());
    await t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    up.responder = (f) => (f.method === "Runtime.evaluate" ? "hang" : undefined);
    const ws = up.sockets[0]!;
    const evals = () => ws.frames.filter((f) => f.method === "Runtime.evaluate");
    const ps = [0, 1, 2, 3].map((i) => t.send(`${BASE}/cdp/Runtime.evaluate`, init({ expression: `${i}` }), meta("cdp.Runtime.evaluate")));
    const ac = new AbortController();
    const fifth = t.send(`${BASE}/cdp/Runtime.evaluate`, init({ expression: "4" }), meta("cdp.Runtime.evaluate", { signal: ac.signal })).catch((e) => e);
    const sixth = t.send(`${BASE}/cdp/Runtime.evaluate`, init({ expression: "5" }), meta("cdp.Runtime.evaluate"));
    await flush(20);
    expect(evals()).toHaveLength(4);
    ac.abort();
    const e = await fifth;
    expect(e).toBeInstanceOf(BrowserError);
    expect((e as Error).message).toBe(BROWSER_TEXTS.CDP_FAILED);
    await flush(20);
    expect(evals()).toHaveLength(4);
    ws.deliver({ id: evals()[0]!.id, result: { result: { type: "number", value: 0 } } });
    expect((await ps[0]!).status).toBe(200);
    await flush(20);
    expect(evals().map((f) => f.params?.expression)).toEqual(["0", "1", "2", "3", "5"]);
    for (const f of evals().slice(1)) ws.deliver({ id: f.id, result: {} });
    await Promise.all([...ps.slice(1), sixth]);
  });
});

describe("generation-gated handlers (fix 10)", () => {
  it("events from a connection superseded during arming reach neither the buffer nor its injector", async () => {
    let releaseArm!: () => void;
    const armGate = new Promise<void>((r) => (releaseArm = r));
    up.responder = (f) => (f.method === "Fetch.enable" ? "hang" : undefined);
    const { session } = releaseSetup();
    const p = session.transport.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    await flush(20);
    const ws0 = up.sockets[0]!;
    await session.transport.send(`${BASE}/browser/close`, init(), meta("browser.close"));
    ws0.deliver({ method: "Page.loadEventFired", params: { timestamp: 1 } });
    paused(ws0, "orphan");
    await flush(20);
    expect(session.buffer.size).toBe(0);
    expect(ws0.frames.find((f) => (f.params as { requestId?: string } | undefined)?.requestId === "orphan")).toBeUndefined();
    releaseArm();
    void armGate;
    void p.catch(() => {});
  });
});

describe("guard cleared between browsers (fix 11)", () => {
  it("a target session id flagged on browser 1 does not block the same id on browser 2", async () => {
    const t = createBrowserTransport(ctx(), OPTS());
    await t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    up.sockets[0]!.deliver({
      method: "Target.attachedToTarget",
      params: { sessionId: "S1", targetInfo: { targetId: "T1", type: "devtools", url: "devtools://x" }, waitingForDebugger: false },
    });
    expect((await t.send(`${BASE}/cdp/Runtime.evaluate`, init({ expression: "1", sessionId: "S1" }), meta("cdp.Runtime.evaluate"))).status).toBe(403);
    await t.send(`${BASE}/browser/close`, init(), meta("browser.close"));
    await t.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    up.sockets[1]!.deliver({
      method: "Target.attachedToTarget",
      params: { sessionId: "S1", targetInfo: { targetId: "T9", type: "page", url: "https://a.example/" }, waitingForDebugger: false },
    });
    expect((await t.send(`${BASE}/cdp/Runtime.evaluate`, init({ expression: "1", sessionId: "S1" }), meta("cdp.Runtime.evaluate"))).status).toBe(200);
  });
});

describe("audit wrapper for the credential service (fix 12)", () => {
  it("a throwing ctx.audit does not change a credential answer", async () => {
    const stub = createStubConsumerApi({ entries: [] }).allowGrant("grant-1");
    const c = ctx({ env: { VAULT: stub, APPROVALS: {} }, gate: fakeGate().gate });
    c.audit = () => {
      throw new Error("audit sink down");
    };
    const t = createBrowserTransport(c, OPTS());
    const r = await t.send(`${BASE}/credentials/${HOST}/release`, init({ ref: "entry-1" }), meta("credentials.release", { grantId: "grant-1" }));
    expect(r.status).toBeGreaterThanOrEqual(400);
    expect((await json(r)).error).toBeDefined();
  });
});

describe("single-grant revoke wired to the credential flow (CR #3/#4)", () => {
  function heldVault() {
    const stub = createStubConsumerApi({
      entries: [ENTRY],
      secrets: { "entry-1": { fields: [{ name: "X-Api-Key", value: HEADER_VALUE, kind: "header" as const }], leaseSeconds: 15 } },
    }).allowGrant("grant-1");
    let open!: () => void;
    const gateOpen = new Promise<void>((r) => (open = r));
    let started = false;
    const vault = new Proxy(stub, {
      get(target, prop, recv) {
        if (prop === "release") {
          return async (a: Parameters<StubConsumerApi["release"]>[0]) => {
            started = true;
            await gateOpen;
            return target.release(a);
          };
        }
        const v = Reflect.get(target, prop, recv) as unknown;
        return typeof v === "function" ? (v as (...x: unknown[]) => unknown).bind(target) : v;
      },
    });
    return { vault, open, started: () => started };
  }

  it("a release outlived by its connection answers BROWSER_LOST, keeps the second browser, and revokes [grantId]", async () => {
    const gate = fakeGate();
    const h = heldVault();
    const session = createBrowserSession(ctx({ env: { VAULT: h.vault, APPROVALS: {} }, gate: gate.gate }), OPTS());
    const p = release(session);
    for (let i = 0; i < 50 && !h.started(); i++) await flush(5);
    expect(h.started()).toBe(true);
    up.sockets[0]!.drop();
    await flush(20);
    expect((await session.transport.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"))).status).toBe(200);
    expect(up.sockets).toHaveLength(2);
    h.open();
    const r = await p;
    expect(r.status).toBe(502);
    expect((await json(r)).error).toMatchObject({ code: "BROWSER_LOST" });
    const nav = await session.transport.send(
      `${BASE}/cdp/Page.navigate`,
      init({ url: "https://example.com/" }),
      meta("cdp.Page.navigate"),
    );
    expect(nav.status).toBe(200);
    expect(up.sockets[1]!.methods()).not.toContain("Browser.close");
    expect(up.sockets[1]!.closedWith).toBeUndefined();
    await Promise.all(waits);
    expect(gate.releaseGrants.mock.calls).toEqual([[["grant-1"]]]);
  });

  it("a release refused with INTERCEPT_UNAVAILABLE (version mismatch) revokes [grantId] via waitUntil", async () => {
    up.responder = (f) => (f.method === "Browser.getVersion" ? { result: { product: "Chrome/153.0.1.2" } } : undefined);
    const { session, gate } = releaseSetup();
    const r = await release(session);
    expect((await json(r)).error).toMatchObject({ code: "INTERCEPT_UNAVAILABLE" });
    expect(waits.length).toBeGreaterThan(0);
    await Promise.all(waits);
    expect(gate.releaseGrants.mock.calls).toEqual([[["grant-1"]]]);
  });

  it("a throwing ctx.waitUntil does not change the refusal", async () => {
    up.responder = (f) => (f.method === "Browser.getVersion" ? { result: { product: "Chrome/153.0.1.2" } } : undefined);
    const gate = fakeGate();
    const stub = createStubConsumerApi({ entries: [ENTRY] }).allowGrant("grant-1");
    const c = ctx({ env: { VAULT: stub, APPROVALS: {} }, gate: gate.gate });
    c.waitUntil = () => {
      throw new Error("no waitUntil");
    };
    const t = createBrowserTransport(c, OPTS());
    const r = await t.send(`${BASE}/credentials/${HOST}/release`, init({ ref: "entry-1", version: "v1" }), meta("credentials.release", { grantId: "grant-1" }));
    expect(r.status).toBe(502);
    expect((await json(r)).error).toMatchObject({ code: "INTERCEPT_UNAVAILABLE" });
  });
});
