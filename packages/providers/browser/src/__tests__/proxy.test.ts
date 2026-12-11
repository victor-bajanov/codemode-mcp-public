// Card H: the CDP command proxy (plan §2.5, §2.8; E-adj notes for H).
import { describe, expect, it } from "vitest";
import { MAX_RESULT_BYTES, createTargetGuard, proxyCommand, type ProxyDeps } from "../cdp/proxy";
import { FakeCdpChannel, type CdpChannel } from "../cdp/channel";
import { NEVER_ELICITABLE } from "../cdp/policy";
import { REDACTED } from "../cdp/redact";
import { BROWSER_TEXTS, BrowserError } from "../texts";

const SECRET = "dummy-secret-value-0123456789";

function setup(over: Partial<ProxyDeps> = {}) {
  const ch = new FakeCdpChannel();
  let connects = 0;
  const deps: ProxyDeps = {
    channel: async () => {
      connects++;
      return ch;
    },
    sensitiveHeaders: () => new Set<string>(),
    scrubValues: () => [],
    ...over,
  };
  return { ch, deps, connects: () => connects };
}

async function json(r: Response): Promise<Record<string, unknown>> {
  return (await r.json()) as Record<string, unknown>;
}

describe("command framing", () => {
  it("sends params without the routing key, on the named session", async () => {
    const { ch, deps } = setup();
    ch.reply("Page.navigate", { result: { frameId: "F" } });
    const r = await proxyCommand(deps, "Page.navigate", { url: "https://a.example/", sessionId: "S1" });
    expect(r.status).toBe(200);
    expect(await json(r)).toEqual({ result: { frameId: "F" } });
    expect(ch.sends).toEqual([{ method: "Page.navigate", params: { url: "https://a.example/" }, sessionId: "S1" }]);
  });

  it("an absent body is an empty params object on the root session", async () => {
    const { ch, deps } = setup();
    await proxyCommand(deps, "Browser.getVersion", undefined);
    expect(ch.sends).toEqual([{ method: "Browser.getVersion", params: {} }]);
  });

  it("routes the three own-sessionId commands by cdpSessionId and keeps their sessionId param", async () => {
    const { ch, deps } = setup();
    await proxyCommand(deps, "Page.screencastFrameAck", { sessionId: 7, cdpSessionId: "S2" });
    await proxyCommand(deps, "Target.detachFromTarget", { sessionId: "child" });
    expect(ch.sends).toEqual([
      { method: "Page.screencastFrameAck", params: { sessionId: 7 }, sessionId: "S2" },
      { method: "Target.detachFromTarget", params: { sessionId: "child" } },
    ]);
  });

  it.each([
    ["Page.enable", "string body"],
    ["Page.enable", [1]],
    ["Page.enable", { cdpSessionId: "S" }],
    ["Page.enable", { sessionId: "" }],
    ["Page.enable", { sessionId: "x".repeat(65) }],
    ["Page.enable", { sessionId: 5 }],
  ])("refuses %s with body %j before connecting (400, fixed text)", async (method, body) => {
    const { ch, deps, connects } = setup();
    const r = await proxyCommand(deps, method, body);
    expect(r.status).toBe(400);
    expect(await json(r)).toEqual({ error: { code: "CDP_INVALID_PARAMS", message: BROWSER_TEXTS.CDP_INVALID_PARAMS } });
    expect(ch.sends).toEqual([]);
    expect(connects()).toBe(0);
  });
});

describe("transport refusals (whatever the surface review says)", () => {
  const refused: Array<[string, unknown]> = [
    ...[...NEVER_ELICITABLE].map((m): [string, unknown] => [m, {}]),
    ["Cloudflare.getLiveView", {}],
    ["cloudflare.getLiveView", {}],
    ["Tracing.start", {}],
    ["Fetch.enable", { patterns: [{ urlPattern: "*" }] }],
    ["Network.takeResponseBodyForInterceptionAsStream", { interceptionId: "i" }],
    ["Target.createBrowserContext", { proxyServer: "http://evil.example:8080" }],
    ["Target.createBrowserContext", { proxyBypassList: "<-loopback>" }],
    ["Page.navigate", { url: "file:///etc/passwd" }],
    ["Page.navigate", { url: "http://127.0.0.1:9222/json/version" }],
    ["Target.createTarget", { url: "chrome://version" }],
    ["Network.loadNetworkResource", { url: "data:text/plain,x", options: {} }],
    ["Input.dispatchDragEvent", { type: "drop", x: 1, y: 1, data: { items: [], dragOperationsMask: 1, files: ["/etc/passwd"] } }],
    ["NoSuch.method", {}],
    ["Page.Navigate", {}],
  ];
  it.each(refused)("refuses %s (403, fixed text, nothing sent, no connect)", async (method, body) => {
    const { ch, deps, connects } = setup();
    const r = await proxyCommand(deps, method, body);
    expect(r.status).toBe(403);
    expect(await json(r)).toEqual({ error: { code: "CDP_METHOD_NOT_FOUND", message: BROWSER_TEXTS.CDP_METHOD_NOT_FOUND } });
    expect(ch.sends).toEqual([]);
    expect(connects()).toBe(0);
  });

  it("applies the refusal to the split params, not the raw body", async () => {
    const { ch, deps } = setup();
    const r = await proxyCommand(deps, "Page.navigate", { url: "file:///x", sessionId: "S" });
    expect(r.status).toBe(403);
    const ok = await proxyCommand(deps, "Page.navigate", { url: "https://a.example/", sessionId: "S" });
    expect(ok.status).toBe(200);
    expect(ch.sends).toHaveLength(1);
  });

  it("refuses commands on a session attached to a devtools: or chrome: target", async () => {
    const guard = createTargetGuard();
    const { ch, deps } = setup({ guard });
    guard.observe({
      method: "Target.attachedToTarget",
      params: { sessionId: "DT", targetInfo: { targetId: "T1", type: "page", url: "devtools://devtools/bundled/inspector.html" } },
    });
    guard.observe({
      method: "Target.attachedToTarget",
      params: { sessionId: "OK", targetInfo: { targetId: "T2", type: "page", url: "https://a.example/" } },
    });
    expect((await proxyCommand(deps, "Runtime.evaluate", { expression: "1", sessionId: "DT" })).status).toBe(403);
    expect((await proxyCommand(deps, "Runtime.evaluate", { expression: "1", sessionId: "OK" })).status).toBe(200);
    guard.observe({ method: "Target.targetInfoChanged", params: { targetInfo: { targetId: "T2", type: "page", url: "chrome://settings" } } });
    expect((await proxyCommand(deps, "Runtime.evaluate", { expression: "1", sessionId: "OK" })).status).toBe(403);
    expect(ch.sends).toHaveLength(1);
  });

  it("refuses attaching to a known devtools target, and type devtools on any url", async () => {
    const guard = createTargetGuard();
    const { deps } = setup({ guard });
    guard.observe({ method: "Target.targetCreated", params: { targetInfo: { targetId: "T3", type: "devtools", url: "about:blank" } } });
    expect((await proxyCommand(deps, "Target.attachToTarget", { targetId: "T3", flatten: true })).status).toBe(403);
    expect((await proxyCommand(deps, "Target.attachToTarget", { targetId: "T4", flatten: true })).status).toBe(200);
    guard.observe({ method: "Target.attachedToTarget", params: { sessionId: "S3", targetInfo: { targetId: "T3", type: "devtools", url: "" } } });
    expect(guard.isRefused("Page.enable", {}, "S3")).toBe(true);
    guard.clear();
    expect(guard.isRefused("Page.enable", {}, "S3")).toBe(false);
  });
});

describe("results", () => {
  it("redacts the result (cookie readers' values, header maps) for every host", async () => {
    const { ch, deps } = setup({ sensitiveHeaders: () => new Set(["x-api-key"]) });
    ch.reply("Network.getResponseBody", { result: { body: "plain", base64Encoded: false } });
    ch.reply("Network.loadNetworkResource", {
      result: { resource: { success: true, headers: { "Set-Cookie": `a=${SECRET}`, "X-Api-Key": SECRET, Server: "x" } } },
    });
    const r = await json(await proxyCommand(deps, "Network.loadNetworkResource", { url: "https://a.example/", options: { disableCache: true, includeCredentials: false } }));
    const h = ((r.result as { resource: { headers: Record<string, string> } }).resource.headers);
    expect(h["Set-Cookie"]).toBe(REDACTED);
    expect(h["X-Api-Key"]).toBe(REDACTED);
    expect(h.Server).toBe("x");
  });

  it("scrubs a dummy secret out of a getResponseBody base64 result", async () => {
    const { ch, deps } = setup({ scrubValues: () => [SECRET] });
    const body = Buffer.from(`<html>token=${SECRET}</html>`).toString("base64");
    ch.reply("Network.getResponseBody", { result: { body, base64Encoded: true } });
    const r = await proxyCommand(deps, "Network.getResponseBody", { requestId: "1", sessionId: "S" });
    const text = await r.text();
    expect(text).not.toContain(body);
    expect(text).toContain(REDACTED);
  });

  it("refuses a result over 16 MiB of JSON with RESULT_TOO_LARGE", async () => {
    const { ch, deps } = setup();
    ch.reply("Page.captureScreenshot", { result: { data: "A".repeat(MAX_RESULT_BYTES) } });
    const r = await proxyCommand(deps, "Page.captureScreenshot", {});
    expect(r.status).toBe(502);
    expect(await json(r)).toEqual({ error: { code: "RESULT_TOO_LARGE", message: BROWSER_TEXTS.RESULT_TOO_LARGE } });
    expect(MAX_RESULT_BYTES).toBe(16 * 1024 * 1024);
  });

  it("counts bytes, not UTF-16 units, against the cap", async () => {
    const { ch, deps } = setup();
    // 6 MiB characters of 3 UTF-8 bytes each: 18 MiB of JSON.
    ch.reply("Runtime.evaluate", { result: { result: { type: "string", value: "€".repeat(6 * 1024 * 1024) } } });
    expect((await proxyCommand(deps, "Runtime.evaluate", { expression: "x" })).status).toBe(502);
  });

  it("a result just under the cap is returned", async () => {
    const { ch, deps } = setup();
    ch.reply("Page.captureScreenshot", { result: { data: "A".repeat(1024 * 1024) } });
    expect((await proxyCommand(deps, "Page.captureScreenshot", {})).status).toBe(200);
  });
});

describe("errors", () => {
  it.each([
    [new BrowserError("CDP_METHOD_NOT_FOUND"), "CDP_METHOD_NOT_FOUND"],
    [new BrowserError("CDP_INVALID_PARAMS"), "CDP_INVALID_PARAMS"],
    [new BrowserError("CDP_FAILED"), "CDP_FAILED"],
    [new BrowserError("BROWSER_LOST"), "BROWSER_LOST"],
    [new Error(`Chrome said ${SECRET}`), "CDP_FAILED"],
    [{ code: -32000, message: SECRET }, "CDP_FAILED"],
  ] as const)("a failed command (%s) answers 502 with a fixed text", async (error, code) => {
    const { ch, deps } = setup();
    ch.reply("Page.enable", { error });
    const r = await proxyCommand(deps, "Page.enable", {});
    expect(r.status).toBe(502);
    const body = await json(r);
    expect(body).toEqual({ error: { code, message: BROWSER_TEXTS[code] } });
    expect(JSON.stringify(body)).not.toContain(SECRET);
  });

  it("a failed connect answers its fixed start text with the status only", async () => {
    const { deps } = setup({
      channel: async () => {
        throw new BrowserError("BROWSER_START_FAILED", { status: 403 });
      },
    });
    const r = await proxyCommand(deps, "Page.enable", {});
    expect(r.status).toBe(502);
    expect(await json(r)).toEqual({
      error: { code: "BROWSER_START_FAILED", message: `${BROWSER_TEXTS.BROWSER_START_FAILED} (status 403)` },
    });
  });

  it("a connect that throws something else answers BROWSER_START_FAILED", async () => {
    const { deps } = setup({
      channel: async () => {
        throw new Error(SECRET);
      },
    });
    const r = await proxyCommand(deps, "Page.enable", {});
    expect(await json(r)).toEqual({ error: { code: "BROWSER_START_FAILED", message: BROWSER_TEXTS.BROWSER_START_FAILED } });
  });

  it("an aborted signal rejects the send with a fixed text (H-D1), before or during the command", async () => {
    const { ch, deps } = setup();
    const ac = new AbortController();
    ac.abort(new Error(SECRET));
    const e1 = await proxyCommand(deps, "Page.enable", {}, ac.signal).catch((e) => e);
    expect(e1).toBeInstanceOf(BrowserError);
    expect((e1 as Error).message).toBe(BROWSER_TEXTS.CDP_FAILED);
    expect(ch.sends).toEqual([]);

    ch.reply("Page.enable", { hang: true });
    const ac2 = new AbortController();
    const p = proxyCommand(deps, "Page.enable", {}, ac2.signal).catch((e) => e);
    await Promise.resolve();
    ac2.abort(new Error(SECRET));
    const e2 = await p;
    expect(e2).toBeInstanceOf(BrowserError);
    expect((e2 as Error).message).toBe(BROWSER_TEXTS.CDP_FAILED);
  });

  it("works against any CdpChannel", async () => {
    const ch: CdpChannel = {
      send: async () => ({ ok: true }),
      onEvent: () => () => {},
      close: async () => {},
      interceptionArmed: false,
    };
    const r = await proxyCommand({ channel: async () => ch, sensitiveHeaders: () => new Set(), scrubValues: () => [] }, "Page.enable", {});
    expect(await json(r)).toEqual({ result: { ok: true } });
  });
});

describe("credentialed Network.loadNetworkResource (fix 8)", () => {
  const url = "https://a.example/x";
  it.each([
    ["includeCredentials true", { url, frameId: "F", options: { includeCredentials: true, disableCache: true } }],
    ["no options", { url, frameId: "F" }],
    ["includeCredentials \"false\"", { url, frameId: "F", options: { includeCredentials: "false", disableCache: true } }],
    ["options null", { url, frameId: "F", options: null }],
  ])("%s is refused (403) with no frame and no connect", async (_n, body) => {
    const { ch, deps, connects } = setup();
    const r = await proxyCommand(deps, "Network.loadNetworkResource", body);
    expect(r.status).toBe(403);
    expect(ch.sends).toEqual([]);
    expect(connects()).toBe(0);
  });

  it("includeCredentials false with an https URL reaches the browser", async () => {
    const { ch, deps } = setup();
    const r = await proxyCommand(deps, "Network.loadNetworkResource", { url, frameId: "F", options: { includeCredentials: false, disableCache: true } });
    expect(r.status).toBe(200);
    expect(ch.sends.map((s) => s.method)).toEqual(["Network.loadNetworkResource"]);
  });
});
