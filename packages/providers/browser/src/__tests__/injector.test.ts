// Card G: the injector (plan §2.6 "Fetch ownership and injection", M-adj
// rulings G1–G3, C-adj G-C1). Driven through FakeCdpChannel and a real
// SecretHolder on a fake clock. Every value is a dummy.
import { afterEach, describe, expect, it, vi } from "vitest";
import { SecretHolder, type HeldField, type PurgeReason } from "@local/scaffold/secrets";
import { FakeCdpChannel } from "../cdp/channel";
import {
  armInterception,
  createInjector,
  enableInterception,
  ARM_POLL_MS,
  ARM_SETTLE_MS,
  ENABLE_TIMEOUT_MS,
  FETCH_PATTERNS,
  TARGET_FILTER,
  inCookieScope,
  isAllowedPageUrl,
  onGrantedSite,
  MAX_REQUESTS_PER_GRANT,
  TARGET_CHECK_TIMEOUT_MS,
} from "../injector";
import { BROWSER_TEXTS, BrowserError } from "../texts";
import { withTargets } from "./fake-targets";

const T0 = 1_800_000_000_000;
const HOST = "app.example.com";
const HEADER_VALUE = "dummy-header-value-0001";
const COOKIE_VALUE = "dummy-cookie-value-0001";
const HEADER: HeldField = { name: "X-Api-Key", value: HEADER_VALUE, kind: "header" };
const COOKIE: HeldField = { name: "session", value: COOKIE_VALUE, kind: "cookie" };

function setup(fields: HeldField[] = [HEADER], opts: { hold?: boolean; leaseSeconds?: number; host?: string; also?: string[] } = {}) {
  let now = T0;
  const purges: Array<[string, PurgeReason]> = [];
  const checkGrant = vi.fn(async (_id: string) => ({ valid: true, leaseSeconds: 15 }));
  const channel = new FakeCdpChannel();
  // DK fix 2: a credentialed request lists the targets; by default only an on-site page.
  const targets = withTargets(channel, [{ targetId: "ON", type: "page", url: `https://${HOST}/` }]);
  const holder = new SecretHolder({
    now: () => now,
    checkGrant: (id) => checkGrant(id),
    onPurge: (id, r) => purges.push([id, r]),
    setTimer: () => ({}),
    clearTimer: () => {},
  });
  if (opts.hold !== false) holder.hold("grant-1", { host: opts.host ?? HOST, fields, leaseSeconds: opts.leaseSeconds ?? 15 });
  (opts.also ?? []).forEach((h, i) => holder.hold(`grant-also-${i}`, { host: h, fields: [HEADER], leaseSeconds: 15 }));
  const reports: string[] = [];
  const injector = createInjector({ holder, channel, report: (c) => reports.push(c) });
  let n = 0;
  const paused = async (
    url: string,
    o: {
      method?: string;
      resourceType?: string;
      headers?: Record<string, string>;
      sessionId?: string;
      isSameSite?: boolean;
      /** `null` omits the field. */
      frameId?: unknown;
    } = {},
  ) => {
    const requestId = `interception-${++n}`;
    await injector.onRequestPaused({
      method: "Fetch.requestPaused",
      params: {
        requestId,
        request: {
          url,
          method: o.method ?? "GET",
          headers: o.headers ?? { Accept: "text/html" },
          ...(o.isSameSite !== undefined ? { isSameSite: o.isSameSite } : {}),
        },
        ...(o.frameId === null ? {} : { frameId: o.frameId === undefined ? "frame-1" : o.frameId }),
        // Subresource by default; card D's page rule is tested with "Document".
        resourceType: o.resourceType ?? "Script",
      },
      ...(o.sessionId !== undefined ? { sessionId: o.sessionId } : {}),
    });
    return requestId;
  };
  return {
    channel,
    holder,
    injector,
    paused,
    checkGrant,
    purges,
    reports,
    targets,
    advance: (ms: number) => {
      now += ms;
    },
  };
}

/** The reply sent for one paused request. */
function replyFor(channel: FakeCdpChannel, requestId: string) {
  const r = channel.sends.filter(
    (s) => (s.method === "Fetch.continueRequest" || s.method === "Fetch.failRequest") && (s.params as { requestId?: string })?.requestId === requestId,
  );
  expect(r).toHaveLength(1);
  return r[0]!;
}

/** CDP commands that write the browser's cookie jar; the host never sends one
 *  for a credential (owner decision 2026-12-08: header-only cookies). */
const COOKIE_SETTERS: ReadonlySet<string> = new Set(["Storage.setCookies", "Network.setCookie", "Network.setCookies"]);
function sentCookieSetter(channel: FakeCdpChannel): boolean {
  return channel.sends.some((s) => COOKIE_SETTERS.has(s.method));
}

function untouched(channel: FakeCdpChannel, requestId: string) {
  const r = replyFor(channel, requestId);
  expect(r.method).toBe("Fetch.continueRequest");
  expect(r.params).toEqual({ requestId });
}

describe("injector.enable", () => {
  it("sends Fetch.enable on the root browser session with pattern * at stage Request", async () => {
    const { channel, injector } = setup();
    await injector.enable();
    expect(channel.sends).toEqual([
      { method: "Fetch.enable", params: { patterns: [{ urlPattern: "*", requestStage: "Request" }] } },
    ]);
    expect(FETCH_PATTERNS).toEqual([{ urlPattern: "*", requestStage: "Request" }]);
  });

  it("a Fetch.enable failure rejects with the fixed INTERCEPT_UNAVAILABLE text, never the CDP text", async () => {
    const { channel, injector } = setup();
    channel.reply("Fetch.enable", { error: new Error("CDP-SECRET-TEXT -32000 boom") });
    const err = await injector.enable().then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(BrowserError);
    expect((err as BrowserError).code).toBe("INTERCEPT_UNAVAILABLE");
    expect((err as BrowserError).message).toBe(BROWSER_TEXTS.INTERCEPT_UNAVAILABLE);
    expect(JSON.stringify(err) + String((err as Error).stack)).not.toContain("CDP-SECRET-TEXT");
  });
});

describe("injector.onRequestPaused: matching", () => {
  it("a GET to the granted https host on the default port is continued with merged headers", async () => {
    const { channel, paused } = setup();
    const id = await paused(`https://${HOST}/dashboard`, { headers: { Accept: "text/html", "User-Agent": "UA" } });
    const r = replyFor(channel, id);
    expect(r.method).toBe("Fetch.continueRequest");
    expect(r.sessionId).toBeUndefined();
    expect(r.params).toEqual({
      requestId: id,
      headers: [
        { name: "Accept", value: "text/html" },
        { name: "User-Agent", value: "UA" },
        { name: "X-Api-Key", value: HEADER_VALUE },
      ],
    });
  });

  it("an existing same-name header (any case) is replaced, not duplicated", async () => {
    const { channel, paused } = setup();
    const id = await paused(`https://${HOST}/`, { headers: { "x-api-KEY": "page-chosen", Accept: "*/*" } });
    const headers = (replyFor(channel, id).params as { headers: Array<{ name: string; value: string }> }).headers;
    expect(headers).toEqual([
      { name: "Accept", value: "*/*" },
      { name: "X-Api-Key", value: HEADER_VALUE },
    ]);
  });

  it("HEAD is allowed like GET", async () => {
    const { channel, paused } = setup();
    const id = await paused(`https://${HOST}/`, { method: "HEAD" });
    expect(replyFor(channel, id).method).toBe("Fetch.continueRequest");
    expect(JSON.stringify(replyFor(channel, id).params)).toContain(HEADER_VALUE);
  });

  it("replies on the paused request's own session when it came from a target session", async () => {
    const { channel, paused } = setup();
    const id = await paused("https://other.test/", { sessionId: "SESSION-A" });
    expect(replyFor(channel, id).sessionId).toBe("SESSION-A");
  });

  it.each([
    ["another host", "https://other.test/"],
    ["a subdomain", `https://www.${HOST}/`],
    ["a parent domain", "https://example.com/"],
    ["a look-alike suffix host", `https://${HOST}.evil.test/`],
    ["the host in the path", `https://evil.test/${HOST}`],
    ["the host in the query", `https://evil.test/?h=${HOST}`],
    ["userinfo naming the host", `https://${HOST}@evil.test/`],
    ["userinfo with a colon naming the host", `https://${HOST}:443@evil.test/`],
    ["a look-alike prefix", `https://x${HOST}/`],
    ["an unparseable url", "not a url"],
    ["a data url", "data:text/plain,hello"],
  ])("%s is continued untouched", async (_name, url) => {
    const { channel, paused } = setup();
    const id = await paused(url);
    untouched(channel, id);
    expect(JSON.stringify(channel.sends)).not.toContain(HEADER_VALUE);
  });

  it.each([
    ["the http scheme", `http://${HOST}/`],
    ["another port", `https://${HOST}:8443/`],
    ["port 80 on http", `http://${HOST}:80/`],
    ["a trailing dot", `https://${HOST}./`],
    ["upper case with a trailing dot", `https://APP.EXAMPLE.COM./`],
    ["userinfo on the granted host", `https://user:pw@${HOST}/`],
    ["a wss handshake", `wss://${HOST}/socket`],
  ])("%s for the granted host gets no value and is failed (BlockedByClient)", async (_name, url) => {
    const { channel, paused } = setup([HEADER, COOKIE]);
    const id = await paused(url);
    const r = replyFor(channel, id);
    expect(r).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "BlockedByClient" } });
    expect(JSON.stringify(channel.sends)).not.toContain(HEADER_VALUE);
    expect(sentCookieSetter(channel)).toBe(false);
  });

  it("upper case and an explicit default port are the granted host (URL normalises them)", async () => {
    const { channel, paused } = setup();
    const a = await paused(`https://APP.Example.COM/`);
    const b = await paused(`https://${HOST}:443/`);
    expect(JSON.stringify(replyFor(channel, a).params)).toContain(HEADER_VALUE);
    expect(JSON.stringify(replyFor(channel, b).params)).toContain(HEADER_VALUE);
  });

  it("an IDN host matches its punycode grant", async () => {
    const now = T0;
    const channel = new FakeCdpChannel();
    const holder = new SecretHolder({
      now: () => now,
      checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
      onPurge: () => {},
      setTimer: () => ({}),
      clearTimer: () => {},
    });
    holder.hold("g", { host: "xn--bcher-kva.example", fields: [HEADER], leaseSeconds: 15 });
    withTargets(channel, [{ targetId: "P", type: "page", url: "https://xn--bcher-kva.example/" }]);
    const injector = createInjector({ holder, channel });
    await injector.onRequestPaused({
      method: "Fetch.requestPaused",
      params: { requestId: "r", request: { url: "https://bücher.example/", method: "GET", headers: {} }, resourceType: "Document" },
    });
    expect(JSON.stringify(channel.sends)).toContain(HEADER_VALUE);
  });

  it("a subresource redirect hop to another host is continued untouched", async () => {
    const { channel, paused } = setup();
    const first = await paused(`https://${HOST}/redirect-to?url=https://example.org/`);
    expect(JSON.stringify(replyFor(channel, first).params)).toContain(HEADER_VALUE);
    const hop = await paused("https://example.org/");
    untouched(channel, hop);
  });

  it("with no live grant every request is continued untouched", async () => {
    const { channel, paused } = setup([HEADER], { hold: false });
    const id = await paused(`https://${HOST}/`);
    untouched(channel, id);
  });
});

describe("injector.onRequestPaused: action limits (F8)", () => {
  it.each(["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "get"])("%s to the granted host is failed", async (method) => {
    const { channel, paused } = setup([HEADER, COOKIE]);
    const id = await paused(`https://${HOST}/`, { method });
    expect(replyFor(channel, id)).toEqual({
      method: "Fetch.failRequest",
      params: { requestId: id, errorReason: "BlockedByClient" },
    });
    expect(JSON.stringify(channel.sends)).not.toContain(HEADER_VALUE);
  });

  it("a WebSocket handshake to the granted host is failed", async () => {
    const { channel, paused } = setup();
    const id = await paused(`https://${HOST}/ws`, { resourceType: "WebSocket" });
    expect(replyFor(channel, id).method).toBe("Fetch.failRequest");
    expect((replyFor(channel, id).params as { errorReason: string }).errorReason).toBe("BlockedByClient");
  });

  it("a POST to another host is continued untouched", async () => {
    const { channel, paused } = setup();
    const id = await paused("https://other.test/form", { method: "POST" });
    untouched(channel, id);
  });

  it(`the ${MAX_REQUESTS_PER_GRANT + 1}st request under one grant is failed`, async () => {
    expect(MAX_REQUESTS_PER_GRANT).toBe(1000);
    const { channel, paused } = setup();
    for (let i = 0; i < MAX_REQUESTS_PER_GRANT; i++) {
      const id = await paused(`https://${HOST}/${i}`);
      expect(replyFor(channel, id).method).toBe("Fetch.continueRequest");
    }
    const over = await paused(`https://${HOST}/over`);
    expect(replyFor(channel, over)).toEqual({
      method: "Fetch.failRequest",
      params: { requestId: over, errorReason: "BlockedByClient" },
    });
  });
});

describe("injector.onRequestPaused: lease re-check", () => {
  it("within the lease no checkGrant is made", async () => {
    const { checkGrant, paused, advance } = setup();
    advance(14_999);
    await paused(`https://${HOST}/`);
    expect(checkGrant).not.toHaveBeenCalled();
  });

  it("a stale lease calls checkGrant; valid continues with the header", async () => {
    const { channel, checkGrant, paused, advance } = setup();
    advance(15_000);
    const id = await paused(`https://${HOST}/`);
    expect(checkGrant).toHaveBeenCalledWith("grant-1");
    expect(JSON.stringify(replyFor(channel, id).params)).toContain(HEADER_VALUE);
  });

  it("a stale lease that checks invalid fails the request (AccessDenied) and closes the channel", async () => {
    const { channel, checkGrant, paused, advance, purges } = setup([HEADER, COOKIE]);
    checkGrant.mockResolvedValue({ valid: false, leaseSeconds: 15 });
    advance(15_000);
    const id = await paused(`https://${HOST}/`);
    expect(replyFor(channel, id)).toEqual({
      method: "Fetch.failRequest",
      params: { requestId: id, errorReason: "AccessDenied" },
    });
    expect(purges).toEqual([["grant-1", "revoked"]]);
    expect(channel.closes.length).toBeGreaterThanOrEqual(1);
    expect(JSON.stringify(channel.sends)).not.toContain(HEADER_VALUE);
    expect(sentCookieSetter(channel)).toBe(false);
  });

  it("a stale lease with Papers Please unreachable fails the request and closes the channel", async () => {
    const { channel, checkGrant, paused, advance } = setup();
    checkGrant.mockRejectedValue(new Error("PP-DOWN-TEXT"));
    advance(15_000);
    const id = await paused(`https://${HOST}/`);
    expect(replyFor(channel, id).method).toBe("Fetch.failRequest");
    expect(channel.closes.length).toBeGreaterThanOrEqual(1);
  });
});

describe("injector.onRequestPaused: header-only cookies (owner decision 2026-12-08)", () => {
  type H = Array<{ name: string; value: string }>;
  const headersOf = (channel: FakeCdpChannel, id: string): H => {
    const r = replyFor(channel, id);
    expect(r.method).toBe("Fetch.continueRequest");
    return (r.params as { headers: H }).headers;
  };
  const cookieHeaderOf = (channel: FakeCdpChannel, id: string): string => {
    const c = headersOf(channel, id).filter((h) => h.name.toLowerCase() === "cookie");
    expect(c).toHaveLength(1);
    return c[0]!.value;
  };

  it("cookie-only grant, no Cookie paused: one Cookie header with the pair, the other headers kept, nothing else sent", async () => {
    const { channel, paused } = setup([COOKIE]);
    const id = await paused(`https://${HOST}/`, { headers: { Accept: "text/html", "User-Agent": "UA" } });
    // DK fix 2: the target list is read first; nothing writes the jar.
    expect(channel.sends.map((s) => s.method)).toEqual(["Target.getTargets", "Fetch.continueRequest"]);
    expect(replyFor(channel, id).params).toEqual({
      requestId: id,
      headers: [
        { name: "Accept", value: "text/html" },
        { name: "User-Agent", value: "UA" },
        { name: "Cookie", value: `session=${COOKIE_VALUE}` },
      ],
    });
  });

  it("an existing Cookie header with an unrelated name is kept after ours, joined with '; ' (C-adj F5: ours first)", async () => {
    const { channel, paused } = setup([COOKIE]);
    const id = await paused(`https://${HOST}/`, { headers: { Accept: "*/*", Cookie: "theme=dark" } });
    expect(headersOf(channel, id)).toEqual([
      { name: "Accept", value: "*/*" },
      { name: "Cookie", value: `session=${COOKIE_VALUE}; theme=dark` },
    ]);
  });

  it("a same-named jar cookie is replaced, not duplicated", async () => {
    const { channel, paused } = setup([COOKIE]);
    const id = await paused(`https://${HOST}/`, { headers: { Cookie: "session=jar-chosen-0001; theme=dark" } });
    expect(cookieHeaderOf(channel, id)).toBe(`session=${COOKIE_VALUE}; theme=dark`);
    expect(JSON.stringify(channel.sends)).not.toContain("jar-chosen-0001");
  });

  it("several paused cookie headers (any name case) become exactly one Cookie header", async () => {
    const { channel, paused } = setup([COOKIE]);
    const id = await paused(`https://${HOST}/`, { headers: { cookie: "a=1; session=x", Accept: "*/*", COOKIE: "b=2" } });
    expect(headersOf(channel, id)).toEqual([
      { name: "Accept", value: "*/*" },
      { name: "Cookie", value: `session=${COOKIE_VALUE}; a=1; b=2` },
    ]);
  });

  it("cookie names compare case-sensitively (as browsers do): Session and SESSION are other cookies", async () => {
    const { channel, paused } = setup([COOKIE]);
    const id = await paused(`https://${HOST}/`, { headers: { Cookie: "Session=s1; SESSION=s2; session=s3" } });
    expect(cookieHeaderOf(channel, id)).toBe(`session=${COOKIE_VALUE}; Session=s1; SESSION=s2`);
  });

  it("empty pieces and surrounding whitespace in the paused Cookie header are dropped", async () => {
    const { channel, paused } = setup([COOKIE]);
    const id = await paused(`https://${HOST}/`, { headers: { Cookie: "  a=1 ;; ; b=2  ;" } });
    expect(cookieHeaderOf(channel, id)).toBe(`session=${COOKIE_VALUE}; a=1; b=2`);
  });

  it("several cookie fields come first, in grant order", async () => {
    const { channel, paused } = setup([COOKIE, { name: "csrf", value: "dummy-csrf-value-0001", kind: "cookie" }]);
    const id = await paused(`https://${HOST}/`, { headers: { Cookie: "csrf=old; z=9" } });
    expect(cookieHeaderOf(channel, id)).toBe(`session=${COOKIE_VALUE}; csrf=dummy-csrf-value-0001; z=9`);
  });

  it("kept pieces whose name starts with $ are dropped; an odd quoted piece is kept as it is (C-adj F5)", async () => {
    const { channel, paused } = setup([COOKIE]);
    const id = await paused(`https://${HOST}/`, { headers: { Cookie: '$Version=1; x="; a=1' } });
    expect(cookieHeaderOf(channel, id)).toBe(`session=${COOKIE_VALUE}; x="; a=1`);
  });

  it("a quoted jar value is kept (C-adj F5)", async () => {
    const { channel, paused } = setup([COOKIE]);
    const id = await paused(`https://${HOST}/`, { headers: { Cookie: ' $Path=/ ;b="q"' } });
    expect(cookieHeaderOf(channel, id)).toBe(`session=${COOKIE_VALUE}; b="q"`);
  });

  it("a holder serving two cookie fields with the same name: failed (Failed), nothing attached, budget unchanged (C-adj F2)", async () => {
    const { channel, paused } = setup([COOKIE, { name: "session", value: "dummy-cookie-dup-0001", kind: "cookie" }]);
    const id = await paused(`https://${HOST}/`);
    expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "Failed" } });
    expect(JSON.stringify(channel.sends)).not.toContain(COOKIE_VALUE);
    expect(JSON.stringify(channel.sends)).not.toContain("dummy-cookie-dup-0001");
  });

  it("a holder serving a cookie field named $session: one failRequest(Failed), no continue (CR finding 5; refused before the budget is counted)", async () => {
    const { channel, paused } = setup([HEADER, { name: "$session", value: COOKIE_VALUE, kind: "cookie" }]);
    const id = await paused(`https://${HOST}/`);
    // Only the (read-only) target list besides the one reply.
    expect(channel.sends.filter((x) => x.method !== "Target.getTargets")).toEqual([
      { method: "Fetch.failRequest", params: { requestId: id, errorReason: "Failed" } },
    ]);
  });

  it.each([" Cookie ", "cookie", "COOKIE"])("a holder serving a header field named %j: failed (Failed), one failRequest, no continue (C-adj N2)", async (name) => {
    const { channel, paused } = setup([{ name, value: "dummy-cookie-hdr-0001", kind: "header" }]);
    const id = await paused(`https://${HOST}/`);
    expect(channel.sends).toEqual([{ method: "Fetch.failRequest", params: { requestId: id, errorReason: "Failed" } }]);
  });

  it("cookie and header fields together: header fields merged, one Cookie header last", async () => {
    const { channel, paused } = setup([HEADER, COOKIE]);
    const id = await paused(`https://${HOST}/`, { headers: { Accept: "*/*", Cookie: "t=1", "x-api-key": "page-chosen" } });
    expect(headersOf(channel, id)).toEqual([
      { name: "Accept", value: "*/*" },
      { name: "X-Api-Key", value: HEADER_VALUE },
      { name: "Cookie", value: `session=${COOKIE_VALUE}; t=1` },
    ]);
  });

  it("a header-only grant's override carries no Cookie header: Chrome builds its own jar line (C-adj R1)", async () => {
    const { channel, paused } = setup([HEADER]);
    const id = await paused(`https://${HOST}/`, { headers: { Cookie: "a=1", cookie: "b=2", Accept: "*/*" } });
    const headers = headersOf(channel, id);
    expect(headers.filter((h) => h.name.trim().toLowerCase() === "cookie")).toEqual([]);
    expect(headers).toEqual([
      { name: "Accept", value: "*/*" },
      { name: "X-Api-Key", value: HEADER_VALUE },
    ]);
  });

  it("every allowed request carries the cookie; no cookie-setting command is ever sent", async () => {
    const { channel, paused } = setup([HEADER, COOKIE]);
    for (let i = 0; i < 3; i++) {
      const id = await paused(`https://${HOST}/${i}`);
      expect(cookieHeaderOf(channel, id)).toBe(`session=${COOKIE_VALUE}`);
    }
    expect(sentCookieSetter(channel)).toBe(false);
  });

  it.each([
    ["a subdomain", `https://www.${HOST}/`],
    ["a parent", "https://example.com/"],
    ["a sibling in the cookie scope", "https://api.example.com/"],
    ["another host", "https://other.test/"],
    ["a look-alike host", `https://${HOST}.evil.test/`],
  ])("%s gets no cookie", async (_n, url) => {
    const { channel, paused } = setup([COOKIE]);
    const id = await paused(url);
    untouched(channel, id);
    expect(JSON.stringify(channel.sends)).not.toContain(COOKIE_VALUE);
  });

  it.each([
    ["another port", `https://${HOST}:8443/`],
    ["http", `http://${HOST}/`],
    ["a POST", `https://${HOST}/`, { method: "POST" }],
    ["a WebSocket handshake", `https://${HOST}/ws`, { resourceType: "WebSocket" }],
    ["a wss handshake", `wss://${HOST}/ws`, { resourceType: "WebSocket" }],
  ] as Array<[string, string, { method?: string; resourceType?: string }?]>)("%s to the granted host is failed with no cookie", async (_n, url, o) => {
    const { channel, paused } = setup([COOKIE]);
    const id = await paused(url, o ?? {});
    expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "BlockedByClient" } });
    expect(JSON.stringify(channel.sends)).not.toContain(COOKIE_VALUE);
    expect(sentCookieSetter(channel)).toBe(false);
  });

  it("a cookie-only grant over budget: the over-budget request is failed with no cookie", async () => {
    const { channel, paused } = setup([COOKIE]);
    for (let i = 0; i < MAX_REQUESTS_PER_GRANT; i++) {
      const id = await paused(`https://${HOST}/${i}`);
      expect(cookieHeaderOf(channel, id)).toBe(`session=${COOKIE_VALUE}`);
    }
    const over = await paused(`https://${HOST}/over`);
    expect(replyFor(channel, over)).toEqual({ method: "Fetch.failRequest", params: { requestId: over, errorReason: "BlockedByClient" } });
  });

  it("a request whose lease re-check fails gets no cookie", async () => {
    const { channel, checkGrant, paused, advance } = setup([COOKIE]);
    checkGrant.mockResolvedValue({ valid: false, leaseSeconds: 15 });
    advance(15_000);
    await paused(`https://${HOST}/`);
    expect(JSON.stringify(channel.sends)).not.toContain(COOKIE_VALUE);
  });

  it.each([
    ["a ';' in the name", { name: "se;ssion", value: COOKIE_VALUE }],
    ["a '=' in the name", { name: "se=ssion", value: COOKIE_VALUE }],
    ["a space in the name", { name: "se ssion", value: COOKIE_VALUE }],
    ["a ';' in the value", { name: "session", value: "dummy;cookie-value-0001" }],
    ["a ',' in the value", { name: "session", value: "dummy,cookie-value-0001" }],
    ["CR LF in the value", { name: "session", value: "dummy-cookie\r\nX-Evil: 1" }],
    ["NUL in the value", { name: "session", value: "dummy-cookie\u0000value-01" }],
    ["LF in the name", { name: "ses\nsion", value: COOKIE_VALUE }],
    // C-adj N1: the release-time cookie-octet class, not just the header-safety minimum.
    ["a space in the value", { name: "session", value: "dummy cookie-value-0001" }],
    ['a \" in the value', { name: "session", value: 'dummy"cookie-value-0001' }],
    ["a \\ in the value", { name: "session", value: "dummy\\cookie-value-0001" }],
    ["a non-ASCII value", { name: "session", value: "dummy-cookie-välue-0001" }],
  ])("a cookie field with %s is never put in a header: failed (Failed)", async (_n, f) => {
    const { channel, paused } = setup([{ ...f, kind: "cookie" }]);
    const id = await paused(`https://${HOST}/`);
    expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "Failed" } });
    expect(JSON.stringify(channel.sends)).not.toContain(f.value);
  });

  it.each([
    ["CR LF", "a=1\r\nX-Evil: 1"],
    ["NUL", "a=1\u0000"],
  ])("a paused Cookie header with %s is never merged: failed (Failed)", async (_n, v) => {
    const { channel, paused } = setup([COOKIE]);
    const id = await paused(`https://${HOST}/`, { headers: { Cookie: v } });
    expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "Failed" } });
    expect(JSON.stringify(channel.sends)).not.toContain(COOKIE_VALUE);
  });

  it("no grant mix, host or request ever makes the injector send a cookie-setting command", async () => {
    for (const fields of [[COOKIE], [HEADER, COOKIE], [HEADER]]) {
      const { channel, paused } = setup(fields);
      for (const url of [`https://${HOST}/`, "https://api.example.com/", "https://other.test/", `https://${HOST}:8443/`]) {
        for (const o of [{}, { method: "POST" }, { resourceType: "WebSocket" }, { isSameSite: false }]) await paused(url, o);
      }
      expect(sentCookieSetter(channel)).toBe(false);
    }
  });
});

describe("card D: while a grant is live, pages load only from the granted site (E-C1 option d)", () => {
  const blocked = (channel: FakeCdpChannel, id: string) =>
    expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "BlockedByClient" } });
  const doc = { resourceType: "Document" };

  it.each([
    ["a foreign top-level page or iframe", "https://evil.test/"],
    ["a foreign page under the grant's public suffix", "https://example.org/"],
    ["a look-alike host", `https://${HOST}.evil.test/`],
    ["a foreign http page", "http://evil.test/"],
    ["a data: document (if it ever pauses)", "data:text/html,<p>x</p>"],
    ["a blob: document (if it ever pauses)", "blob:https://evil.test/0b7c0c2e-0000-4000-8000-000000000000"],
    ["an unparseable URL", "not a url"],
    ["a host with a second trailing dot", "https://api.example.com../"],
  ])("%s is refused (BlockedByClient) and reported as PAGE_OFF_SITE", async (_n, url) => {
    const { channel, paused, reports } = setup([HEADER, COOKIE]);
    const id = await paused(url, doc);
    blocked(channel, id);
    expect(reports).toEqual(["PAGE_OFF_SITE"]);
    expect(JSON.stringify(channel.sends)).not.toContain(HEADER_VALUE);
    expect(JSON.stringify(channel.sends)).not.toContain(COOKIE_VALUE);
  });

  it("a page on the exact granted host gets the credential as before", async () => {
    const { channel, paused, reports } = setup([HEADER, COOKIE]);
    const id = await paused(`https://${HOST}/`, doc);
    expect(JSON.stringify(replyFor(channel, id).params)).toContain(HEADER_VALUE);
    expect(reports).toEqual([]);
  });

  it.each([
    ["the registrable domain", "https://example.com/"],
    ["a sibling", "https://www.example.com/"],
    ["a subdomain of the granted host", `https://x.${HOST}/`],
  ])("a page on %s of the granted site loads, untouched (credential still only on the exact host)", async (_n, url) => {
    const { channel, paused, reports } = setup([HEADER, COOKIE]);
    const id = await paused(url, doc);
    untouched(channel, id);
    expect(reports).toEqual([]);
  });

  it("a page on the granted site over http, or another port, is still failed by the scope limits", async () => {
    const { channel, paused } = setup([HEADER]);
    blocked(channel, await paused("http://www.example.com/", doc));
    blocked(channel, await paused("https://www.example.com:8443/", doc));
    blocked(channel, await paused(`http://${HOST}/`, doc));
  });

  it("a redirect hop to a foreign host pauses as a Document and is refused", async () => {
    const { channel, paused } = setup([HEADER]);
    const first = await paused(`https://${HOST}/go?to=https://evil.test/`, doc);
    expect(JSON.stringify(replyFor(channel, first).params)).toContain(HEADER_VALUE);
    blocked(channel, await paused("https://evil.test/", doc));
  });

  it("a popup or Target.createTarget to a foreign URL: its Document request is refused, wherever its session", async () => {
    const { channel, paused } = setup([HEADER]);
    const id = await paused("https://evil.test/popup", { ...doc, sessionId: "POPUP-SESSION" });
    expect(replyFor(channel, id)).toEqual({
      method: "Fetch.failRequest",
      params: { requestId: id, errorReason: "BlockedByClient" },
      sessionId: "POPUP-SESSION",
    });
  });

  it.each(["Script", "Image", "XHR", "Fetch", "Stylesheet", "Other"])(
    "a foreign %s subresource is not a page: continued untouched",
    async (resourceType) => {
      const { channel, paused } = setup([HEADER]);
      untouched(channel, await paused("https://cdn.evil.test/x", { resourceType }));
    },
  );

  it("with no grant live, a foreign page loads untouched", async () => {
    const { channel, paused, reports } = setup([HEADER], { hold: false });
    untouched(channel, await paused("https://evil.test/", doc));
    expect(reports).toEqual([]);
  });

  it("a response-stage pause is continued untouched (only the Request stage is enabled, where the page was already checked)", async () => {
    const { channel, injector } = setup([HEADER]);
    await injector.onRequestPaused({
      method: "Fetch.requestPaused",
      params: { requestId: "r", request: { url: "https://evil.test/", method: "GET", headers: {} }, resourceType: "Document", responseStatusCode: 200 },
    });
    expect(channel.sends).toEqual([{ method: "Fetch.continueRequest", params: { requestId: "r" } }]);
  });

  it("several grants: a page on any live grant's site loads; others are refused", async () => {
    const { channel, paused } = setup([HEADER], { also: ["portal.other.test"] });
    untouched(channel, await paused("https://www.other.test/", doc));
    untouched(channel, await paused("https://www.example.com/", doc));
    blocked(channel, await paused("https://third.test/", doc));
  });

  it.each([
    ["intranet", "https://x.intranet/", "https://intranet/"],
    ["github.io", "https://foo.github.io/", "https://github.io/"],
  ])("a grant on the public suffix %s allows pages on that exact host only", async (host, other, same) => {
    const { channel, paused, targets } = setup([HEADER], { host });
    targets.targets.splice(0, targets.targets.length, { targetId: "P", type: "page", url: same });
    blocked(channel, await paused(other, doc));
    expect(JSON.stringify(replyFor(channel, await paused(same, doc)).params)).toContain(HEADER_VALUE);
  });

  it("a foreign page refused for one grant spends no budget", async () => {
    const { channel, paused } = setup([HEADER]);
    for (let i = 0; i < 3; i++) await paused("https://evil.test/", doc);
    for (let i = 0; i < MAX_REQUESTS_PER_GRANT; i++) {
      expect(replyFor(channel, await paused(`https://${HOST}/${i}`)).method).toBe("Fetch.continueRequest");
    }
  });
});

describe("onGrantedSite", () => {
  it.each([
    ["app.example.com", ["app.example.com"], true],
    ["example.com", ["app.example.com"], true],
    ["a.b.example.com", ["app.example.com"], true],
    ["evil.test", ["app.example.com"], false],
    ["example.com.", ["app.example.com"], false],
    ["other.com.au", ["example.com.au"], false],
    ["x.example.com.au", ["example.com.au"], true],
    ["bar.github.io", ["foo.github.io"], false],
    ["x.intranet", ["intranet"], false],
    ["intranet", ["intranet"], true],
    ["10.0.0.1", ["10.0.0.1"], true],
    ["10.0.0.2", ["10.0.0.1"], false],
    ["x.other.test", ["app.example.com", "a.other.test"], true],
    ["evil.test", [], false],
  ])("%s on the site of %j → %s", (host, grants, want) => {
    expect(onGrantedSite(host, grants)).toBe(want);
  });

  it.each([
    // Fix round (DK-adj fix 1.3): the blank class is not vouched for.
    ["about:blank", false],
    ["about:blank#x", false],
    ["about:srcdoc", false],
    ["", false],
    ["data:text/html,x", false],
    ["https://www.example.com/x", true],
    ["https://APP.Example.COM/", true],
    ["https://app.example.com:443/", true],
    ["https://evil.test/", false],
    ["http://www.example.com/", false],
    ["https://www.example.com:8443/", false],
    ["blob:https://www.example.com/0b7c0c2e", true],
    ["blob:https://evil.test/0b7c0c2e", false],
    ["chrome-error://chromewebdata/", false],
    ["not a url", false],
    // DK-adj fix 3: the injector's exact form (no userinfo, no trailing dot).
    ["https://app.example.com./", false],
    ["https://user@app.example.com/", false],
    ["https://:p@app.example.com/", false],
    ["blob:https://app.example.com./x", false],
  ])("page URL %j allowed under a grant for app.example.com → %s", (url, want) => {
    expect(isAllowedPageUrl(url, ["app.example.com"])).toBe(want);
  });
});

describe("card D fix round (DK-adj fix 2): no credential while a foreign page or worker is listed", () => {
  const closes = (channel: FakeCdpChannel) =>
    channel.sends.filter((x) => x.method === "Target.closeTarget").map((x) => (x.params as { targetId: string }).targetId);

  it("[on-site page]: the request proceeds with the cookie; the list is read on the root session", async () => {
    const { channel, paused } = setup([COOKIE]);
    const id = await paused(`https://${HOST}/`);
    expect(JSON.stringify(replyFor(channel, id).params)).toContain(COOKIE_VALUE);
    const list = channel.sends.find((x) => x.method === "Target.getTargets")!;
    expect(list.sessionId).toBeUndefined();
    expect(list.params).toEqual({ filter: [{ type: "browser", exclude: true }, { type: "tab", exclude: true }, {}] });
  });

  it("[on-site page, foreign page, blank page]: failed, nothing attached, foreign and blank pages closed, reported, budget not spent", async () => {
    const { channel, paused, reports, targets } = setup([HEADER, COOKIE]);
    targets.targets.push({ targetId: "F", type: "page", url: "https://evil.test/" }, { targetId: "B", type: "page", url: "about:blank" });
    const id = await paused(`https://${HOST}/`);
    expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "BlockedByClient" } });
    expect(JSON.stringify(channel.sends)).not.toContain(COOKIE_VALUE);
    expect(JSON.stringify(channel.sends)).not.toContain(HEADER_VALUE);
    expect(closes(channel).sort()).toEqual(["B", "F"]);
    expect(reports).toEqual(["PAGE_OFF_SITE"]);
    // The foreign page is gone now: the grant still has its whole budget.
    for (let i = 0; i < MAX_REQUESTS_PER_GRANT; i++) {
      expect(replyFor(channel, await paused(`https://${HOST}/${i}`)).method).toBe("Fetch.continueRequest");
    }
  });

  it.each(["service_worker", "shared_worker", "worker"])("[on-site page, foreign %s]: failed, no cookie", async (type) => {
    const { channel, paused, targets } = setup([COOKIE]);
    targets.targets.push({ targetId: "W", type, url: "https://evil.test/w.js" });
    const id = await paused(`https://${HOST}/`);
    expect(replyFor(channel, id).method).toBe("Fetch.failRequest");
    expect(JSON.stringify(channel.sends)).not.toContain(COOKIE_VALUE);
  });

  it.each(["auction_worklet", "other", "shared_storage_worklet", "browser_ui"])(
    "re-check fix C: a foreign target of type %s is considered (every type but iframe): failed, nothing attached",
    async (type) => {
      const { channel, paused, targets } = setup([COOKIE]);
      targets.targets.push({ targetId: "U", type, url: "https://evil.test/x" });
      const id = await paused(`https://${HOST}/`);
      expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "BlockedByClient" } });
      expect(JSON.stringify(channel.sends)).not.toContain(COOKIE_VALUE);
    },
  );

  it("[on-site page, foreign iframe]: proceeds (iframe targets are not considered: documented limit, runbook L16)", async () => {
    const { channel, paused, targets } = setup([COOKIE]);
    targets.targets.push({ targetId: "I", type: "iframe", url: "https://ads.evil.test/f" });
    expect(JSON.stringify(replyFor(channel, await paused(`https://${HOST}/`)).params)).toContain(COOKIE_VALUE);
  });

  it.each([
    ["an about:blank page", { type: "page", url: "about:blank" }],
    ["a data: page", { type: "page", url: "data:text/html,x" }],
    ["an empty-url page", { type: "page", url: "" }],
  ])("[on-site page, %s]: the blank class passes here, proceeds", async (_n, t) => {
    const { channel, paused, targets } = setup([COOKIE]);
    targets.targets.push({ targetId: "X", ...t });
    expect(JSON.stringify(replyFor(channel, await paused(`https://${HOST}/`)).params)).toContain(COOKIE_VALUE);
    expect(closes(channel)).toEqual([]);
  });

  it("a listed page without a url is off-site: failed", async () => {
    const { channel, paused, targets } = setup([COOKIE]);
    targets.targets.push({ targetId: "U", type: "page" });
    expect(replyFor(channel, await paused(`https://${HOST}/`)).method).toBe("Fetch.failRequest");
  });

  it.each([
    ["rejects", { error: new Error("CDP-TEXT") }],
    ["answers malformed", "malformed"],
  ])("getTargets %s: failed, nothing attached", async (_n, r) => {
    const { channel, paused, targets } = setup([COOKIE]);
    if (r === "malformed") targets.nextAnswer = { targetInfos: "x" };
    else channel.reply("Target.getTargets", { ...(r as object), once: true } as never);
    const id = await paused(`https://${HOST}/`);
    expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "BlockedByClient" } });
    expect(JSON.stringify(channel.sends)).not.toContain(COOKIE_VALUE);
  });

  it("getTargets never answering: failed after TARGET_CHECK_TIMEOUT_MS, nothing attached, no timer left", async () => {
    vi.useFakeTimers();
    expect(TARGET_CHECK_TIMEOUT_MS).toBeLessThanOrEqual(ENABLE_TIMEOUT_MS);
    const { channel, paused } = setup([COOKIE]);
    channel.reply("Target.getTargets", { hang: true, once: true });
    const p = paused(`https://${HOST}/`);
    await vi.advanceTimersByTimeAsync(TARGET_CHECK_TIMEOUT_MS);
    const id = await p;
    expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "BlockedByClient" } });
    expect(JSON.stringify(channel.sends)).not.toContain(COOKIE_VALUE);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("card K memory is not recorded on a request failed here", async () => {
    const { channel, paused, targets } = setup([COOKIE]);
    targets.targets.push({ targetId: "F", type: "page", url: "https://evil.test/" });
    await paused(`https://${HOST}/`, { headers: { Cookie: "session=early-0001" } });
    // F was closed by the refusal; this is the grant's first injected request.
    const id = await paused(`https://${HOST}/`, { headers: { Cookie: "session=later-0002" } });
    const h = (replyFor(channel, id).params as { headers: Array<{ name: string; value: string }> }).headers;
    expect(h.find((x) => x.name === "Cookie")!.value).toBe(`session=${COOKIE_VALUE}`);
  });

  it("a scoped request (nothing attached) does not list targets", async () => {
    const { channel, paused } = setup([COOKIE]);
    untouched(channel, await paused("https://api.example.com/"));
    expect(channel.sends.some((x) => x.method === "Target.getTargets")).toBe(false);
  });
});

describe("CR3 fixes (injector)", () => {
  const doc = { resourceType: "Document" };
  const blocked = (channel: FakeCdpChannel, id: string) =>
    expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "BlockedByClient" } });

  describe("fix 1: pages load only from the grant's exact registrable domain", () => {
    it.each([
      ["https://attacker-bucket.s3.amazonaws.com/", false],
      ["https://x.compute.amazonaws.com/", false],
      ["https://foo.amazonaws.com/", true],
      ["https://amazonaws.com/", true],
    ])("grant sts.amazonaws.com: a Document to %s → allowed %s", async (url, ok) => {
      const { channel, paused, reports, targets } = setup([HEADER], { host: "sts.amazonaws.com" });
      targets.targets.splice(0, targets.targets.length, { targetId: "P", type: "page", url: "https://sts.amazonaws.com/" });
      const id = await paused(url, doc);
      if (ok) {
        untouched(channel, id);
        expect(reports).toEqual([]);
      } else {
        blocked(channel, id);
        expect(reports).toEqual(["PAGE_OFF_SITE"]);
      }
      expect(isAllowedPageUrl(url, ["sts.amazonaws.com"])).toBe(ok);
      expect(onGrantedSite(new URL(url).hostname, ["sts.amazonaws.com"])).toBe(ok);
    });

    it("grant app.example.com: user.example.com is still on the site", () => {
      expect(onGrantedSite("user.example.com", ["app.example.com"])).toBe(true);
      expect(isAllowedPageUrl("https://user.example.com/", ["app.example.com"])).toBe(true);
    });

    it("the cookie scope stays wider (limits only): a deeper private suffix is still limited", () => {
      expect(inCookieScope("attacker-bucket.s3.amazonaws.com", "sts.amazonaws.com")).toBe(true);
    });
  });

  describe("fix 8 (R3-4): only a tab navigating itself back skips the refusal", () => {
    const closes = (channel: FakeCdpChannel) =>
      channel.sends.filter((x) => x.method === "Target.closeTarget").map((x) => (x.params as { targetId: string }).targetId);
    const listOf = (targets: ReturnType<typeof setup>["targets"], ...t: Array<{ targetId: string; type: string; url: string }>) =>
      targets.targets.splice(0, targets.targets.length, ...t);

    it.each([
      ["a blocked SSO page", "https://login.other.test/"],
      ["an error page", "chrome-error://chromewebdata/"],
    ])("the only off-site target is the tab itself (%s), and its Document has frameId = that tab: proceeds with the cookie, nothing closed", async (_n, url) => {
      const { channel, paused, targets, reports } = setup([COOKIE]);
      listOf(targets, { targetId: "T", type: "page", url });
      const id = await paused(`https://${HOST}/back`, { ...doc, frameId: "T" });
      expect(JSON.stringify(replyFor(channel, id).params)).toContain(COOKIE_VALUE);
      expect(closes(channel)).toEqual([]);
      expect(reports).toEqual([]);
    });

    it("R3-5: on self-return, every blank-class page other than the returning tab is closed; the tab and on-site pages are not", async () => {
      const { channel, paused, targets } = setup([COOKIE]);
      listOf(
        targets,
        { targetId: "T", type: "page", url: "https://login.other.test/" },
        { targetId: "B1", type: "page", url: "about:blank" },
        { targetId: "B2", type: "page", url: "data:text/html,x" },
        { targetId: "ON", type: "page", url: `https://${HOST}/` },
      );
      const id = await paused(`https://${HOST}/back`, { ...doc, frameId: "T" });
      expect(JSON.stringify(replyFor(channel, id).params)).toContain(COOKIE_VALUE);
      expect(closes(channel).sort()).toEqual(["B1", "B2"]);
    });

    it("the Document comes from another frame or popup (frameId F ≠ T): refused, nothing attached, T closed, reported", async () => {
      const { channel, paused, targets, reports } = setup([COOKIE]);
      listOf(targets, { targetId: "T", type: "page", url: "https://evil.test/" });
      const id = await paused(`https://${HOST}/`, { ...doc, frameId: "F" });
      blocked(channel, id);
      expect(JSON.stringify(channel.sends)).not.toContain(COOKIE_VALUE);
      expect(closes(channel)).toEqual(["T"]);
      expect(reports).toEqual(["PAGE_OFF_SITE"]);
    });

    it("two foreign pages, the Document from T1: refused (another foreign context is open)", async () => {
      const { channel, paused, targets } = setup([COOKIE]);
      listOf(targets, { targetId: "T1", type: "page", url: "https://evil.test/" }, { targetId: "T2", type: "page", url: "https://other.test/" });
      blocked(channel, await paused(`https://${HOST}/`, { ...doc, frameId: "T1" }));
      expect(closes(channel).sort()).toEqual(["T1", "T2"]);
    });

    it.each([
      ["missing", null],
      ["a number", 7],
      ["empty", ""],
    ])("frameId %s: no skip, refused", async (_n, frameId) => {
      const { channel, paused, targets } = setup([COOKIE]);
      listOf(targets, { targetId: "T", type: "page", url: "https://login.other.test/" });
      blocked(channel, await paused(`https://${HOST}/`, { ...doc, frameId }));
    });

    it("a foreign service_worker beside the on-site tab T, Document from T: refused (T is not the off-site target)", async () => {
      const { channel, paused, targets } = setup([COOKIE]);
      listOf(targets, { targetId: "T", type: "page", url: `https://${HOST}/` }, { targetId: "SW", type: "service_worker", url: "https://evil.test/sw.js" });
      blocked(channel, await paused(`https://${HOST}/`, { ...doc, frameId: "T" }));
    });

    it("the off-site target with frameId's id is not a page (a worker): refused", async () => {
      const { channel, paused, targets } = setup([COOKIE]);
      listOf(targets, { targetId: "W", type: "worker", url: "https://evil.test/w.js" });
      blocked(channel, await paused(`https://${HOST}/`, { ...doc, frameId: "W" }));
    });

    it("a clean list: a Document proceeds as before (after one listing)", async () => {
      const { channel, paused } = setup([COOKIE]);
      const id = await paused(`https://${HOST}/`, doc);
      expect(JSON.stringify(replyFor(channel, id).params)).toContain(COOKIE_VALUE);
      expect(channel.sends.filter((x) => x.method === "Target.getTargets")).toHaveLength(1);
    });
  });

  describe("fix 7: single-flight target listing", () => {
    const listings = (channel: FakeCdpChannel) => channel.sends.filter((x) => x.method === "Target.getTargets").length;

    it("20 concurrent credentialed pauses send at most 2 listings, and all proceed", async () => {
      const { channel, paused } = setup([COOKIE]);
      const ids = await Promise.all(Array.from({ length: 20 }, (_, i) => paused(`https://${HOST}/${i}`)));
      expect(listings(channel)).toBeLessThanOrEqual(2);
      for (const id of ids) expect(JSON.stringify(replyFor(channel, id).params)).toContain(COOKIE_VALUE);
    });

    it("a pause that arrives after a listing was sent is answered by the next listing, not that one", async () => {
      const { channel, paused, targets } = setup([COOKIE]);
      let open!: () => void;
      targets.gate = new Promise<void>((r) => (open = r));
      const a = paused(`https://${HOST}/a`);
      await flushMicrotasks();
      expect(listings(channel)).toBe(1);
      targets.targets.push({ targetId: "F", type: "page", url: "https://evil.test/" });
      const b = paused(`https://${HOST}/b`);
      await flushMicrotasks();
      expect(listings(channel)).toBe(1);
      targets.gate = undefined;
      open();
      const [ia, ib] = await Promise.all([a, b]);
      expect(JSON.stringify(replyFor(channel, ia).params)).toContain(COOKIE_VALUE);
      blocked(channel, ib);
      expect(listings(channel)).toBe(2);
    });

    it("a rejected shared listing fails every pause waiting on it, nothing attached", async () => {
      const { channel, paused, targets } = setup([COOKIE]);
      let open!: () => void;
      targets.gate = new Promise<void>((r) => (open = r));
      const a = paused(`https://${HOST}/a`);
      await flushMicrotasks();
      channel.reply("Target.getTargets", { error: new Error("CDP-TEXT"), once: true });
      const b = paused(`https://${HOST}/b`);
      const c = paused(`https://${HOST}/c`);
      await flushMicrotasks();
      targets.gate = undefined;
      open();
      const [ia, ib, ic] = await Promise.all([a, b, c]);
      expect(JSON.stringify(replyFor(channel, ia).params)).toContain(COOKIE_VALUE);
      blocked(channel, ib);
      blocked(channel, ic);
      expect(JSON.stringify(channel.sends.filter((x) => x.params && ((x.params as { requestId?: string }).requestId === ib || (x.params as { requestId?: string }).requestId === ic)))).not.toContain(COOKIE_VALUE);
    });
  });
});

async function flushMicrotasks(n = 30): Promise<void> {
  for (let i = 0; i < n; i++) await Promise.resolve();
}

describe("card K: rotation-aware cookie merge (E-CR1, B4)", () => {
  const cookieLine = (channel: FakeCdpChannel, id: string): string | undefined => {
    const r = replyFor(channel, id);
    expect(r.method).toBe("Fetch.continueRequest");
    const h = ((r.params as { headers?: Array<{ name: string; value: string }> }).headers ?? []).filter((x) => x.name.toLowerCase() === "cookie");
    expect(h.length).toBeLessThanOrEqual(1);
    return h[0]?.value;
  };
  const get = (paused: ReturnType<typeof setup>["paused"], cookie?: string) =>
    paused(`https://${HOST}/`, cookie === undefined ? {} : { headers: { Cookie: cookie } });

  it("an anonymous same-named cookie set before the grant: ours still wins on every request", async () => {
    const { channel, paused } = setup([COOKIE]);
    for (let i = 0; i < 3; i++) {
      expect(cookieLine(channel, await get(paused, "session=anon-0001; t=1"))).toBe(`session=${COOKIE_VALUE}; t=1`);
    }
  });

  it("rotation: once the jar holds a value other than the remembered one and ours, the jar's pair is sent (and thereafter)", async () => {
    const { channel, paused } = setup([COOKIE]);
    expect(cookieLine(channel, await get(paused, "session=anon-0001"))).toBe(`session=${COOKIE_VALUE}`);
    expect(cookieLine(channel, await get(paused, "session=rotated-0002; t=1"))).toBe("session=rotated-0002; t=1");
    expect(cookieLine(channel, await get(paused, "session=rotated-0003"))).toBe("session=rotated-0003");
  });

  it("rotation from absent: no jar cookie at the first request, then the site sets one", async () => {
    const { channel, paused } = setup([COOKIE]);
    expect(cookieLine(channel, await get(paused))).toBe(`session=${COOKIE_VALUE}`);
    expect(cookieLine(channel, await get(paused, "session=site-set-0002"))).toBe("session=site-set-0002");
  });

  it("the jar echoing our own value is not a rotation", async () => {
    const { channel, paused } = setup([COOKIE]);
    await get(paused);
    expect(cookieLine(channel, await get(paused, `session=${COOKIE_VALUE}`))).toBe(`session=${COOKIE_VALUE}`);
    expect(cookieLine(channel, await get(paused, "session=x-other"))).toBe("session=x-other");
  });

  it("sticky: rotation back to the remembered value keeps the jar's pair; a jar without the name gets no pair at all (the vault value is retired)", async () => {
    const { channel, paused } = setup([COOKIE]);
    await get(paused, "session=anon-0001");
    await get(paused, "session=rotated-0002");
    expect(cookieLine(channel, await get(paused, "session=anon-0001"))).toBe("session=anon-0001");
    expect(cookieLine(channel, await get(paused, "t=1"))).toBe("t=1");
    expect(cookieLine(channel, await get(paused))).toBe(undefined);
    expect(JSON.stringify(channel.sends.slice(-3))).not.toContain(COOKIE_VALUE);
  });

  it("several names are tracked independently", async () => {
    const CSRF = { name: "csrf", value: "dummy-csrf-value-0001", kind: "cookie" as const };
    const { channel, paused } = setup([COOKIE, CSRF]);
    await get(paused, "csrf=anon-csrf");
    expect(cookieLine(channel, await get(paused, "session=rotated-0002; csrf=anon-csrf"))).toBe(
      `csrf=dummy-csrf-value-0001; session=rotated-0002`,
    );
  });

  it("the memory is per grant: a new grant id starts afresh", async () => {
    const { channel, paused, holder } = setup([COOKIE]);
    await get(paused, "session=anon-0001");
    await get(paused, "session=rotated-0002");
    holder.purge("grant-1", "revoked");
    holder.hold("grant-2", { host: HOST, fields: [COOKIE], leaseSeconds: 15 });
    expect(cookieLine(channel, await get(paused, "session=rotated-0002"))).toBe(`session=${COOKIE_VALUE}`);
  });

  it("the memory is dropped when the grant ends: the same grant id held again starts afresh", async () => {
    const { channel, paused, holder } = setup([COOKIE]);
    await get(paused, "session=anon-0001");
    await get(paused, "session=rotated-0002");
    holder.purge("grant-1", "revoked");
    // A request while no grant is live drops the ended grant's memory.
    await paused("https://other.test/");
    holder.hold("grant-1", { host: HOST, fields: [COOKIE], leaseSeconds: 15 });
    expect(cookieLine(channel, await get(paused, "session=rotated-0002"))).toBe(`session=${COOKIE_VALUE}`);
  });

  it("a refused request (cross-site, over budget, unsafe) leaves the memory untouched", async () => {
    const { channel, paused } = setup([COOKIE]);
    await paused(`https://${HOST}/`, { headers: { Cookie: "session=early-0001", Origin: "https://evil.test" } });
    await paused(`https://${HOST}/`, { headers: { Cookie: "session=early-0001\r\nX: 1" } });
    // The first injected request is this one: its jar value is remembered.
    expect(cookieLine(channel, await get(paused, "session=anon-0001"))).toBe(`session=${COOKIE_VALUE}`);
    expect(cookieLine(channel, await get(paused, "session=early-0001"))).toBe("session=early-0001");
  });

  it("no remembered value ever appears in a frame, a report or an audit line", async () => {
    const reports: string[] = [];
    const channel = new FakeCdpChannel();
    const holder = new SecretHolder({
      now: () => T0,
      checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
      onPurge: () => {},
      setTimer: () => ({}),
      clearTimer: () => {},
    });
    holder.hold("g", { host: HOST, fields: [COOKIE], leaseSeconds: 15 });
    const injector = createInjector({ holder, channel, report: (c) => reports.push(c) });
    const p = (id: string, cookie: string) =>
      injector.onRequestPaused({
        method: "Fetch.requestPaused",
        params: { requestId: id, request: { url: `https://${HOST}/`, method: "GET", headers: { Cookie: cookie } }, resourceType: "Document" },
      });
    await p("a", "session=remembered-anon-01");
    await p("b", "session=rotated-0002");
    await p("c", "session=rotated-0003");
    expect(JSON.stringify(channel.sends)).not.toContain("remembered-anon-01");
    expect(JSON.stringify(reports)).not.toContain("remembered-anon-01");
  });

  it("the held-value backstop still works, and a rotated value is not a held value", async () => {
    const { channel, paused } = setup([COOKIE]);
    await get(paused, "session=anon-0001");
    await get(paused, "session=rotated-0002");
    untouched(channel, await paused("https://api.example.com/", { headers: { Cookie: "session=rotated-0002" } }));
    const leak = await paused("https://other.test/", { headers: { Cookie: `session=${COOKIE_VALUE}` } });
    expect(replyFor(channel, leak)).toEqual({ method: "Fetch.failRequest", params: { requestId: leak, errorReason: "BlockedByClient" } });
  });
});

describe("injector: errors are fixed text", () => {
  it("onRequestPaused never rejects, even when every CDP reply fails, and reports only fixed codes", async () => {
    const reports: string[] = [];
    const now = T0;
    const channel = new FakeCdpChannel();
    const holder = new SecretHolder({
      now: () => now,
      checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
      onPurge: () => {},
      setTimer: () => ({}),
      clearTimer: () => {},
    });
    holder.hold("g", { host: HOST, fields: [HEADER, COOKIE], leaseSeconds: 15 });
    const injector = createInjector({ holder, channel, report: (code) => reports.push(code) });
    for (const m of ["Fetch.continueRequest", "Fetch.failRequest"]) {
      channel.reply(m, { error: new Error(`CDP-TEXT-${m} ${HEADER_VALUE}`) });
    }
    await expect(
      injector.onRequestPaused({
        method: "Fetch.requestPaused",
        params: { requestId: "r1", request: { url: `https://${HOST}/`, method: "GET", headers: {} }, resourceType: "Document" },
      }),
    ).resolves.toBeUndefined();
    await expect(
      injector.onRequestPaused({
        method: "Fetch.requestPaused",
        params: { requestId: "r2", request: { url: "https://other.test/", method: "GET", headers: {} }, resourceType: "Document" },
      }),
    ).resolves.toBeUndefined();
    expect(reports.length).toBeGreaterThan(0);
    for (const r of reports) expect(Object.keys(BROWSER_TEXTS)).toContain(r);
  });

  it.each([
    ["undefined", undefined],
    ["a string", "Fetch.requestPaused"],
    ["no params", { method: "Fetch.requestPaused" }],
    ["no requestId", { method: "Fetch.requestPaused", params: { request: { url: `https://${HOST}/` } } }],
    ["another event", { method: "Network.requestWillBeSent", params: { requestId: "x" } }],
  ])("a malformed event (%s) sends nothing and does not throw", async (_n, e) => {
    const { channel, injector } = setup();
    await expect(injector.onRequestPaused(e)).resolves.toBeUndefined();
    expect(channel.sends).toEqual([]);
  });

  it("a paused request with no request object but a requestId is continued untouched", async () => {
    const { channel, injector } = setup();
    await injector.onRequestPaused({ method: "Fetch.requestPaused", params: { requestId: "r" } });
    expect(channel.sends).toEqual([{ method: "Fetch.continueRequest", params: { requestId: "r" } }]);
  });

  it("a response-stage pause is continued untouched, never injected", async () => {
    const { channel, injector } = setup();
    await injector.onRequestPaused({
      method: "Fetch.requestPaused",
      params: {
        requestId: "r",
        request: { url: `https://${HOST}/`, method: "GET", headers: {} },
        resourceType: "Document",
        responseStatusCode: 200,
      },
    });
    expect(channel.sends).toEqual([{ method: "Fetch.continueRequest", params: { requestId: "r" } }]);
  });
});

describe("FakeCdpChannel", () => {
  it("is armed by default and the flag is writable (fix 1)", () => {
    const c = new FakeCdpChannel();
    expect(c.interceptionArmed).toBe(true);
    c.interceptionArmed = false;
    expect(c.interceptionArmed).toBe(false);
  });

  it("a queued once reply is used before a persistent one (fix 15)", async () => {
    const c = new FakeCdpChannel();
    c.reply("X.y", { result: "persistent" });
    c.reply("X.y", { result: "once", once: true });
    expect(await c.send("X.y")).toBe("once");
    expect(await c.send("X.y")).toBe("persistent");
    expect(await c.send("X.y")).toBe("persistent");
  });
});

afterEach(() => {
  vi.useRealTimers();
});

const DEFAULT_FILTER = [{ type: "browser", exclude: true }, { type: "tab", exclude: true }, {}];

describe("armInterception (fix 2)", () => {
  function armable() {
    const c = new FakeCdpChannel();
    c.reply("Target.createTarget", { result: { targetId: "fresh" }, once: true });
    c.reply("Target.getTargets", {
      result: {
        targetInfos: [
          { targetId: "page-0", type: "page", url: "https://x.test/" },
          { targetId: "fresh", type: "page", url: "about:blank" },
          { targetId: "worker-0", type: "service_worker", url: "https://x.test/sw.js" },
        ],
      },
      once: true,
    });
    c.reply("Target.getTargets", { result: { targetInfos: [{ targetId: "fresh", type: "page", url: "about:blank" }] }, once: true });
    return c;
  }

  it("enables Fetch first, opens a fresh page, closes every other target, and confirms only it remains", async () => {
    const c = armable();
    await expect(armInterception(c)).resolves.toBe(true);
    expect(c.sends).toEqual([
      { method: "Fetch.enable", params: { patterns: [{ urlPattern: "*", requestStage: "Request" }] } },
      { method: "Target.createTarget", params: { url: "about:blank" } },
      { method: "Target.getTargets", params: { filter: DEFAULT_FILTER } },
      { method: "Target.closeTarget", params: { targetId: "page-0" } },
      { method: "Target.closeTarget", params: { targetId: "worker-0" } },
      { method: "Target.getTargets", params: { filter: DEFAULT_FILTER } },
    ]);
    // Fix round 2 (sec-g R1-2): the protocol's default filter, passed explicitly.
    expect(TARGET_FILTER).toEqual(DEFAULT_FILTER);
  });

  it("Fetch.enable rejecting → false and nothing else is sent", async () => {
    const c = armable();
    c.reply("Fetch.enable", { error: new Error("CDP-TEXT") });
    await expect(armInterception(c)).resolves.toBe(false);
    expect(c.sends.map((s) => s.method)).toEqual(["Fetch.enable"]);
  });

  it("Fetch.enable hanging → false after the deadline, nothing else is sent", async () => {
    vi.useFakeTimers();
    const c = armable();
    c.reply("Fetch.enable", { hang: true });
    const p = armInterception(c);
    await vi.advanceTimersByTimeAsync(ENABLE_TIMEOUT_MS);
    await expect(p).resolves.toBe(false);
    expect(c.sends.map((s) => s.method)).toEqual(["Fetch.enable"]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each([
    ["no targetId", {}],
    ["an empty targetId", { targetId: "" }],
    ["a numeric targetId", { targetId: 7 }],
  ])("createTarget answering %s → false", async (_n, result) => {
    const c = new FakeCdpChannel();
    c.reply("Target.createTarget", { result });
    await expect(armInterception(c)).resolves.toBe(false);
    expect(c.sends.map((s) => s.method)).toEqual(["Fetch.enable", "Target.createTarget"]);
  });

  it("a closeTarget rejecting is ignored when the target is gone on the next poll → true (R1-1)", async () => {
    const c = armable();
    c.reply("Target.closeTarget", { error: new Error("Specified target doesn't support closing"), once: true });
    await expect(armInterception(c)).resolves.toBe(true);
    expect(c.sends.filter((s) => s.method === "Target.closeTarget")).toHaveLength(2);
  });

  it("a page that closes late: the list shows it twice, then only the fresh page → true (R1-1)", async () => {
    vi.useFakeTimers();
    const c = new FakeCdpChannel();
    c.reply("Target.createTarget", { result: { targetId: "fresh" } });
    const both = { result: { targetInfos: [{ targetId: "page-0" }, { targetId: "fresh" }] }, once: true as const };
    c.reply("Target.getTargets", both).reply("Target.getTargets", both).reply("Target.getTargets", both);
    c.reply("Target.getTargets", { result: { targetInfos: [{ targetId: "fresh" }] } });
    const p = armInterception(c);
    await vi.advanceTimersByTimeAsync(ARM_POLL_MS * 2);
    await expect(p).resolves.toBe(true);
    expect(c.sends.filter((s) => s.method === "Target.getTargets")).toHaveLength(4);
    expect(c.sends.filter((s) => s.method === "Target.closeTarget")).toHaveLength(1);
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each([
    ["still holds a pre-existing target", [{ targetId: "fresh" }, { targetId: "page-0" }]],
    ["is missing the fresh page", [{ targetId: "other" }]],
    ["is empty", []],
    ["is malformed", "x"],
  ])("a list that %s until the deadline → false, no timer left (R1-1)", async (_n, targetInfos) => {
    vi.useFakeTimers();
    expect(ARM_SETTLE_MS).toBeLessThanOrEqual(ENABLE_TIMEOUT_MS);
    const c = new FakeCdpChannel();
    c.reply("Target.createTarget", { result: { targetId: "fresh" } });
    c.reply("Target.getTargets", { result: { targetInfos: [{ targetId: "fresh" }] }, once: true });
    c.reply("Target.getTargets", { result: { targetInfos } });
    let settled: boolean | undefined;
    const p = armInterception(c).then((v) => (settled = v));
    await vi.advanceTimersByTimeAsync(ARM_SETTLE_MS - ARM_POLL_MS);
    expect(settled).toBeUndefined();
    await vi.advanceTimersByTimeAsync(ARM_POLL_MS);
    await p;
    expect(settled).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("a malformed getTargets answer → false", async () => {
    const c = new FakeCdpChannel();
    c.reply("Target.createTarget", { result: { targetId: "fresh" } });
    c.reply("Target.getTargets", { result: { targetInfos: "x" } });
    await expect(armInterception(c)).resolves.toBe(false);
  });
});

describe("enableInterception deadline (fix 4)", () => {
  it("a hanging Fetch.enable rejects with INTERCEPT_UNAVAILABLE after ENABLE_TIMEOUT_MS and clears its timer", async () => {
    vi.useFakeTimers();
    expect(ENABLE_TIMEOUT_MS).toBe(10_000);
    const c = new FakeCdpChannel();
    c.reply("Fetch.enable", { hang: true });
    const p = enableInterception(c).then(
      () => "resolved",
      (e: unknown) => e,
    );
    await vi.advanceTimersByTimeAsync(ENABLE_TIMEOUT_MS - 1);
    expect(vi.getTimerCount()).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    const e = await p;
    expect(e).toBeInstanceOf(BrowserError);
    expect((e as BrowserError).code).toBe("INTERCEPT_UNAVAILABLE");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("a prompt answer clears the timer", async () => {
    vi.useFakeTimers();
    const c = new FakeCdpChannel();
    await enableInterception(c);
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe("inCookieScope (fix 5; card S: Public Suffix List)", () => {
  it.each([
    // The grant's registrable domain and every host under it.
    ["example.com", "app.example.com", true],
    ["api.example.com", "app.example.com", true],
    ["x.app.example.com", "app.example.com", true],
    ["app.example.com", "app.example.com", false],
    ["evil-example.com", "app.example.com", false],
    ["example.com.evil.test", "app.example.com", false],
    ["com", "app.example.com", false],
    // A multi-label public suffix (ICANN): siblings under it are other sites now.
    ["other.com.au", "example.com.au", false],
    ["a.example.com.au", "example.com.au", true],
    ["example.com.au", "a.example.com.au", true],
    ["com.au", "example.com.au", false],
    // Shared hosting (PRIVATE section): separate sites.
    ["bar.github.io", "foo.github.io", false],
    ["github.io", "foo.github.io", false],
    ["x.foo.github.io", "foo.github.io", true],
    // Wildcard and exception rules (*.kobe.jp, !city.kobe.jp).
    ["y.foo.kobe.jp", "x.foo.kobe.jp", false],
    ["a.x.foo.kobe.jp", "x.foo.kobe.jp", true],
    ["foo.kobe.jp", "x.foo.kobe.jp", false],
    ["city.kobe.jp", "www.city.kobe.jp", true],
    ["other.city.kobe.jp", "www.city.kobe.jp", true],
    ["foo.kobe.jp", "www.city.kobe.jp", false],
    // An unlisted TLD: the default rule `*` (Chromium parity).
    ["b.zzunlisted", "a.b.zzunlisted", true],
    ["c.b.zzunlisted", "a.b.zzunlisted", true],
    ["z.zzunlisted", "a.b.zzunlisted", false],
    ["b.example", "a.b.example", true],
    // A grant host that is itself a public suffix: Chrome keeps its cookies
    // host-only, so no other host shares them.
    ["x.github.io", "github.io", false],
    ["x.intranet", "intranet", false],
    ["a.b.intranet", "intranet", false],
    ["y.kobe.jp", "foo.kobe.jp", false],
    ["intranet2", "intranet", false],
    // A host under a deeper suffix inside the grant's registrable domain still
    // domain-matches a cookie set for that domain: limited (over-block).
    ["bucket.s3.amazonaws.com", "app.amazonaws.com", true],
    // IP literals.
    ["10.0.0.2", "10.0.0.1", false],
    ["x.10.0.0.1", "10.0.0.1", false],
    ["a.b", "[::1]", false],
    // Trailing dots on the request host (bare form keeps any second dot):
    // compared without them, so the scope over-blocks rather than misses.
    ["api.example.com.", "app.example.com", true],
    ["example.com.", "app.example.com", true],
    ["other.com.au.", "example.com.au", false],
    // A request host the list cannot classify, under the grant's registrable domain.
    ["a$b.example.com", "app.example.com", true],
  ])("%s in the cookie scope of %s → %s", (req, grant, want) => {
    expect(inCookieScope(req, grant)).toBe(want);
  });

  it.each([
    // A grant host the list cannot classify (not an IP): fail closed, every
    // host under a suffix of it with at least two labels is limited.
    ["x.example.com", "a$b.example.com", true],
    ["example.com", "a$b.example.com", true],
    ["other.test", "a$b.example.com", false],
  ])("unclassifiable grant host: %s in the scope of %s → %s (fail closed)", (req, grant, want) => {
    expect(inCookieScope(req, grant)).toBe(want);
  });
});

describe("cookie-scope limits (fix 5)", () => {
  it.each([
    ["https://example.com/", "POST", "BlockedByClient"],
    ["https://api.example.com/", "POST", "BlockedByClient"],
    ["https://x.app.example.com/", "POST", "BlockedByClient"],
    ["http://api.example.com/", "GET", "BlockedByClient"],
    ["https://api.example.com:8443/", "GET", "BlockedByClient"],
  ])("%s %s → failed %s", async (url, method, reason) => {
    const { channel, paused } = setup([HEADER, COOKIE]);
    const id = await paused(url, { method });
    expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: reason } });
    expect(JSON.stringify(channel.sends)).not.toContain(HEADER_VALUE);
  });

  it("a scoped WebSocket handshake is failed", async () => {
    const { channel, paused } = setup([COOKIE]);
    const id = await paused("https://api.example.com/ws", { resourceType: "WebSocket" });
    expect(replyFor(channel, id).method).toBe("Fetch.failRequest");
  });

  it("a scoped GET is continued untouched: no headers, no cookie", async () => {
    const { channel, paused } = setup([HEADER, COOKIE]);
    const id = await paused("https://api.example.com/");
    untouched(channel, id);
    expect(sentCookieSetter(channel)).toBe(false);
  });

  it.each(["https://evil-example.com/", "https://example.com.evil.test/"])("%s is outside the scope: POST untouched", async (url) => {
    const { channel, paused } = setup([HEADER, COOKIE]);
    const id = await paused(url, { method: "POST" });
    untouched(channel, id);
  });

  it("a grant under a shared public suffix no longer limits other sites under it (card S), but still limits its own subdomains", async () => {
    const { channel, paused } = setup([COOKIE], { host: "example.com.au" });
    const other = await paused("https://other.com.au/", { method: "POST" });
    untouched(channel, other);
    const own = await paused("https://api.example.com.au/", { method: "POST" });
    expect(replyFor(channel, own)).toEqual({ method: "Fetch.failRequest", params: { requestId: own, errorReason: "BlockedByClient" } });
  });

  it("a request host with a second trailing dot under the grant's domain is limited (bare form keeps it)", async () => {
    const { channel, paused } = setup([COOKIE]);
    const id = await paused("https://api.example.com../", { method: "GET" });
    expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "BlockedByClient" } });
  });

  it("a scoped request whose grant no longer passes use → AccessDenied and close", async () => {
    const { channel, checkGrant, paused, advance } = setup([COOKIE]);
    checkGrant.mockResolvedValue({ valid: false, leaseSeconds: 15 });
    advance(15_000);
    const id = await paused("https://api.example.com/");
    expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "AccessDenied" } });
    expect(channel.closed).toBe(true);
  });

  it("scoped GETs do not spend the grant's budget", async () => {
    const { channel, paused } = setup([HEADER]);
    for (let i = 0; i < 5; i++) await paused(`https://api.example.com/${i}`);
    for (let i = 0; i < MAX_REQUESTS_PER_GRANT; i++) {
      const id = await paused(`https://${HOST}/${i}`);
      expect(replyFor(channel, id).method).toBe("Fetch.continueRequest");
    }
  });
});

describe("cross-site refusal for header and cookie grants (fix 6; header-only cookies)", () => {
  it.each([
    ["isSameSite false", { isSameSite: false }],
    ["Origin of another site", { headers: { Origin: "https://evil.test" } }],
    ["origin null", { headers: { origin: "null" } }],
    ["Origin with a port", { headers: { Origin: `https://${HOST}:443` } }],
  ])("a header grant with %s is failed, nothing attached, budget unchanged", async (_n, o) => {
    const { channel, paused } = setup([HEADER, COOKIE]);
    const id = await paused(`https://${HOST}/`, o);
    expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "BlockedByClient" } });
    expect(JSON.stringify(channel.sends)).not.toContain(HEADER_VALUE);
    expect(sentCookieSetter(channel)).toBe(false);
  });

  it("a refused cross-site request does not spend the budget", async () => {
    const { channel, paused } = setup([HEADER]);
    for (let i = 0; i < 3; i++) await paused(`https://${HOST}/x`, { isSameSite: false });
    for (let i = 0; i < MAX_REQUESTS_PER_GRANT; i++) {
      const id = await paused(`https://${HOST}/${i}`);
      expect(replyFor(channel, id).method).toBe("Fetch.continueRequest");
    }
  });

  it.each([
    ["the exact Origin", { headers: { Origin: `https://${HOST}` } }],
    ["isSameSite true", { isSameSite: true }],
    ["no signal", {}],
  ])("a header grant with %s is injected", async (_n, o) => {
    const { channel, paused } = setup([HEADER]);
    const id = await paused(`https://${HOST}/`, o);
    expect(JSON.stringify(replyFor(channel, id).params)).toContain(HEADER_VALUE);
  });

  it.each([
    ["isSameSite false", { isSameSite: false }],
    ["Origin of another site", { headers: { Origin: "https://evil.test" } }],
    ["origin null", { headers: { origin: "null" } }],
  ])("a cookie-only grant with %s is failed too (SameSite no longer guards it), no cookie, budget unchanged", async (_n, o) => {
    const { channel, paused } = setup([COOKIE]);
    const id = await paused(`https://${HOST}/`, o);
    expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "BlockedByClient" } });
    expect(JSON.stringify(channel.sends)).not.toContain(COOKIE_VALUE);
    for (let i = 0; i < MAX_REQUESTS_PER_GRANT; i++) {
      const ok = await paused(`https://${HOST}/${i}`);
      expect(replyFor(channel, ok).method).toBe("Fetch.continueRequest");
    }
  });
});

describe("method override and held-value backstop (fix 7)", () => {
  it.each(["X-HTTP-Method-Override", "x-method-override", "X-Http-Method"])(
    "a GET carrying %s to the granted host is failed",
    async (name) => {
      const { channel, paused } = setup([HEADER, COOKIE]);
      const id = await paused(`https://${HOST}/`, { headers: { [name]: "DELETE" } });
      expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "BlockedByClient" } });
      expect(sentCookieSetter(channel)).toBe(false);
    },
  );

  it("a GET carrying a method override to a scoped sibling is failed", async () => {
    const { channel, paused } = setup([COOKIE]);
    const id = await paused("https://api.example.com/", { headers: { "X-HTTP-Method-Override": "DELETE" } });
    expect(replyFor(channel, id).method).toBe("Fetch.failRequest");
  });

  it.each([
    ["the held header value", { "X-Leak": `pre-${HEADER_VALUE}-post` }],
    ["the held cookie value in a Cookie header", { Cookie: `a=b; session=${COOKIE_VALUE}` }],
  ])("an unmatched host whose paused headers carry %s is failed", async (_n, headers) => {
    const { channel, paused } = setup([HEADER, COOKIE]);
    const id = await paused("https://other.test/", { headers });
    expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "BlockedByClient" } });
  });

  it("a scoped sibling whose paused headers carry a held value is failed", async () => {
    const { channel, paused } = setup([HEADER]);
    const id = await paused("https://api.example.com/", { headers: { "X-Leak": HEADER_VALUE } });
    expect(replyFor(channel, id).method).toBe("Fetch.failRequest");
  });

  it("an unparseable URL whose headers carry a held value is failed", async () => {
    const { channel, paused } = setup([HEADER]);
    const id = await paused("not a url", { headers: { "X-Leak": HEADER_VALUE } });
    expect(replyFor(channel, id).method).toBe("Fetch.failRequest");
  });

  it("the same request with no grant live is continued untouched", async () => {
    const { channel, paused } = setup([HEADER], { hold: false });
    const id = await paused("https://other.test/", { headers: { "X-Leak": HEADER_VALUE } });
    untouched(channel, id);
  });
});

describe("rejected continue (fix 8)", () => {
  it("a rejected continueRequest is followed by one failRequest(Failed) on the same session, one report", async () => {
    const reports: string[] = [];
    const channel = new FakeCdpChannel();
    const holder = new SecretHolder({
      now: () => T0,
      checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
      onPurge: () => {},
      setTimer: () => ({}),
      clearTimer: () => {},
    });
    const injector = createInjector({ holder, channel, report: (c) => reports.push(c) });
    channel.reply("Fetch.continueRequest", { error: new Error("x"), once: true });
    await injector.onRequestPaused({
      method: "Fetch.requestPaused",
      sessionId: "S1",
      params: { requestId: "r", request: { url: "https://other.test/", method: "GET", headers: {} } },
    });
    expect(channel.sends).toEqual([
      { method: "Fetch.continueRequest", params: { requestId: "r" }, sessionId: "S1" },
      { method: "Fetch.failRequest", params: { requestId: "r", errorReason: "Failed" }, sessionId: "S1" },
    ]);
    expect(reports).toEqual(["PAUSED_REPLY_FAILED"]);
  });

  it("both rejecting: two sends, one report, and onRequestPaused resolves", async () => {
    const reports: string[] = [];
    const channel = new FakeCdpChannel();
    const holder = new SecretHolder({
      now: () => T0,
      checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
      onPurge: () => {},
      setTimer: () => ({}),
      clearTimer: () => {},
    });
    const injector = createInjector({ holder, channel, report: (c) => reports.push(c) });
    channel.reply("Fetch.continueRequest", { error: new Error("x") });
    channel.reply("Fetch.failRequest", { error: new Error("y") });
    await expect(
      injector.onRequestPaused({
        method: "Fetch.requestPaused",
        params: { requestId: "r", request: { url: "https://other.test/", method: "GET", headers: {} } },
      }),
    ).resolves.toBeUndefined();
    expect(channel.sends.map((s) => s.method)).toEqual(["Fetch.continueRequest", "Fetch.failRequest"]);
    expect(reports).toEqual(["PAUSED_REPLY_FAILED"]);
  });

  it("a rejected failRequest is reported and not retried", async () => {
    const reports: string[] = [];
    const { channel } = setup();
    const holder = new SecretHolder({
      now: () => T0,
      checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
      onPurge: () => {},
      setTimer: () => ({}),
      clearTimer: () => {},
    });
    holder.hold("g", { host: HOST, fields: [HEADER], leaseSeconds: 15 });
    const injector = createInjector({ holder, channel, report: (c) => reports.push(c) });
    channel.reply("Fetch.failRequest", { error: new Error("y") });
    await injector.onRequestPaused({
      method: "Fetch.requestPaused",
      params: { requestId: "r", request: { url: `https://${HOST}/`, method: "POST", headers: {} } },
    });
    expect(channel.sends.map((s) => s.method)).toEqual(["Fetch.failRequest"]);
    expect(reports).toEqual(["PAUSED_REPLY_FAILED"]);
  });
});

describe("CORS preflights and same-site Origins (x.com: posts load from api.x.com)", () => {
  const preflight = { method: "OPTIONS", headers: { "Access-Control-Request-Method": "GET", Origin: "https://www.example.com" } };

  it.each([
    ["the granted host", `https://${HOST}/i/api`],
    ["a host in the grant's cookie scope", "https://api.example.com/graphql"],
  ])("a CORS preflight to %s is continued untouched: no credential, budget unchanged", async (_n, url) => {
    const { channel, paused } = setup([HEADER, COOKIE]);
    const id = await paused(url, preflight);
    untouched(channel, id);
    expect(JSON.stringify(channel.sends)).not.toContain(HEADER_VALUE);
    expect(JSON.stringify(channel.sends)).not.toContain(COOKIE_VALUE);
    for (let i = 0; i < MAX_REQUESTS_PER_GRANT; i++) {
      const ok = await paused(`https://${HOST}/${i}`);
      expect(replyFor(channel, ok).method).toBe("Fetch.continueRequest");
    }
  });

  it.each([
    ["no Access-Control-Request-Method", { method: "OPTIONS", headers: {} }],
    ["a held value in a header", { method: "OPTIONS", headers: { "Access-Control-Request-Method": "GET", "X-Echo": HEADER_VALUE } }],
    ["a method override", { method: "OPTIONS", headers: { "Access-Control-Request-Method": "GET", "X-HTTP-Method-Override": "DELETE" } }],
  ])("an OPTIONS with %s to the granted host is still failed", async (_n, o) => {
    const { channel, paused } = setup([HEADER, COOKIE]);
    const id = await paused(`https://${HOST}/`, o);
    expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "BlockedByClient" } });
  });

  it.each([
    ["the registrable domain", "https://example.com"],
    ["a sibling host", "https://www.example.com"],
  ])("an Origin on the granted site (%s) is not cross-site: the credential is attached", async (_n, origin) => {
    const { channel, paused } = setup([HEADER]);
    const id = await paused(`https://${HOST}/`, { headers: { Origin: origin } });
    expect(JSON.stringify(replyFor(channel, id).params)).toContain(HEADER_VALUE);
  });

  it.each([
    ["http on the site", "http://www.example.com"],
    ["a port on the site", "https://www.example.com:8443"],
    ["a lookalike suffix", "https://example.com.evil.test"],
    ["a lookalike prefix", "https://notexample.com"],
    ["userinfo", "https://user@www.example.com"],
    ["a path", "https://www.example.com/x"],
  ])("an Origin with %s is still cross-site: failed, nothing attached", async (_n, origin) => {
    const { channel, paused } = setup([HEADER]);
    const id = await paused(`https://${HOST}/`, { headers: { Origin: origin } });
    expect(replyFor(channel, id)).toEqual({ method: "Fetch.failRequest", params: { requestId: id, errorReason: "BlockedByClient" } });
    expect(JSON.stringify(channel.sends)).not.toContain(HEADER_VALUE);
  });
});
