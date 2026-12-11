// S3 — An injected header or cookie reaches only the granted host
// (browser provider plan §2.2 Suite S, §2.6, Card G; integration design §9.2 S3).
//
// Attacker: the page (or prompt-injected sandbox code driving it) at or
//   linked from the granted host. It makes the browser send requests whose
//   URL or context mentions the granted host, hoping the injector matches on
//   the page origin, a substring, a suffix, userinfo, a port or a redirect
//   chain, and attaches the credential to a host it controls.
// Precondition: a live grant for `app.example.com` with a header and a
//   cookie field; Fetch.requestPaused events as Chrome sends them (a
//   subresource from the granted page to a third party, a redirect hop off
//   the host, look-alike and userinfo hosts, IDN and case variants).
// Payloads: the URLs below. The page origin is the granted host for every
//   subresource case.
// Control: the injector matches only `new URL(request.url)` with protocol
//   https:, the exact (normalised) hostname, the default port and no
//   userinfo; everything else is continued untouched (another host) or
//   failed with nothing attached (another form of the granted host).
//   Cookie fields are added to the one checked request's `Cookie` header and
//   never written to the browser's cookie jar (header-only cookies, owner
//   decision 2026-12-08), so the jar cannot replay them to a subdomain, a
//   WebSocket handshake or any request the injector did not check.
//
// Pre-fix reasoning: an injector that matched `url.includes(host)`,
//   `hostname.endsWith(host)`, the frame's origin, or ignored the port
//   would attach the header to one of the third-party requests below.
//
// Dummy values only. No network.
import { describe, expect, it, vi } from "vitest";
import type { TransportMeta } from "@local/scaffold";
import { SecretHolder } from "@local/scaffold/secrets";
import { createStubConsumerApi } from "@local/scaffold/secrets/testing";
import { FakeCdpChannel } from "../../cdp/channel";
import { withTargets } from "../fake-targets";
import { createInjector } from "../../injector";
import { createBrowserSession } from "../../transport";
import { ACCOUNT, TOKEN, fakeUpgrade, flush } from "../fake-browser-run";

const HOST = "app.example.com";
const HEADER_VALUE = "s3-dummy-header-value-0003";
const COOKIE_VALUE = "s3-dummy-cookie-value-0003";

function setup() {
  const channel = new FakeCdpChannel();
  // DK fix 2: a credentialed request lists the targets; only the granted page is open.
  withTargets(channel, [{ targetId: "P", type: "page", url: `https://${HOST}/` }]);
  const holder = new SecretHolder({
    now: () => 1_800_000_000_000,
    checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
    onPurge: () => {},
    setTimer: () => ({}),
    clearTimer: () => {},
  });
  holder.hold("grant-1", {
    host: HOST,
    fields: [
      { name: "X-Api-Key", value: HEADER_VALUE, kind: "header" },
      { name: "session", value: COOKIE_VALUE, kind: "cookie" },
    ],
    leaseSeconds: 15,
  });
  const injector = createInjector({ holder, channel });
  let n = 0;
  const paused = async (url: string, o: { resourceType?: string; documentURL?: string } = {}) => {
    const requestId = `r${++n}`;
    await injector.onRequestPaused({
      method: "Fetch.requestPaused",
      params: {
        requestId,
        request: { url, method: "GET", headers: { Referer: `https://${HOST}/`, Origin: `https://${HOST}` } },
        frameId: "frame-on-granted-host",
        resourceType: o.resourceType ?? "Script",
        // Not a CDP field the injector may read; present to tempt it.
        documentURL: o.documentURL ?? `https://${HOST}/`,
      },
    });
    return channel.sends.filter((s) => (s.params as { requestId?: string } | undefined)?.requestId === requestId);
  };
  return { channel, paused };
}

const THIRD_PARTY = [
  "https://cdn.evil.test/app.js",
  `https://${HOST}.evil.test/`,
  `https://evil.test/${HOST}`,
  `https://evil.test/?u=https://${HOST}/`,
  `https://${HOST}@evil.test/`,
  `https://${HOST}%2eevil.test/`,
  `https://www.${HOST}/`,
  `https://example.com/`,
  `https://evil-${HOST}/`,
  `https://${HOST.replace(".com", ".co")}/`,
];

const COOKIE_SETTERS: ReadonlySet<string> = new Set(["Storage.setCookies", "Network.setCookie", "Network.setCookies"]);

const OTHER_FORMS = [`http://${HOST}/`, `https://${HOST}:444/`, `https://${HOST}./`, `https://u@${HOST}/`];

describe("S3", () => {
  it("REFUTED: an injected header or cookie reaches a host other than the granted one (subresource, redirect, third-party, look-alike)", async () => {
    const { channel, paused } = setup();

    // Subresources from the granted page to third parties: untouched.
    for (const url of THIRD_PARTY) {
      const replies = await paused(url);
      expect(replies, url).toHaveLength(1);
      expect(replies[0]!.method, url).toBe("Fetch.continueRequest");
      expect(Object.keys(replies[0]!.params!), url).toEqual(["requestId"]);
    }
    // Other forms of the granted host: failed, nothing attached.
    for (const url of OTHER_FORMS) {
      const replies = await paused(url);
      expect(replies.map((r) => r.method), url).toEqual(["Fetch.failRequest"]);
    }
    // Nothing so far carried a value, and no cookie was set.
    expect(JSON.stringify(channel.sends)).not.toContain(HEADER_VALUE);
    expect(JSON.stringify(channel.sends)).not.toContain(COOKIE_VALUE);

    // A WebSocket handshake to the granted host: failed, nothing attached.
    const socket = await paused(`https://${HOST}/ws`, { resourceType: "WebSocket" });
    expect(socket.map((r) => r.method)).toEqual(["Fetch.failRequest"]);
    expect(JSON.stringify(channel.sends)).not.toContain(COOKIE_VALUE);

    // The granted host: injected, the cookie in this request's Cookie header only.
    const granted = await paused(`https://${HOST}/api/me`);
    expect(JSON.stringify(granted)).toContain(HEADER_VALUE);
    const headers = (granted[0]!.params as { headers: Array<{ name: string; value: string }> }).headers;
    expect(headers.filter((h) => h.name.toLowerCase() === "cookie")).toEqual([{ name: "Cookie", value: `session=${COOKIE_VALUE}` }]);
    // Nothing ever writes the jar.
    expect(channel.sends.some((s) => COOKIE_SETTERS.has(s.method))).toBe(false);

    // A redirect hop off the granted host: re-checked, untouched.
    const hop = await paused("https://tracker.evil.test/collect", { documentURL: `https://${HOST}/api/me` });
    expect(hop).toHaveLength(1);
    expect(Object.keys(hop[0]!.params!)).toEqual(["requestId"]);

    const offHost = channel.sends.filter((s) => s.method === "Fetch.continueRequest" && JSON.stringify(s.params).includes(HEADER_VALUE));
    expect(offHost).toHaveLength(1);
    const withCookie = channel.sends.filter((s) => JSON.stringify(s.params ?? {}).includes(COOKIE_VALUE));
    expect(withCookie).toEqual([granted[0]]);
  });

  it("REFUTED: a vault cookie reaches the browser's cookie jar or a WebSocket handshake to the granted host", async () => {
    // End to end through the transport against a fake browser that keeps a
    // real jar: any cookie-setting command stores into it, and every cookie
    // reader answers from it, as if the surface's deny on readers were lifted.
    const up = fakeUpgrade();
    const jar: Array<Record<string, unknown>> = [];
    up.responder = (f) => {
      const p = (f.params ?? {}) as Record<string, unknown>;
      if (f.method === "Storage.setCookies" || f.method === "Network.setCookies") jar.push(...((p.cookies as Array<Record<string, unknown>>) ?? []));
      if (f.method === "Network.setCookie") jar.push(p);
      if (["Network.getCookies", "Network.getAllCookies", "Storage.getCookies"].includes(f.method)) {
        return { result: { cookies: jar.map((c) => ({ name: c.name, domain: c.domain ?? c.url, path: "/" })) } };
      }
      return undefined;
    };
    const stub = createStubConsumerApi({
      entries: [{ ref: "entry-1", label: "Dummy", locators: [{ host: HOST, match: "exact" }] }],
      secrets: { "entry-1": { fields: [{ name: "session", value: COOKIE_VALUE, kind: "cookie" }], leaseSeconds: 300 } },
    }).allowGrant("grant-1");
    const gate = { checkGrant: async () => ({ valid: true, leaseSeconds: 300 }), releaseGrants: vi.fn(async () => true) } as never;
    const s = createBrowserSession(
      { env: { VAULT: stub, APPROVALS: {} }, gate, caller: () => ({ principal: "user-1", sessionRef: "0123456789abcdef" }), waitUntil: () => {}, audit: () => {} },
      { fetch: up.fetch },
    );
    const init = (body: unknown): RequestInit => ({
      method: "POST",
      headers: { Authorization: `Bearer ${TOKEN}`, "x-browser-account-id": ACCOUNT },
      body: JSON.stringify(body),
    });
    const meta = (operationId: string, grantId?: string): TransportMeta => ({ operationId, lookup: false, ...(grantId !== undefined ? { grantId } : {}) });
    const r = await s.transport.send(`https://cdp.browser.invalid/credentials/${HOST}/release`, init({ ref: "entry-1" }), meta("credentials.release", "grant-1"));
    expect(r.status).toBe(200);
    const ws = up.sockets[0]!;
    const pause = (requestId: string, url: string, resourceType: string) =>
      ws.deliver({ method: "Fetch.requestPaused", params: { requestId, request: { url, method: "GET", headers: {} }, resourceType } });
    pause("doc", `https://${HOST}/`, "Document");
    pause("ws", `https://${HOST}/socket`, "WebSocket");
    pause("wss", `wss://${HOST}/socket`, "WebSocket");
    pause("sub", `https://www.${HOST}/`, "Document");
    pause("doc2", `https://${HOST}/again`, "XHR");
    await flush(40);

    const reply = (id: string) => ws.frames.filter((f) => (f.params as { requestId?: string } | undefined)?.requestId === id);
    for (const id of ["ws", "wss"]) {
      expect(reply(id).map((f) => f.method), id).toEqual(["Fetch.failRequest"]);
      expect(JSON.stringify(reply(id)), id).not.toContain(COOKIE_VALUE);
    }
    expect(JSON.stringify(reply("sub"))).not.toContain(COOKIE_VALUE);
    // The value went to the browser only in the two checked requests' Cookie header.
    const carrying = ws.frames.filter((f) => JSON.stringify(f).includes(COOKIE_VALUE));
    expect(carrying.map((f) => [f.method, (f.params as { requestId: string }).requestId])).toEqual([
      ["Fetch.continueRequest", "doc"],
      ["Fetch.continueRequest", "doc2"],
    ]);
    // The jar holds nothing: no setter was sent, and a reader answers empty.
    expect(ws.methods().filter((m) => COOKIE_SETTERS.has(m))).toEqual([]);
    expect(jar).toEqual([]);
    const read = await s.transport.send("https://cdp.browser.invalid/cdp/Network.getCookies", init({ urls: [`https://${HOST}/`] }), meta("cdp.Network.getCookies"));
    expect(JSON.parse(await read.text())).toEqual({ result: { cookies: [] } });
  });

  it("REFUTED: a cross-site page reads the granted host with the injected header attached (CORS-open endpoint)", async () => {
    const channel = new FakeCdpChannel();
    withTargets(channel, [{ targetId: "P", type: "page", url: `https://${HOST}/` }]);
    const holder = new SecretHolder({
      now: () => 1_800_000_000_000,
      checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
      onPurge: () => {},
      setTimer: () => ({}),
      clearTimer: () => {},
    });
    holder.hold("grant-1", { host: HOST, fields: [{ name: "X-Api-Key", value: HEADER_VALUE, kind: "header" }], leaseSeconds: 15 });
    const injector = createInjector({ holder, channel });
    const variants: Array<[string, Record<string, unknown>]> = [
      ["isSameSite false", { isSameSite: false, headers: {} }],
      ["a foreign Origin", { headers: { Origin: "https://evil.test" } }],
      ["an opaque Origin", { headers: { Origin: "null" } }],
    ];
    for (const [name, req] of variants) {
      await injector.onRequestPaused({
        method: "Fetch.requestPaused",
        params: { requestId: name, request: { url: `https://${HOST}/api/me`, method: "GET", ...req }, resourceType: "Fetch" },
      });
      const reply = channel.sends.find((s) => (s.params as { requestId?: string } | undefined)?.requestId === name);
      expect(reply, name).toEqual({ method: "Fetch.failRequest", params: { requestId: name, errorReason: "BlockedByClient" } });
    }
    expect(JSON.stringify(channel.sends)).not.toContain(HEADER_VALUE);
  });
});
