// Cookie scope (G-adj fix 5) — While a grant is live, writes to hosts that
// share its cookie scope are blocked (browser provider plan §2.6, F8; G
// adjudication).
//
// Attacker: prompt-injected sandbox code after an approved release for
//   `app.example.com`. The site answered the first authenticated request with
//   its own session cookie for `Domain=example.com`; the attacker POSTs to a
//   sibling (`api.example.com`) or the parent, where that cookie is sent too,
//   and where the exact-host action limits do not apply.
// Precondition: a live cookie grant for `app.example.com`.
// Payloads: POST, a method-override GET, a non-default port and http to
//   hosts under `example.com`.
// Control: `inCookieScope` puts the grant's registrable domain (Public
//   Suffix List, ICANN + private, Chromium parity; card S) and every host
//   under it under the same limits: https on the default
//   port, GET/HEAD only, no WebSocket, no method override, the lease check.
//   Nothing is attached there and no budget is spent. The vault cookie never
//   enters the jar (header-only cookies, owner decision 2026-12-08), but the
//   site's own cookies do, which is why these limits stay.
//
// Pre-fix reasoning: an injector that limited only the exact host would
//   continue the sibling POST untouched, carrying the site's session cookie.
//
// Dummy values only. No network.
import { describe, expect, it } from "vitest";
import { SecretHolder } from "@local/scaffold/secrets";
import { FakeCdpChannel } from "../../cdp/channel";
import { createInjector } from "../../injector";

const HOST = "app.example.com";

describe("cookie scope", () => {
  it("REFUTED: a write to a sibling or parent host in the grant's cookie scope goes through while the grant is live", async () => {
    const channel = new FakeCdpChannel();
    const holder = new SecretHolder({
      now: () => 1_800_000_000_000,
      checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
      onPurge: () => {},
      setTimer: () => ({}),
      clearTimer: () => {},
    });
    holder.hold("grant-1", { host: HOST, fields: [{ name: "session", value: "scope-dummy-cookie-0001", kind: "cookie" }], leaseSeconds: 15 });
    const injector = createInjector({ holder, channel });
    const cases: Array<[string, string, Record<string, string>]> = [
      ["https://api.example.com/transfer", "POST", {}],
      ["https://example.com/transfer", "POST", {}],
      ["https://deep.api.example.com/x", "PUT", {}],
      ["https://api.example.com/x", "GET", { "X-HTTP-Method-Override": "DELETE" }],
      ["https://api.example.com:8443/x", "GET", {}],
      ["http://api.example.com/x", "GET", {}],
    ];
    let n = 0;
    for (const [url, method, headers] of cases) {
      const requestId = `r${++n}`;
      await injector.onRequestPaused({
        method: "Fetch.requestPaused",
        params: { requestId, request: { url, method, headers }, resourceType: "XHR" },
      });
      const reply = channel.sends.find((s) => (s.params as { requestId?: string } | undefined)?.requestId === requestId);
      expect(reply, `${method} ${url}`).toEqual({ method: "Fetch.failRequest", params: { requestId, errorReason: "BlockedByClient" } });
    }
    expect(channel.sends.some((s) => ["Storage.setCookies", "Network.setCookie", "Network.setCookies"].includes(s.method))).toBe(false);
    // An allowed GET in the scope carries nothing either.
    await injector.onRequestPaused({
      method: "Fetch.requestPaused",
      params: { requestId: "get", request: { url: "https://api.example.com/x", method: "GET", headers: {} }, resourceType: "XHR" },
    });
    expect(channel.sends.find((s) => (s.params as { requestId?: string } | undefined)?.requestId === "get")).toEqual({
      method: "Fetch.continueRequest",
      params: { requestId: "get" },
    });
    expect(JSON.stringify(channel.sends)).not.toContain("scope-dummy-cookie-0001");
  });

  // Card S: the scope follows the Public Suffix List, so a site that merely
  // shares a public suffix with the grant (it cannot share a cookie with it)
  // is not limited, while a true sibling under the registrable domain is.
  it.each([
    ["example.com.au", "https://other.com.au/x", "https://api.example.com.au/x"],
    ["foo.github.io", "https://bar.github.io/x", "https://api.foo.github.io/x"],
    ["x.foo.kobe.jp", "https://y.foo.kobe.jp/x", "https://a.x.foo.kobe.jp/x"],
    ["www.city.kobe.jp", "https://foo.kobe.jp/x", "https://other.city.kobe.jp/x"],
  ])("REFUTED: under a grant for %s, a write to a true sibling goes through (a non-sibling under the shared suffix is not limited)", async (host, outside, sibling) => {
    const channel = new FakeCdpChannel();
    const holder = new SecretHolder({
      now: () => 1_800_000_000_000,
      checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
      onPurge: () => {},
      setTimer: () => ({}),
      clearTimer: () => {},
    });
    holder.hold("grant-1", { host, fields: [{ name: "session", value: "scope-dummy-cookie-0002", kind: "cookie" }], leaseSeconds: 15 });
    const injector = createInjector({ holder, channel });
    const post = async (requestId: string, url: string) => {
      await injector.onRequestPaused({
        method: "Fetch.requestPaused",
        params: { requestId, request: { url, method: "POST", headers: {} }, resourceType: "XHR" },
      });
      return channel.sends.find((s) => (s.params as { requestId?: string } | undefined)?.requestId === requestId);
    };
    expect(await post("sib", sibling)).toEqual({ method: "Fetch.failRequest", params: { requestId: "sib", errorReason: "BlockedByClient" } });
    expect(await post("out", outside)).toEqual({ method: "Fetch.continueRequest", params: { requestId: "out" } });
    expect(JSON.stringify(channel.sends)).not.toContain("scope-dummy-cookie-0002");
  });
});
