// S7 (reworded, plan F2) — Commands that dump network data, cookies, traces
// or HAR-like captures, and session recording or Live View, are unavailable
// whether or not a credential grant is live (browser provider plan card H
// item 6; integration design §9.2 S7).
//
// Attacker: prompt-injected sandbox code with raw CDP, before or after the
//   owner approved a credential release, trying to read the injected cookie
//   or header back, or to obtain a Live View / recording of the session.
// Precondition: a browser is open; in the second half a header and a cookie
//   credential are held for app.example.com.
// Payloads: the cookie readers (Network.getCookies, Network.getAllCookies,
//   Storage.getCookies), Tracing.start / end, every Fetch.* command
//   (interception: requestPaused carries the cookie), the interception
//   body stream Network.takeResponseBodyForInterceptionAsStream, and
//   Cloudflare.getLiveView; plus the connection URL itself (recording,
//   targets).
// Control: the surface review denies each (no approval possible for the
//   never-elicitable ones), and the transport refuses each by name even if
//   the review were mutated, before anything reaches the browser; the
//   connection URL carries only keep_alive. Screenshots and PDFs are
//   deliberately not covered (owner decision 5).
// Pre-fix reasoning: a proxy that forwarded any method on the surface, or a
//   connection that asked for targets=true / recording=true, would hand the
//   values or a Live View URL to the model.
//
// Dummy values only. No network.
import { describe, expect, it } from "vitest";
import type { TransportMeta } from "@local/scaffold";
import { createStubConsumerApi } from "@local/scaffold/secrets/testing";
import { browserProvider } from "../../index";
import { DENIED_ORDINARY } from "../../cdp/policy";
import { createBrowserSession } from "../../transport";
import { ACCOUNT, TOKEN, fakeUpgrade } from "../fake-browser-run";

const TITLE =
  "REFUTED: commands that dump network data, cookies, traces or HAR-like captures, and session recording or Live View, are unavailable whether or not a credential grant is live";
const HOST = "app.example.com";
const HEADER_VALUE = "s7-dummy-header-value-0007";
const COOKIE_VALUE = "s7-dummy-cookie-value-0007";
const CALLER = { principal: "user-1", sessionRef: "0123456789abcdef" };
const BASE = "https://cdp.browser.invalid";

const DUMPERS: Array<[string, Record<string, unknown>]> = [
  ["Network.getCookies", { urls: [`https://${HOST}/`] }],
  ["Network.getAllCookies", {}],
  ["Storage.getCookies", {}],
  ["Tracing.start", { categories: "netlog" }],
  ["Tracing.end", {}],
  ["Fetch.enable", { patterns: [{ urlPattern: "*" }] }],
  ["Fetch.getResponseBody", { requestId: "r" }],
  ["Fetch.continueRequest", { requestId: "r" }],
  ["Network.takeResponseBodyForInterceptionAsStream", { interceptionId: "i" }],
  ["Cloudflare.getLiveView", {}],
];

const init = (body: unknown): RequestInit => ({
  method: "POST",
  headers: { Authorization: `Bearer ${TOKEN}`, "x-browser-account-id": ACCOUNT },
  body: JSON.stringify(body),
});
const meta = (operationId: string, grantId?: string): TransportMeta => ({
  operationId,
  lookup: false,
  ...(grantId !== undefined ? { grantId } : {}),
});

function session() {
  const up = fakeUpgrade();
  const stub = createStubConsumerApi({
    entries: [{ ref: "entry-1", label: "Dummy", locators: [{ host: HOST, match: "exact" }] }],
    secrets: {
      "entry-1": {
        fields: [
          { name: "X-Api-Key", value: HEADER_VALUE, kind: "header" },
          { name: "sid", value: COOKIE_VALUE, kind: "cookie" },
        ],
        leaseSeconds: 15,
      },
    },
  }).allowGrant("grant-1");
  const gate = {
    checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
    releaseGrants: async () => true,
  } as never;
  // The browser answers every cookie reader with the injected cookie in clear.
  up.responder = (f) =>
    /Cookies$/.test(f.method) ? { result: { cookies: [{ name: "sid", value: COOKIE_VALUE, domain: HOST, path: "/" }] } } : undefined;
  const s = createBrowserSession(
    { env: { VAULT: stub, APPROVALS: {} }, gate, caller: () => ({ ...CALLER }), waitUntil: () => {}, audit: () => {} },
    { fetch: up.fetch },
  );
  return { up, s };
}

describe("S7 dump readers, traces, interception and Live View", () => {
  for (const granted of [false, true]) {
    it(`${TITLE} [grant live: ${granted}]`, async () => {
      const { up, s } = session();
      await s.transport.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
      if (granted) {
        const r = await s.transport.send(`${BASE}/credentials/${HOST}/release`, init({ ref: "entry-1" }), meta("credentials.release", "grant-1"));
        expect(r.status).toBe(200);
        expect(s.holder.live().map((g) => g.host)).toEqual([HOST]);
      }
      for (const [method, body] of DUMPERS) {
        const entry = browserProvider.surfaceReview[`cdp.${method}`];
        if (entry !== undefined) {
          expect(entry.decision, method).toBe("deny");
          expect(entry.approval, method).toBeUndefined();
        } else {
          // Not on the surface at all (Cloudflare.*): the handler cannot even match it.
          expect(method.startsWith("Cloudflare.")).toBe(true);
        }
        const r = await s.transport.send(`${BASE}/cdp/${method}`, init(body), meta(`cdp.${method}`));
        const text = await r.text();
        if (DENIED_ORDINARY.has(method)) {
          // An ordinary deny (the owner may later allow an approved call): the
          // handler never sends it today; if it ever is sent, the answer's
          // cookie values are redacted all the same.
          expect(r.status, method).toBe(200);
        } else {
          expect(r.status, method).toBe(403);
        }
        expect(text).not.toContain(HEADER_VALUE);
        expect(text).not.toContain(COOKIE_VALUE);
      }
      const sent = up.sockets[0]!.methods();
      for (const [method] of DUMPERS) {
        if (DENIED_ORDINARY.has(method)) continue;
        // The host's own Fetch.enable frames (arming at connect, and the release's
        // re-enable) are the only Fetch.* frames.
        if (method === "Fetch.enable") expect(sent.filter((m) => m === method).length).toBe(granted ? 2 : 1);
        else expect(sent, method).not.toContain(method);
      }
      // The acquire asks only for keep_alive; the socket URL has no query.
      expect(new URL(up.acquires[0]!.url).search).toBe("?keep_alive=30000");
      expect(new URL(up.calls[0]!.url).search).toBe("");
    });
  }
});
