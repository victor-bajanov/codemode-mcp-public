// S6b (card H, H-adj fix 14) — A lost browser socket ends the Browser Run
// session and every credential with it.
//
// Attacker: prompt-injected sandbox code, after an approved cookie release,
//   that makes the host lose its socket (a huge answer, a stalled browser, a
//   dropped connection) hoping the browser keeps running in Browser Run
//   beyond the host's checks. The vault cookie never enters the jar
//   (header-only cookies, owner decision 2026-12-08), but the session cookie
//   the site set in answer to the authenticated request does: page script
//   already on the granted host could keep using it with no method, budget
//   or lease check.
// Precondition: a cookie grant is live and the first allowed GET carried the
//   vault cookie in its Cookie header (the site's answer may have set its own
//   session cookie).
// Payloads: (a) the socket drops; (b) the browser stops answering, so the
//   10 s heartbeat times out; (c) a 17 MiB answer (refused unparsed) and then
//   a socket drop.
// Control: on every loss the holder purges every grant, the grant is revoked
//   at Papers Please (`releaseGrants(ids)`), and the Browser Run session is
//   deleted (`DELETE …/devtools/browser/<id>`) through `waitUntil`; the next
//   command acquires a new session. The session id is never in an answer,
//   error or audit line; nor is the value.
// Pre-fix reasoning: before fix round 1 a lost socket only purged the holder:
//   the old browser, its jar and all, lived on in Browser Run until its own
//   keep-alive (then 5 minutes), and its id was never known to the host.
//
// Dummy values only. No network.
import { afterEach, describe, expect, it, vi } from "vitest";
import type { TransportMeta } from "@local/scaffold";
import { createStubConsumerApi } from "@local/scaffold/secrets/testing";
import { createBrowserSession } from "../../transport";
import { ACCOUNT, TOKEN, fakeUpgrade, flush, sessionIdOf } from "../fake-browser-run";

const TITLE = "REFUTED: a lost browser socket leaves the Browser Run session, and the site-set cookies in its jar, running";
const HOST = "app.example.com";
const VALUE = "s6b-dummy-cookie-value-0006";
const CALLER = { principal: "user-1", sessionRef: "0123456789abcdef" };
const BASE = "https://cdp.browser.invalid";

const init = (body?: unknown): RequestInit => ({
  method: "POST",
  headers: { Authorization: `Bearer ${TOKEN}`, "x-browser-account-id": ACCOUNT },
  ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
});
const meta = (operationId: string, grantId?: string): TransportMeta => ({
  operationId,
  lookup: false,
  ...(grantId !== undefined ? { grantId } : {}),
});

afterEach(() => vi.useRealTimers());

async function armed() {
  const up = fakeUpgrade();
  const stub = createStubConsumerApi({
    entries: [{ ref: "entry-1", label: "Dummy", locators: [{ host: HOST, match: "exact" }] }],
    secrets: { "entry-1": { fields: [{ name: "sid", value: VALUE, kind: "cookie" }], leaseSeconds: 300 } },
  }).allowGrant("grant-1");
  const releaseGrants = vi.fn(async (_ids?: readonly string[]) => true);
  const gate = { checkGrant: async () => ({ valid: true, leaseSeconds: 300 }), releaseGrants } as never;
  const waits: Array<Promise<unknown>> = [];
  const audits: unknown[] = [];
  const s = createBrowserSession(
    {
      env: { VAULT: stub, APPROVALS: {} },
      gate,
      caller: () => ({ ...CALLER }),
      waitUntil: (p) => void waits.push(p),
      audit: (f) => void audits.push(f),
    },
    { fetch: up.fetch },
  );
  const texts: string[] = [];
  const r = await s.transport.send(`${BASE}/credentials/${HOST}/release`, init({ ref: "entry-1" }), meta("credentials.release", "grant-1"));
  texts.push(await r.text());
  expect(r.status).toBe(200);
  const ws = up.sockets[0]!;
  ws.deliver({
    method: "Fetch.requestPaused",
    params: { requestId: "first", request: { url: `https://${HOST}/`, method: "GET", headers: {} }, resourceType: "Document" },
  });
  await flush(30);
  const cont = ws.frames.find((f) => f.method === "Fetch.continueRequest");
  expect(cont?.params).toEqual({ requestId: "first", headers: [{ name: "Cookie", value: `sid=${VALUE}` }] });
  expect(ws.methods().some((m) => ["Storage.setCookies", "Network.setCookie", "Network.setCookies"].includes(m))).toBe(false);
  return { up, s, ws, waits, audits, texts, releaseGrants };
}

describe("S6b socket loss ends the Browser Run session", () => {
  for (const how of ["drop", "heartbeat", "huge-answer-then-drop"] as const) {
    it(`${TITLE} [${how}]`, async () => {
      if (how === "heartbeat") vi.useFakeTimers();
      const { up, s, ws, waits, audits, texts, releaseGrants } = await armed();
      if (how === "drop") {
        ws.drop();
      } else if (how === "heartbeat") {
        up.responder = (f) => (f.method === "Browser.getVersion" ? "hang" : undefined);
        await vi.advanceTimersByTimeAsync(20_000);
        vi.useRealTimers();
      } else {
        up.responder = (f) => (f.method === "Runtime.evaluate" ? "hang" : undefined);
        const p = s.transport.send(`${BASE}/cdp/Runtime.evaluate`, init({ expression: "'x'.repeat(40e6)" }), meta("cdp.Runtime.evaluate"));
        await flush(20);
        const id = ws.frames.at(-1)!.id;
        ws.deliver(`{"id":${id},"result":{"result":{"value":"${"x".repeat(17 * 1024 * 1024)}"}}}`);
        const r = await p;
        texts.push(await r.text());
        expect(r.status).toBe(502);
        ws.drop();
      }
      await flush(30);
      await Promise.all(waits);
      expect(s.holder.live()).toEqual([]);
      expect(up.deletes).toHaveLength(1);
      expect(up.deletes[0]!.url.endsWith(`/devtools/browser/${sessionIdOf(1)}`)).toBe(true);
      expect(releaseGrants).toHaveBeenCalledWith(["grant-1"]);
      up.responder = () => undefined;
      const next = await s.transport.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
      texts.push(await next.text());
      expect(next.status).toBe(200);
      expect(up.acquires).toHaveLength(2);
      const all = [...texts, JSON.stringify(audits)].join("\n");
      for (const id of up.sessionIds) expect(all).not.toContain(id);
      expect(all).not.toContain(VALUE);
    });
  }
});
