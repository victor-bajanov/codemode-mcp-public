// S2 (inject path) — No released value in console output, answers, reports
// or audit lines on the browser provider's release and injection paths
// (browser provider plan §2.2 Suite S, Card G; integration design §5.4, §9.2 S2).
//
// Attacker: anyone who can read the Worker's logs (Workers Logs, a Tail
//   Worker, Logpush) or the model reading an error. A `console.log(event)` of
//   a paused request after injection, or an error built from a failed
//   `Fetch.continueRequest` whose params carry the header value, would put
//   the credential where it is neither scrubbed nor access-controlled.
// Precondition: every `console` method is captured. The credential service
//   and the injector run end to end against the stub vault, a FakeCdpChannel
//   and a fake clock: release (header and cookie), injection (the cookie in
//   the paused request's Cookie header; nothing writes the jar), a refused
//   release, failing CDP replies whose error text embeds the value, a
//   revoked lease and the purge.
// Payloads: dummy values; CDP errors that carry the value.
// Control: the provider never calls `console`, builds no error from CDP or
//   request text, and audits/reports fixed keys only.
//
// Pre-fix reasoning: an injector that logged the merged headers, or reported
//   `String(err)` of a rejected `continueRequest`, puts the value into the
//   capture or the report list, and the assertion fails.
//
// Dummy values only. No network.
import { afterEach, describe, expect, it, vi } from "vitest";
import { SecretHolder, vaultClient } from "@local/scaffold/secrets";
import { createStubConsumerApi } from "@local/scaffold/secrets/testing";
import { FakeCdpChannel } from "../../cdp/channel";
import { withTargets } from "../fake-targets";
import { createCredentialService } from "../../credentials/flow";
import { createInjector } from "../../injector";

const T0 = 1_800_000_000_000;
const HOST = "app.example.com";
const HEADER_VALUE = "s2g-dummy-header-value-0002";
const COOKIE_VALUE = "s2g-dummy-cookie-value-0002";
const CALLER = { principal: "user-1", sessionRef: "0123456789abcdef" };

function capture(): { text: () => string; restore: () => void } {
  const lines: string[] = [];
  const spies = (Object.keys(console) as (keyof Console)[])
    .filter((k) => typeof console[k] === "function")
    .map((k) =>
      vi.spyOn(console, k as never).mockImplementation(((...args: unknown[]) => {
        lines.push(
          args.map((a) => (a instanceof Error ? `${a.message} ${a.stack}` : typeof a === "string" ? a : JSON.stringify(a))).join(" "),
        );
      }) as never),
    );
  return { text: () => lines.join("\n"), restore: () => spies.forEach((s) => s.mockRestore()) };
}

let cap: ReturnType<typeof capture> | undefined;
afterEach(() => cap?.restore());

describe("S2 (inject path)", () => {
  it("REFUTED: a released header or cookie value reaches console output, an answer, an audit line or an injector report", async () => {
    cap = capture();
    let now = T0;
    const stub = createStubConsumerApi({
      entries: [{ ref: "entry-1", version: "v1", label: "App", locators: [{ host: HOST, match: "exact" }] }],
      secrets: {
        "entry-1": {
          fields: [
            { name: "X-Api-Key", value: HEADER_VALUE, kind: "header" },
            { name: "session", value: COOKIE_VALUE, kind: "cookie" },
          ],
          leaseSeconds: 15,
        },
      },
    }).allowGrant("grant-1").allowGrant("grant-2");
    const vault = vaultClient({ VAULT: stub, APPROVALS: {} }, { caller: CALLER, now: () => now });
    const channel = new FakeCdpChannel();
    // Card D: the release closes blank pages and opens a fresh one; a stateful target model.
    withTargets(channel, [{ targetId: "FRESH", type: "page", url: "about:blank" }]);
    let valid = true;
    const holder = new SecretHolder({
      now: () => now,
      checkGrant: async () => ({ valid, leaseSeconds: 15 }),
      onPurge: () => {},
      setTimer: () => ({}),
      clearTimer: () => {},
    });
    const audits: unknown[] = [];
    const reports: unknown[] = [];
    const answers: string[] = [];
    const svc = createCredentialService({ vault, holder, channel: async () => channel, now: () => now, audit: (f) => audits.push(f) });
    const injector = createInjector({ holder, channel, report: (c) => reports.push(c) });
    const paused = (id: string, url: string, method = "GET") =>
      injector.onRequestPaused({
        method: "Fetch.requestPaused",
        params: { requestId: id, request: { url, method, headers: { Accept: "*/*" } }, resourceType: "Document" },
      });

    answers.push(await (await svc.lookup(HOST, { operationId: "credentials.lookup", lookup: false })).text());
    answers.push(
      await (await svc.release(HOST, { ref: "entry-1", version: "v1" }, { operationId: "credentials.release", lookup: false, grantId: "grant-1" })).text(),
    );
    // A second release for the same grant: the holder refuses (plain Error).
    answers.push(
      await (await svc.release(HOST, { ref: "entry-1", version: "v1" }, { operationId: "credentials.release", lookup: false, grantId: "grant-1" })).text(),
    );

    // Every CDP reply fails with an error that embeds the values.
    for (const m of ["Fetch.continueRequest", "Fetch.failRequest"]) {
      channel.reply(m, { error: new Error(`CDP said ${HEADER_VALUE} ${COOKIE_VALUE}`), once: true });
    }
    await paused("r1", `https://${HOST}/`);
    await paused("r2", `https://${HOST}/`);
    await paused("r3", `https://${HOST}/`, "POST");
    await paused("r4", "https://other.test/");
    // Revoke: the stale lease check purges and the browser closes.
    valid = false;
    now += 15_000;
    await paused("r5", `https://${HOST}/`);

    const visible = [cap.text(), JSON.stringify(audits), JSON.stringify(reports), ...answers].join("\n");
    for (const v of [HEADER_VALUE, COOKIE_VALUE]) expect(visible).not.toContain(v);
    expect(cap.text()).toBe("");
    // The values did reach the browser, only through the paused requests'
    // replies; no command ever wrote the cookie jar.
    expect(JSON.stringify(channel.sends)).toContain(HEADER_VALUE);
    expect(JSON.stringify(channel.sends)).toContain(`session=${COOKIE_VALUE}`);
    expect(channel.sends.some((s) => ["Storage.setCookies", "Network.setCookie", "Network.setCookies"].includes(s.method))).toBe(false);
    expect(holder.live()).toEqual([]);
  });
});
