// Card D (E-C1, owner answer 2026-12-09, option d) — While a credential is
// live, no page from another site loads or runs in the browser.
//
// Attacker: a third-party site the browser visits (or is led to: a link, a
//   redirect, a popup, an iframe on the granted page) while a cookie grant is
//   live. Its page loads the granted host with `<img>`, `<script>`, a form
//   GET or a frame; those requests carry no `Origin`, so the injector's
//   cross-site refusal cannot see them and the vault cookie would be
//   attached (credentialed GET side effects, JSONP reads).
// Precondition: a live cookie grant for `app.example.com`, released through
//   the transport against a fake Browser Run browser.
// Payloads: Document requests for a foreign top-level page, a foreign
//   iframe inside the granted page, a popup (a new target's session), a
//   redirect hop off the site, a foreign page under the same public suffix;
//   a release attempted while a foreign page, a blank popup or a foreign
//   worker is already open; a foreign page that committed without a pause.
// Control: the injector fails every `Document` request off the granted site
//   (`BlockedByClient`, audited `PAGE_OFF_SITE`) while any grant is live, so
//   the foreign page never runs; the release closes every target it cannot
//   vouch for (foreign, blank) before the vault is asked and refuses (409
//   OFF_SITE_PAGES_OPEN) only what will not close; a credentialed request is
//   refused, and the page closed, while a foreign page or worker is listed.
//   Pages on the granted site load; a foreign iframe on the granted page
//   does not (accepted cost).
//
// Pre-fix reasoning: before card D the injector continued every foreign
//   Document untouched, so the foreign page ran and its no-cors requests to
//   the granted host got the vault cookie.
//
// Dummy values only. No network.
import { describe, expect, it, vi } from "vitest";
import type { TransportMeta } from "@local/scaffold";
import { SecretHolder } from "@local/scaffold/secrets";
import { createStubConsumerApi } from "@local/scaffold/secrets/testing";
import { FakeCdpChannel } from "../../cdp/channel";
import { createInjector } from "../../injector";
import { withTargets } from "../fake-targets";
import { createBrowserSession } from "../../transport";
import { ACCOUNT, TOKEN, fakeUpgrade, flush, type FakeUpgrade } from "../fake-browser-run";

const HOST = "app.example.com";
const VALUE = "sd-dummy-cookie-value-0001";
const BASE = "https://cdp.browser.invalid";

const init = (body?: unknown): RequestInit => ({
  method: "POST",
  headers: { Authorization: `Bearer ${TOKEN}`, "x-browser-account-id": ACCOUNT },
  ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
});
const meta = (operationId: string, grantId?: string): TransportMeta => ({ operationId, lookup: false, ...(grantId !== undefined ? { grantId } : {}) });

interface PageModel {
  targets: Array<{ targetId: string; type: string; url: string }>;
  unclosable: Set<string>;
}

/** A browser with a target list: root `createTarget` adds a page,
 *  `closeTarget` removes one (unless unclosable), `getTargets` lists them. */
function modelTargets(up: FakeUpgrade): PageModel {
  const m: PageModel = { targets: [], unclosable: new Set() };
  let n = 0;
  up.responder = (f) => {
    if (f.sessionId !== undefined) return undefined;
    const p = (f.params ?? {}) as { targetId?: unknown; url?: unknown };
    if (f.method === "Target.createTarget") {
      const targetId = `T-${++n}`;
      m.targets.push({ targetId, type: "page", url: typeof p.url === "string" && p.url !== "" ? p.url : "about:blank" });
      return { result: { targetId } };
    }
    if (f.method === "Target.closeTarget") {
      if (typeof p.targetId === "string" && !m.unclosable.has(p.targetId)) m.targets = m.targets.filter((t) => t.targetId !== p.targetId);
      return { result: { success: true } };
    }
    if (f.method === "Target.getTargets") return { result: { targetInfos: m.targets.map((t) => ({ ...t })) } };
    return undefined;
  };
  return m;
}

function session(up: FakeUpgrade, onVaultRelease?: () => void) {
  const stub = createStubConsumerApi({
    entries: [{ ref: "entry-1", label: "Dummy", locators: [{ host: HOST, match: "exact" }] }],
    secrets: { "entry-1": { fields: [{ name: "sid", value: VALUE, kind: "cookie" }], leaseSeconds: 300 } },
  }).allowGrant("grant-1");
  const audits: Array<Record<string, unknown>> = [];
  const gate = { checkGrant: async () => ({ valid: true, leaseSeconds: 300 }), releaseGrants: vi.fn(async () => true) } as never;
  // The VAULT binding, observed: `onVaultRelease` runs when the vault is asked.
  const vault = new Proxy(stub, {
    get(t, k, r) {
      const v = Reflect.get(t, k, r) as unknown;
      if (k === "release" && typeof v === "function") {
        return (...a: unknown[]) => {
          onVaultRelease?.();
          return (v as (...x: unknown[]) => unknown).apply(t, a);
        };
      }
      return typeof v === "function" ? (v as (...x: unknown[]) => unknown).bind(t) : v;
    },
  });
  const s = createBrowserSession(
    {
      env: { VAULT: vault, APPROVALS: {} },
      gate,
      caller: () => ({ principal: "user-1", sessionRef: "0123456789abcdef" }),
      waitUntil: () => {},
      audit: (f) => void audits.push(f),
    },
    { fetch: up.fetch },
  );
  return { s, stub, audits };
}

describe("card D: foreign pages while a credential is live", () => {
  it("REFUTED: a foreign page, iframe, popup or redirect hop loads (and its requests to the granted host carry the vault cookie) while a grant is live", async () => {
    const up = fakeUpgrade();
    const { s, audits } = session(up);
    const r = await s.transport.send(`${BASE}/credentials/${HOST}/release`, init({ ref: "entry-1" }), meta("credentials.release", "grant-1"));
    expect(r.status).toBe(200);
    const ws = up.sockets[0]!;
    const doc = (requestId: string, url: string, sessionId?: string) =>
      ws.deliver({
        method: "Fetch.requestPaused",
        params: { requestId, request: { url, method: "GET", headers: {} }, resourceType: "Document" },
        ...(sessionId !== undefined ? { sessionId } : {}),
      });
    doc("top", "https://evil.test/");
    doc("iframe-on-granted-page", "https://ads.evil.test/frame", "GRANTED-PAGE-SESSION");
    doc("popup", "https://evil.test/popup", "POPUP-SESSION");
    doc("hop", "https://tracker.evil.test/r");
    doc("same-suffix", "https://example.org/");
    doc("granted", `https://${HOST}/`);
    doc("sibling", "https://www.example.com/");
    await flush(40);

    const reply = (id: string) => ws.frames.filter((f) => (f.params as { requestId?: string } | undefined)?.requestId === id);
    for (const id of ["top", "iframe-on-granted-page", "popup", "hop", "same-suffix"]) {
      expect(reply(id).map((f) => [f.method, (f.params as { errorReason?: string }).errorReason]), id).toEqual([["Fetch.failRequest", "BlockedByClient"]]);
    }
    expect(reply("granted").map((f) => f.method)).toEqual(["Fetch.continueRequest"]);
    expect(JSON.stringify(reply("granted"))).toContain(VALUE);
    expect(reply("sibling")).toEqual([{ id: reply("sibling")[0]!.id, method: "Fetch.continueRequest", params: { requestId: "sibling" } }]);
    // The vault cookie went only to the granted page; nothing names the foreign hosts in the audit.
    expect(ws.frames.filter((f) => JSON.stringify(f).includes(VALUE)).map((f) => (f.params as { requestId: string }).requestId)).toEqual(["granted"]);
    expect(audits.filter((a) => a.code === "PAGE_OFF_SITE")).toHaveLength(5);
    expect(JSON.stringify(audits)).not.toContain("evil.test");

    // The model can find out why: status names the page rule while it applies.
    const status = JSON.parse(await (await s.transport.send(`${BASE}/browser/status`, init(), meta("browser.status"))).text());
    expect(status.pageSites).toEqual(["example.com"]);
    expect(typeof status.note).toBe("string");
  });

  it("REFUTED: a foreign page opened before the release keeps running under the grant (the release closes it, then proceeds)", async () => {
    const up = fakeUpgrade();
    const m = modelTargets(up);
    let atVault: string[] = [];
    const { s, stub } = session(up, () => (atVault = m.targets.map((t) => t.url)));
    await s.transport.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    m.targets.push({ targetId: "EVIL", type: "page", url: "https://evil.test/" });
    const r = await s.transport.send(`${BASE}/credentials/${HOST}/release`, init({ ref: "entry-1" }), meta("credentials.release", "grant-1"));
    expect(r.status).toBe(200);
    expect(stub.callsOf("release")).toHaveLength(1);
    expect(atVault).toEqual(["about:blank"]);
    expect(m.targets.map((t) => t.targetId)).not.toContain("EVIL");
  });

  it("REFUTED: an about:blank popup a page opened (and may write into) survives the release next to an on-site page (D1)", async () => {
    const up = fakeUpgrade();
    const m = modelTargets(up);
    let atVault: string[] = [];
    const { s } = session(up, () => (atVault = m.targets.map((t) => t.targetId)));
    await s.transport.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    m.targets.splice(0, m.targets.length, { targetId: "ON", type: "page", url: `https://${HOST}/` }, { targetId: "POPUP", type: "page", url: "about:blank" });
    const r = await s.transport.send(`${BASE}/credentials/${HOST}/release`, init({ ref: "entry-1" }), meta("credentials.release", "grant-1"));
    expect(r.status).toBe(200);
    // The popup was closed before the vault was asked; the on-site page stays.
    expect(atVault).toEqual(["ON"]);
  });

  it("REFUTED: a release goes ahead while a foreign worker that will not stop is still listed", async () => {
    const up = fakeUpgrade();
    const m = modelTargets(up);
    const { s, stub } = session(up);
    await s.transport.send(`${BASE}/cdp/Page.enable`, init({}), meta("cdp.Page.enable"));
    m.targets.push({ targetId: "SW", type: "service_worker", url: "https://evil.test/sw.js" });
    m.unclosable.add("SW");
    const r = await s.transport.send(`${BASE}/credentials/${HOST}/release`, init({ ref: "entry-1" }), meta("credentials.release", "grant-1"));
    const text = await r.text();
    expect(r.status).toBe(409);
    expect(JSON.parse(text).error.code).toBe("OFF_SITE_PAGES_OPEN");
    expect(text).not.toContain("evil.test");
    expect(stub.callsOf("release")).toEqual([]);
    expect(s.holder.live()).toEqual([]);
  }, 20_000); // two real settle windows (re-check fix B)

  it("REFUTED: a foreign page that committed without a Document pause (SW-served, bfcache) gets the credential on its request to the granted host (D2)", async () => {
    const up = fakeUpgrade();
    const m = modelTargets(up);
    const { s, audits } = session(up);
    const r = await s.transport.send(`${BASE}/credentials/${HOST}/release`, init({ ref: "entry-1" }), meta("credentials.release", "grant-1"));
    expect(r.status).toBe(200);
    const ws = up.sockets[0]!;
    // The foreign page is in the list; no Document pause was ever sent for it.
    m.targets.push({ targetId: "EVIL", type: "page", url: "https://evil.test/" });
    ws.deliver({
      method: "Fetch.requestPaused",
      params: { requestId: "steal", request: { url: `https://${HOST}/api/me`, method: "GET", headers: {} }, resourceType: "Script" },
    });
    await flush(40);
    const reply = ws.frames.filter((f) => (f.params as { requestId?: string } | undefined)?.requestId === "steal");
    expect(reply.map((f) => [f.method, (f.params as { errorReason?: string }).errorReason])).toEqual([["Fetch.failRequest", "BlockedByClient"]]);
    expect(ws.raw.join("\n")).not.toContain(VALUE);
    expect(m.targets.map((t) => t.targetId)).not.toContain("EVIL");
    expect(audits.some((a) => a.code === "PAGE_OFF_SITE")).toBe(true);
  });
  it("REFUTED: a foreign page that committed without a pause frames the granted host and its iframe's navigation gets the credential (fix 8, R3-4)", async () => {
    const up = fakeUpgrade();
    const m = modelTargets(up);
    const { s, audits } = session(up);
    const r = await s.transport.send(`${BASE}/credentials/${HOST}/release`, init({ ref: "entry-1" }), meta("credentials.release", "grant-1"));
    expect(r.status).toBe(200);
    const ws = up.sockets[0]!;
    // Served by its service worker (or bfcache): listed, never paused.
    m.targets.push({ targetId: "EVIL", type: "page", url: "https://evil.test/" });
    ws.deliver({
      method: "Fetch.requestPaused",
      params: {
        requestId: "framed",
        frameId: "IFRAME-IN-EVIL",
        request: { url: `https://${HOST}/settings/delete?confirm=1`, method: "GET", headers: {} },
        resourceType: "Document",
      },
    });
    await flush(40);
    const reply = ws.frames.filter((f) => (f.params as { requestId?: string } | undefined)?.requestId === "framed");
    expect(reply.map((f) => [f.method, (f.params as { errorReason?: string }).errorReason])).toEqual([["Fetch.failRequest", "BlockedByClient"]]);
    expect(ws.raw.join("\n")).not.toContain(VALUE);
    expect(m.targets.map((t) => t.targetId)).not.toContain("EVIL");
    expect(audits.some((a) => a.code === "PAGE_OFF_SITE")).toBe(true);
  });

  it("REFUTED: under a grant on sts.amazonaws.com, an attacker's S3 bucket page (a deeper private suffix) loads as the granted site (CR3 fix 1)", async () => {
    const channel = new FakeCdpChannel();
    withTargets(channel, [{ targetId: "P", type: "page", url: "https://sts.amazonaws.com/" }]);
    const holder = new SecretHolder({
      now: () => 1_800_000_000_000,
      checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
      onPurge: () => {},
      setTimer: () => ({}),
      clearTimer: () => {},
    });
    holder.hold("grant-1", { host: "sts.amazonaws.com", fields: [{ name: "sid", value: VALUE, kind: "cookie" }], leaseSeconds: 15 });
    const reports: string[] = [];
    const injector = createInjector({ holder, channel, report: (c) => reports.push(c) });
    const doc = async (requestId: string, url: string) => {
      await injector.onRequestPaused({
        method: "Fetch.requestPaused",
        params: { requestId, request: { url, method: "GET", headers: {} }, resourceType: "Document" },
      });
      return channel.sends.find((x) => (x.params as { requestId?: string } | undefined)?.requestId === requestId);
    };
    expect(await doc("bucket", "https://attacker-bucket.s3.amazonaws.com/")).toEqual({
      method: "Fetch.failRequest",
      params: { requestId: "bucket", errorReason: "BlockedByClient" },
    });
    expect(await doc("same", "https://console.amazonaws.com/")).toEqual({ method: "Fetch.continueRequest", params: { requestId: "same" } });
    expect(reports).toEqual(["PAGE_OFF_SITE"]);
    expect(JSON.stringify(channel.sends)).not.toContain(VALUE);
  });
});
