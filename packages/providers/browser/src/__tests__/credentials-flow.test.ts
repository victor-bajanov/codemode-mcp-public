// Card G: credentials.lookup and credentials.release on the transport side
// (plan §2.7; M-adj G1, G2; C-adj G-C2..G-C4). Dummy values only.
import { describe, expect, it, vi } from "vitest";
import type { TransportMeta } from "@local/scaffold";
import {
  SECRET_TEXTS,
  SecretHolder,
  SecretUnavailable,
  vaultClient,
  type ConsumerEntry,
  type VaultClient,
  type VaultReleased,
} from "@local/scaffold/secrets";
import { createStubConsumerApi, type StubConsumerApi } from "@local/scaffold/secrets/testing";
import { FakeCdpChannel } from "../cdp/channel";
import { createCredentialService, RELEASE_CAPABILITY } from "../credentials/flow";
import { ARM_POLL_MS, ARM_SETTLE_MS, ENABLE_TIMEOUT_MS } from "../injector";
import { withTargets } from "./fake-targets";
import { BROWSER_TEXTS, BrowserError, browserStartFailedText, cdpError } from "../texts";

const T0 = 1_800_000_000_000;
const CALLER = { principal: "user-1", sessionRef: "0123456789abcdef" };
const HOST = "app.example.com";
const LABEL = "LABEL-Secret-Bank-Login";
const HEADER_VALUE = "dummy-header-value-0001";
const COOKIE_VALUE = "dummy-cookie-value-0001";
const ENTRY: ConsumerEntry = { ref: "entry-1", version: "v1", label: LABEL, locators: [{ host: HOST, match: "exact" }] };
const SANDBOX: TransportMeta = { operationId: "credentials.lookup", lookup: false };
const INSPECTOR: TransportMeta = { operationId: "credentials.lookup", lookup: true };
const GRANTED: TransportMeta = { operationId: "credentials.release", lookup: false, grantId: "grant-1" };

type Field = { name: string; value: string; kind?: "cookie" | "header" | "password" | "text" };

function setup(
  o: {
    entries?: ConsumerEntry[];
    fields?: Field[];
    leaseSeconds?: number;
    notAfter?: number;
    vault?: VaultClient | undefined | "none";
    approvals?: boolean;
    noRevoke?: boolean;
  } = {},
) {
  const now = T0;
  const stub: StubConsumerApi = createStubConsumerApi({
    entries: o.entries ?? [ENTRY],
    secrets: {
      "entry-1": {
        fields: o.fields ?? [{ name: "X-Api-Key", value: HEADER_VALUE, kind: "header" }],
        leaseSeconds: o.leaseSeconds ?? 15,
        ...(o.notAfter !== undefined ? { notAfter: o.notAfter } : {}),
      },
    },
  }).allowGrant("grant-1");
  const env = { VAULT: stub, ...(o.approvals === false ? {} : { APPROVALS: {} }) };
  const real = vaultClient(env, { caller: CALLER, now: () => now });
  const releasedAnswers: VaultReleased[] = [];
  const wrapped: VaultClient | undefined =
    real === undefined
      ? undefined
      : {
          listEntries: (h) => real.listEntries(h),
          release: async (a) => {
            const r = await real.release(a);
            releasedAnswers.push(r);
            return r;
          },
        };
  const vault = o.vault === "none" ? undefined : o.vault !== undefined ? o.vault : wrapped;
  const channel = new FakeCdpChannel();
  // Card D: the browser shows only the fresh arming page unless a test says otherwise.
  const targets = withTargets(channel, [{ targetId: "FRESH", type: "page", url: "about:blank" }]);
  const holder = new SecretHolder({
    now: () => now,
    checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
    onPurge: () => {},
    setTimer: () => ({}),
    clearTimer: () => {},
  });
  const audit = vi.fn((_f: Record<string, string | number | boolean>) => {});
  const connect = vi.fn(async () => channel);
  const revoke = vi.fn((_ids: readonly string[]) => {});
  const svc = createCredentialService({
    vault,
    holder,
    channel: connect,
    now: () => now,
    audit,
    ...(o.noRevoke === true ? {} : { revoke }),
  });
  return { stub, channel, holder, audit, connect, svc, releasedAnswers, revoke, targets };
}

async function json(res: Response): Promise<{ status: number; body: Record<string, unknown>; text: string }> {
  const text = await res.text();
  return { status: res.status, body: JSON.parse(text) as Record<string, unknown>, text };
}

function errorOf(body: Record<string, unknown>): { code: string; message: string } {
  return body.error as { code: string; message: string };
}

describe("credentials.lookup", () => {
  it("answers NO_RELEASE (403) without a VAULT binding", async () => {
    const { svc } = setup({ vault: "none" });
    const r = await json(await svc.lookup(HOST, SANDBOX));
    expect(r.status).toBe(403);
    expect(errorOf(r.body)).toEqual({ code: "NO_RELEASE", message: SECRET_TEXTS.NO_RELEASE });
  });

  it("answers NO_RELEASE (403) with VAULT but no APPROVALS (the refusing client), with no RPC", async () => {
    const { svc, stub } = setup({ approvals: false });
    const r = await json(await svc.lookup(HOST, SANDBOX));
    expect(r.status).toBe(403);
    expect(errorOf(r.body).code).toBe("NO_RELEASE");
    expect(stub.calls).toEqual([]);
  });

  it.each([
    ["zero entries", []],
    [
      "two exact entries",
      [ENTRY, { ref: "entry-2", label: "Other", locators: [{ host: HOST, match: "exact" as const }] }],
    ],
    ["a subdomains-only entry", [{ ref: "entry-3", label: "Wild", locators: [{ host: "example.com", match: "subdomains" as const }] }]],
  ])("answers NO_SINGLE_ENTRY (409) for %s", async (_n, entries) => {
    const { svc } = setup({ entries });
    const r = await json(await svc.lookup(HOST, SANDBOX));
    expect(r.status).toBe(409);
    expect(errorOf(r.body)).toEqual({ code: "NO_SINGLE_ENTRY", message: SECRET_TEXTS.NO_SINGLE_ENTRY });
  });

  it("answers { host, ref, version } and no label for a sandbox call", async () => {
    const { svc } = setup();
    const r = await json(await svc.lookup(HOST, SANDBOX));
    expect(r.status).toBe(200);
    expect(r.body).toEqual({ host: HOST, ref: "entry-1", version: "v1" });
    expect(r.text).not.toContain(LABEL);
  });

  it("omits version when the entry has none", async () => {
    const { svc } = setup({ entries: [{ ref: "entry-1", label: LABEL, locators: [{ host: HOST, match: "exact" }] }] });
    const r = await json(await svc.lookup(HOST, SANDBOX));
    expect(r.body).toEqual({ host: HOST, ref: "entry-1" });
  });

  it("adds the label only for the host's own inspector lookup (meta.lookup)", async () => {
    const { svc } = setup();
    const r = await json(await svc.lookup(HOST, INSPECTOR));
    expect(r.body).toEqual({ host: HOST, ref: "entry-1", version: "v1", label: LABEL });
  });

  it.each(["APP.example.com", "app.example.com.", "app.example.com:443", "https://app.example.com", "app.example.com/x", "", "user@app.example.com"])(
    "answers HOST_INVALID (400) for %j with no vault call",
    async (host) => {
      const { svc, stub } = setup();
      const r = await json(await svc.lookup(host, SANDBOX));
      expect(r.status).toBe(400);
      expect(errorOf(r.body)).toEqual({ code: "HOST_INVALID", message: SECRET_TEXTS.HOST_INVALID });
      expect(stub.calls).toEqual([]);
    },
  );

  it("answers VAULT_UNAVAILABLE (503) when the vault throws, with none of its text", async () => {
    const { svc, stub } = setup();
    stub.script("listEntries", { throws: new Error("VAULT-INTERNAL-TEXT") });
    const r = await json(await svc.lookup(HOST, SANDBOX));
    expect(r.status).toBe(503);
    expect(errorOf(r.body)).toEqual({ code: "VAULT_UNAVAILABLE", message: SECRET_TEXTS.VAULT_UNAVAILABLE });
    expect(r.text).not.toContain("VAULT-INTERNAL-TEXT");
  });
});

describe("credentials.release: refusals before the vault", () => {
  it("no grantId → NO_RELEASE (403), no vault call, no browser", async () => {
    const { svc, stub, connect } = setup();
    const r = await json(await svc.release(HOST, { ref: "entry-1", version: "v1" }, { operationId: "credentials.release", lookup: false }));
    expect(r.status).toBe(403);
    expect(errorOf(r.body).code).toBe("NO_RELEASE");
    expect(stub.callsOf("release")).toEqual([]);
    expect(connect).not.toHaveBeenCalled();
  });

  it("no VAULT binding → NO_RELEASE (403)", async () => {
    const { svc, connect } = setup({ vault: "none" });
    const r = await json(await svc.release(HOST, { ref: "entry-1" }, GRANTED));
    expect(r.status).toBe(403);
    expect(errorOf(r.body).code).toBe("NO_RELEASE");
    expect(connect).not.toHaveBeenCalled();
  });

  it("an unnormalised host → HOST_INVALID (400)", async () => {
    const { svc, stub } = setup();
    const r = await json(await svc.release("App.Example.com", { ref: "entry-1" }, GRANTED));
    expect(r.status).toBe(400);
    expect(errorOf(r.body).code).toBe("HOST_INVALID");
    expect(stub.callsOf("release")).toEqual([]);
  });

  it.each([
    ["no body", undefined],
    ["an array", []],
    ["an extra key", { ref: "entry-1", label: "x" }],
    ["a bad ref", { ref: "../x" }],
    ["a bad version", { ref: "entry-1", version: "v 1" }],
    ["a numeric ref", { ref: 1 }],
  ])("%s → RELEASE_BODY_INVALID (400), no vault call", async (_n, body) => {
    const { svc, stub } = setup();
    const r = await json(await svc.release(HOST, body, GRANTED));
    expect(r.status).toBe(400);
    expect(errorOf(r.body)).toEqual({ code: "RELEASE_BODY_INVALID", message: BROWSER_TEXTS.RELEASE_BODY_INVALID });
    expect(stub.callsOf("release")).toEqual([]);
  });
});

describe("credentials.release: the granted send", () => {
  it("calls the vault with exactly the grant, capability, host target, ref and version", async () => {
    const { svc, stub } = setup();
    await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED);
    expect(RELEASE_CAPABILITY).toBe("browser:credentials.release");
    expect(stub.callsOf("release")).toEqual([
      {
        caller: CALLER,
        grantId: "grant-1",
        capability: "browser:credentials.release",
        target: { kind: "host", value: HOST },
        ref: "entry-1",
        version: "v1",
      },
    ]);
  });

  it("omits version from the vault call when the body has none", async () => {
    const { svc, stub } = setup({ entries: [{ ref: "entry-1", label: LABEL, locators: [{ host: HOST, match: "exact" }] }] });
    await svc.release(HOST, { ref: "entry-1" }, GRANTED);
    expect(Object.keys(stub.callsOf("release")[0] as object)).not.toContain("version");
  });

  it("a header entry: Fetch.enable first, holds the grant, answers injected with no value and no label", async () => {
    const { svc, stub, channel, holder } = setup();
    const r = await json(await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(200);
    expect(r.body).toEqual({ status: "injected", host: HOST, kinds: ["header"] });
    expect(r.text).not.toContain(HEADER_VALUE);
    expect(r.text).not.toContain(LABEL);
    // DK fix 1: the arming page is blank, so the release closes it and opens a fresh one.
    expect(channel.sends.map((x) => x.method)).toEqual(["Fetch.enable", "Target.getTargets", "Target.closeTarget", "Target.createTarget", "Target.getTargets", "Target.getTargets"]);
    expect(channel.sends[0]).toEqual({ method: "Fetch.enable", params: { patterns: [{ urlPattern: "*", requestStage: "Request" }] } });
    // Fetch.enable went out before the value was fetched.
    expect(stub.calls.map((c) => c.method)).toContain("release");
    expect(holder.live().map((g) => g.grantId)).toEqual(["grant-1"]);
  });

  it("enables interception before the vault release is asked for", async () => {
    const { svc, stub, channel } = setup();
    let enabledWhenReleased: boolean | undefined;
    stub.script("release", {
      impl: () => {
        enabledWhenReleased = channel.sends.some((s) => s.method === "Fetch.enable");
        return {
          ok: true,
          fields: [{ name: "X-Api-Key", value: HEADER_VALUE, kind: "header" }],
          locators: ENTRY.locators,
          leaseSeconds: 15,
        };
      },
    });
    await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED);
    expect(enabledWhenReleased).toBe(true);
  });

  it("a cookie entry is held but nothing writes the cookie jar at release (header-only cookies)", async () => {
    const { svc, channel, holder } = setup({ fields: [{ name: "session", value: COOKIE_VALUE, kind: "cookie" }] });
    const r = await json(await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(200);
    expect(r.body.kinds).toEqual(["cookie"]);
    expect(channel.sends.map((s) => s.method)).toEqual(["Fetch.enable", "Target.getTargets", "Target.closeTarget", "Target.createTarget", "Target.getTargets", "Target.getTargets"]);
    expect(holder.live()).toHaveLength(1);
    expect(r.text).not.toContain(COOKIE_VALUE);
  });

  it("kinds lists each kind once, cookie before header", async () => {
    const { svc } = setup({
      fields: [
        { name: "X-B", value: HEADER_VALUE, kind: "header" },
        { name: "s1", value: COOKIE_VALUE, kind: "cookie" },
        { name: "X-A", value: HEADER_VALUE, kind: "header" },
      ],
    });
    const r = await json(await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.body.kinds).toEqual(["cookie", "header"]);
  });

  it.each([T0 + 5_000, T0 + 3_600_000])("expiresAt is notAfter (%i) when the release has one", async (notAfter) => {
    const { svc } = setup({ notAfter });
    const r = await json(await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.body.expiresAt).toBe(new Date(notAfter).toISOString());
  });

  it("without notAfter the answer has no expiresAt key (fix 12)", async () => {
    const { svc } = setup();
    const r = await json(await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(Object.keys(r.body)).not.toContain("expiresAt");
  });

  it("a Fetch.enable failure refuses the release (INTERCEPT_UNAVAILABLE): nothing held, no cookie, no vault release, no CDP text (G2)", async () => {
    const { svc, stub, channel, holder } = setup({ fields: [{ name: "session", value: COOKIE_VALUE, kind: "cookie" }] });
    channel.reply("Fetch.enable", { error: new Error("CDP-ENABLE-ERROR-TEXT") });
    const r = await json(await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(502);
    expect(errorOf(r.body)).toEqual({ code: "INTERCEPT_UNAVAILABLE", message: BROWSER_TEXTS.INTERCEPT_UNAVAILABLE });
    expect(r.text).not.toContain("CDP-ENABLE-ERROR-TEXT");
    expect(holder.live()).toEqual([]);
    expect(channel.sends.some((s) => ["Storage.setCookies", "Network.setCookie", "Network.setCookies"].includes(s.method))).toBe(false);
    expect(stub.callsOf("release")).toEqual([]);
  });

  it("a hanging Fetch.enable is INTERCEPT_UNAVAILABLE after ENABLE_TIMEOUT_MS: no vault release, nothing held (fix 4)", async () => {
    vi.useFakeTimers();
    try {
      const { svc, stub, channel, holder } = setup();
      channel.reply("Fetch.enable", { hang: true });
      const pending = svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED);
      await vi.advanceTimersByTimeAsync(ENABLE_TIMEOUT_MS);
      const r = await json(await pending);
      expect(r.status).toBe(502);
      expect(errorOf(r.body).code).toBe("INTERCEPT_UNAVAILABLE");
      expect(stub.callsOf("release")).toEqual([]);
      expect(holder.live()).toEqual([]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("an unarmed connection refuses the release before Fetch.enable or the vault (fix 2)", async () => {
    const { svc, stub, channel, holder, audit } = setup();
    channel.interceptionArmed = false;
    const r = await json(await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(502);
    expect(errorOf(r.body)).toEqual({ code: "INTERCEPT_UNAVAILABLE", message: BROWSER_TEXTS.INTERCEPT_UNAVAILABLE });
    expect(channel.sends).toEqual([]);
    expect(stub.callsOf("release")).toEqual([]);
    expect(holder.live()).toEqual([]);
    expect(audit).toHaveBeenCalledWith({ event: "credentials-release", host: HOST, outcome: "INTERCEPT_UNAVAILABLE", decision: "deny" });
  });

  it("a connection lost while the vault answers: BROWSER_LOST, never held or purged, grant revoked, no cookie (CR #4)", async () => {
    const channel = new FakeCdpChannel();
    withTargets(channel, [{ targetId: "P", type: "page", url: `https://${HOST}/` }]);
    const fake: VaultClient = {
      listEntries: async () => [ENTRY],
      release: async () => {
        channel.interceptionArmed = false;
        return { fields: [{ name: "session", value: COOKIE_VALUE, kind: "cookie" }], locators: ENTRY.locators, leaseSeconds: 15 };
      },
    };
    const onPurge = vi.fn();
    const holder = new SecretHolder({
      now: () => T0,
      checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
      onPurge,
      setTimer: () => ({}),
      clearTimer: () => {},
    });
    const hold = vi.spyOn(holder, "hold");
    const audit = vi.fn();
    const revoke = vi.fn();
    const svc = createCredentialService({ vault: fake, holder, channel: async () => channel, now: () => T0, audit, revoke });
    const r = await json(await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(502);
    expect(errorOf(r.body)).toEqual({ code: "BROWSER_LOST", message: BROWSER_TEXTS.BROWSER_LOST });
    expect(hold).not.toHaveBeenCalled();
    expect(onPurge).not.toHaveBeenCalled();
    expect(revoke).toHaveBeenCalledTimes(1);
    expect(revoke).toHaveBeenCalledWith(["grant-1"]);
    expect(holder.live()).toEqual([]);
    expect(channel.sends.some((s) => ["Storage.setCookies", "Network.setCookie", "Network.setCookies"].includes(s.method))).toBe(false);
    expect(audit).toHaveBeenCalledWith({ event: "credentials-release", host: HOST, outcome: "BROWSER_LOST", decision: "deny" });
  });

  it("a notAfter beyond the Date range: one audit outcome, never \"injected\", grant purged (rev-g re-check nit)", async () => {
    const fake: VaultClient = {
      listEntries: async () => [ENTRY],
      release: async () => ({
        fields: [{ name: "X-Api-Key", value: HEADER_VALUE, kind: "header" }],
        locators: ENTRY.locators,
        leaseSeconds: 15,
        notAfter: 9e15,
      }),
    };
    const { svc, holder, audit } = setup({ vault: fake });
    const r = await json(await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBeGreaterThanOrEqual(400);
    const outcomes = audit.mock.calls.map((c) => c[0].outcome);
    expect(outcomes).toHaveLength(1);
    expect(outcomes).not.toContain("injected");
    expect(holder.live()).toEqual([]);
  });

  it("a throw after a successful hold purges the grant before answering (fix 3)", async () => {
    const { svc, holder } = setup();
    // The first live() is card D's pre-check; the second runs after hold.
    const realLive = holder.live.bind(holder);
    vi.spyOn(holder, "live").mockImplementationOnce(realLive).mockImplementationOnce(() => {
      throw new Error("HOLDER-INTERNAL");
    });
    const r = await json(await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBeGreaterThanOrEqual(400);
    expect(r.text).not.toContain("HOLDER-INTERNAL");
    expect(holder.live()).toEqual([]);
  });

  it("a browser that cannot start answers its fixed BrowserError text; anything else is BROWSER_START_FAILED", async () => {
    const a = setup();
    a.connect.mockRejectedValueOnce(new BrowserError("BROWSER_LOST"));
    const ra = await json(await a.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(ra.status).toBe(502);
    expect(errorOf(ra.body)).toEqual({ code: "BROWSER_LOST", message: BROWSER_TEXTS.BROWSER_LOST });
    const b = setup();
    b.connect.mockRejectedValueOnce(new Error("BROWSER-RUN-BODY-TEXT"));
    const rb = await json(await b.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(errorOf(rb.body)).toEqual({ code: "BROWSER_START_FAILED", message: BROWSER_TEXTS.BROWSER_START_FAILED });
    expect(rb.text).not.toContain("BROWSER-RUN-BODY-TEXT");
    expect(b.holder.live()).toEqual([]);
  });

  it.each<[string, Field[], string]>([
    ["password", [{ name: "pw", value: "dummy-password-0001", kind: "password" as const }], "PASSWORD_REFUSED"],
    [
      "password beside a header",
      [
        { name: "X-Api-Key", value: HEADER_VALUE, kind: "header" as const },
        { name: "pw", value: "dummy-password-0001", kind: "password" as const },
      ],
      "PASSWORD_REFUSED",
    ],
    [
      "password beside text",
      [
        { name: "note", value: "dummy-text-value-01", kind: "text" as const },
        { name: "pw", value: "dummy-password-0001", kind: "password" as const },
      ],
      "PASSWORD_REFUSED",
    ],
    ["text", [{ name: "note", value: "dummy-text-value-01", kind: "text" as const }], "TEXT_REFUSED"],
    ["a missing kind", [{ name: "note", value: "dummy-text-value-01" }], "TEXT_REFUSED"],
    ["a header value with CR LF", [{ name: "X-Api-Key", value: "dummy-value\r\nX-Evil: 1", kind: "header" as const }], "ENTRY_MALFORMED"],
    ["a non-ASCII header value", [{ name: "X-Api-Key", value: "dummy-välue-0001", kind: "header" as const }], "ENTRY_MALFORMED"],
    ["a header value with a NUL", [{ name: "X-Api-Key", value: "dummy-value\u00000001", kind: "header" as const }], "ENTRY_MALFORMED"],
    ["a cookie value with a semicolon", [{ name: "session", value: "dummy-cookie; Domain=evil.test", kind: "cookie" as const }], "ENTRY_MALFORMED"],
    ["a cookie value with a tab", [{ name: "session", value: "dummy-cookie\tvalue", kind: "cookie" as const }], "ENTRY_MALFORMED"],
    ...[" ", '"', ",", "\\"].map(
      (ch): [string, Field[], string] => [
        `a cookie value with ${JSON.stringify(ch)}`,
        [{ name: "session", value: `dummy${ch}cookie-0001`, kind: "cookie" }],
        "ENTRY_MALFORMED",
      ],
    ),
    ["a cookie named with a leading $ (CR finding 5)", [{ name: "$session", value: "dummy-cookie-dollar1", kind: "cookie" as const }], "ENTRY_MALFORMED"],
    ["a header named Cookie", [{ name: "COOKIE", value: "dummy-cookie-hdr-01", kind: "header" as const }], "ENTRY_MALFORMED"],
    ...["X-HTTP-Method-Override", "x-method-override", "X-Http-Method"].map(
      (name): [string, Field[], string] => [`a method-override header (${name})`, [{ name, value: "dummy-override-01", kind: "header" }], "ENTRY_MALFORMED"],
    ),
    [
      "two header fields equal ignoring case",
      [
        { name: "X-Api-Key", value: HEADER_VALUE, kind: "header" as const },
        { name: "x-api-key", value: "dummy-second-0001", kind: "header" as const },
      ],
      "ENTRY_MALFORMED",
    ],
    [
      "two cookie fields with the same name (C-adj F2)",
      [
        { name: "session", value: "dummy-cookie-a-0001", kind: "cookie" as const },
        { name: "session", value: "dummy-cookie-b-0001", kind: "cookie" as const },
      ],
      "ENTRY_MALFORMED",
    ],
    ...["Host", "content-length", "Transfer-Encoding", "Connection", "Upgrade", "TE", "Trailer", "Keep-Alive", "Expect"].map(
      (name): [string, Field[], string] => [`a framing header (${name})`, [{ name, value: "dummy-framing-0001", kind: "header" }], "ENTRY_MALFORMED"],
    ),
  ])("%s → %s (422): nothing held, no cookie, no value in the answer", async (_n, fields, code) => {
    const { svc, channel, holder, audit, releasedAnswers } = setup({ fields });
    const r = await json(await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(422);
    expect(releasedAnswers).toHaveLength(1);
    expect(releasedAnswers[0]!.fields).toEqual([]);
    expect(errorOf(r.body)).toEqual({ code, message: BROWSER_TEXTS[code as keyof typeof BROWSER_TEXTS] });
    expect(holder.live()).toEqual([]);
    expect(channel.sends.some((s) => ["Storage.setCookies", "Network.setCookie", "Network.setCookies"].includes(s.method))).toBe(false);
    for (const f of fields) {
      expect(r.text).not.toContain(f.value);
      expect(JSON.stringify(audit.mock.calls)).not.toContain(f.value);
    }
  });

  it("a locator mismatch on the released value drops it: ENTRY_CHANGED (409), nothing held (S10)", async () => {
    const released: VaultReleased = {
      fields: [{ name: "X-Api-Key", value: HEADER_VALUE, kind: "header" }],
      locators: [{ host: "other.example.com", match: "exact" }],
      leaseSeconds: 15,
    };
    const fake: VaultClient = { listEntries: async () => [ENTRY], release: async () => released };
    const { svc, holder } = setup({ vault: fake });
    const r = await json(await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(409);
    expect(errorOf(r.body)).toEqual({ code: "ENTRY_CHANGED", message: SECRET_TEXTS.ENTRY_CHANGED });
    expect(holder.live()).toEqual([]);
    expect(r.text).not.toContain(HEADER_VALUE);
    expect(released.fields).toEqual([]);
  });

  it.each([
    ["no_grant", 403, "GRANT_INVALID"],
    ["not_found", 409, "ENTRY_CHANGED"],
    ["locator_mismatch", 409, "ENTRY_CHANGED"],
    ["entry_inactive", 409, "ENTRY_CHANGED"],
    ["too_short", 422, "TOO_SHORT"],
    ["unavailable", 503, "VAULT_UNAVAILABLE"],
  ])("a vault refusal %s → %i %s", async (vaultCode, status, code) => {
    const { svc, stub, holder, audit } = setup();
    stub.script("release", { returns: { ok: false, code: vaultCode } });
    const r = await json(await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(status);
    expect(errorOf(r.body).code).toBe(code);
    expect(holder.live()).toEqual([]);
    // fix 11: the audit outcome is the mapped text key, not the raw code.
    expect(audit).toHaveBeenCalledWith({ event: "credentials-release", host: HOST, outcome: code, decision: "deny" });
  });

  it("a hold refusal maps by SecretUnavailable code; a plain Error is VAULT_UNAVAILABLE and its text is never read", async () => {
    const { svc, holder } = setup();
    holder.hold("grant-1", { host: HOST, fields: [{ name: "X", value: "dummy-other-0001", kind: "header" }], leaseSeconds: 15 });
    const r = await json(await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(503);
    expect(errorOf(r.body).code).toBe("VAULT_UNAVAILABLE");
    expect(r.text).not.toContain("secret holder");
    expect(r.text).not.toContain(HEADER_VALUE);
  });

  it("a SecretUnavailable from hold answers its own fixed text", async () => {
    const throwing = {
      live: () => [],
      hold: () => {
        throw new SecretUnavailable("too-short");
      },
    } as unknown as SecretHolder;
    const fake: VaultClient = {
      listEntries: async () => [ENTRY],
      release: async () => ({ fields: [{ name: "X-Api-Key", value: HEADER_VALUE, kind: "header" }], locators: ENTRY.locators, leaseSeconds: 15 }),
    };
    const channel = new FakeCdpChannel();
    withTargets(channel, [{ targetId: "P", type: "page", url: `https://${HOST}/` }]);
    const svc = createCredentialService({ vault: fake, holder: throwing, channel: async () => channel, now: () => T0, audit: () => {} });
    const r = await json(await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(422);
    expect(errorOf(r.body)).toEqual({ code: "TOO_SHORT", message: SECRET_TEXTS.TOO_SHORT });
  });

  it("audits fixed keys only: never a value or a label", async () => {
    const { svc, audit } = setup();
    await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED);
    expect(audit).toHaveBeenCalledWith({ event: "credentials-release", host: HOST, outcome: "injected", decision: "allow" });
    const s = JSON.stringify(audit.mock.calls);
    expect(s).not.toContain(HEADER_VALUE);
    expect(s).not.toContain(LABEL);
  });
});

describe("injectedHeaderNames", () => {
  it("is empty before any release, and after a cookie-only release", async () => {
    const { svc } = setup({ fields: [{ name: "session", value: COOKIE_VALUE, kind: "cookie" }] });
    expect([...svc.injectedHeaderNames()]).toEqual([]);
    await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED);
    expect([...svc.injectedHeaderNames()]).toEqual([]);
  });

  it("holds every injected header name, lower-cased, and keeps it after a purge", async () => {
    const { svc, holder } = setup({
      fields: [
        { name: "X-Api-Key", value: HEADER_VALUE, kind: "header" },
        { name: "session", value: COOKIE_VALUE, kind: "cookie" },
      ],
    });
    await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED);
    expect([...svc.injectedHeaderNames()]).toEqual(["x-api-key"]);
    holder.purge("all", "revoked");
    expect(svc.injectedHeaderNames().has("x-api-key")).toBe(true);
  });

  it("a refused release adds no name", async () => {
    const { svc } = setup({
      fields: [
        { name: "X-Api-Key", value: HEADER_VALUE, kind: "header" },
        { name: "pw", value: "dummy-password-0001", kind: "password" },
      ],
    });
    await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED);
    expect([...svc.injectedHeaderNames()]).toEqual([]);
  });
});

describe("texts", () => {
  it("BrowserError carries only the fixed text of its code; an unknown code is CDP_FAILED", () => {
    expect(new BrowserError("BROWSER_LOST").message).toBe(BROWSER_TEXTS.BROWSER_LOST);
    const e = new BrowserError("NOPE" as never);
    expect(e.code).toBe("CDP_FAILED");
    expect(e.message).toBe(BROWSER_TEXTS.CDP_FAILED);
  });

  it("cdpError maps -32601 and -32602 and everything else to fixed texts", () => {
    expect(cdpError(-32601).code).toBe("CDP_METHOD_NOT_FOUND");
    expect(cdpError(-32602).code).toBe("CDP_INVALID_PARAMS");
    expect(cdpError(-32000).code).toBe("CDP_FAILED");
    expect(cdpError("Chrome said something").message).toBe(BROWSER_TEXTS.CDP_FAILED);
  });

  it("browserStartFailedText adds only an integer HTTP status", () => {
    expect(browserStartFailedText(429)).toBe("Could not start a browser session (status 429)");
    expect(browserStartFailedText()).toBe(BROWSER_TEXTS.BROWSER_START_FAILED);
    expect(browserStartFailedText(42.5)).toBe(BROWSER_TEXTS.BROWSER_START_FAILED);
    expect(browserStartFailedText(Number.NaN)).toBe(BROWSER_TEXTS.BROWSER_START_FAILED);
    expect(new BrowserError("BROWSER_START_FAILED", { status: 503 }).message).toBe(
      "Could not start a browser session (status 503)",
    );
  });
});

describe("CR fix round: audit decision and single-grant revoke", () => {
  it("a successful release audits decision allow (CR #2)", async () => {
    const { svc, audit } = setup();
    await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED);
    expect(audit).toHaveBeenCalledWith({ event: "credentials-release", host: HOST, outcome: "injected", decision: "allow" });
  });

  it("a refusal audits decision deny (CR #2)", async () => {
    const { svc, audit } = setup({ fields: [{ name: "pw", value: "dummy-password-0001", kind: "password" }] });
    await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED);
    expect(audit).toHaveBeenCalledWith({ event: "credentials-release", host: HOST, outcome: "PASSWORD_REFUSED", decision: "deny" });
  });

  type S = ReturnType<typeof setup>;
  const wrongLocators: VaultClient = {
    listEntries: async () => [ENTRY],
    release: async () => ({
      fields: [{ name: "X-Api-Key", value: HEADER_VALUE, kind: "header" }],
      locators: [{ host: "other.example.com", match: "exact" }],
      leaseSeconds: 15,
    }),
  };
  it.each<[string, Parameters<typeof setup>[0], (s: S) => void, number]>([
    ["channel() rejecting with a BrowserError", {}, (s) => s.connect.mockRejectedValueOnce(new BrowserError("BROWSER_LOST")), 502],
    ["channel() rejecting with another error", {}, (s) => s.connect.mockRejectedValueOnce(new Error("x")), 502],
    ["an unarmed connection", {}, (s) => (s.channel.interceptionArmed = false), 502],
    ["Fetch.enable failing", {}, (s) => s.channel.reply("Fetch.enable", { error: new Error("x") }), 502],
    ["vault.release throwing", {}, (s) => s.stub.script("release", { throws: new Error("x") }), 503],
    ["ENTRY_CHANGED", { vault: wrongLocators }, () => {}, 409],
    ["PASSWORD_REFUSED", { fields: [{ name: "pw", value: "dummy-password-0001", kind: "password" }] }, () => {}, 422],
    ["TEXT_REFUSED", { fields: [{ name: "n", value: "dummy-text-value-01", kind: "text" }] }, () => {}, 422],
    ["ENTRY_MALFORMED", { fields: [{ name: "Host", value: "dummy-framing-0001", kind: "header" }] }, () => {}, 422],
    [
      "a hold refusal (nothing held)",
      {},
      (s) => s.holder.hold("grant-1", { host: HOST, fields: [{ name: "X", value: "dummy-other-0001", kind: "header" }], leaseSeconds: 15 }),
      503,
    ],
  ])("%s revokes exactly this grant (CR #3)", async (_n, opts, arrange, status) => {
    const s = setup(opts);
    arrange(s);
    const r = await s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED);
    expect(r.status).toBe(status);
    expect(s.revoke).toHaveBeenCalledTimes(1);
    expect(s.revoke).toHaveBeenCalledWith(["grant-1"]);
  });

  it("two cookie fields with the same name revoke exactly this grant (C-adj F2)", async () => {
    const s = setup({
      fields: [
        { name: "session", value: "dummy-cookie-a-0001", kind: "cookie" },
        { name: "session", value: "dummy-cookie-b-0001", kind: "cookie" },
      ],
    });
    const r = await s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED);
    expect(r.status).toBe(422);
    expect(s.holder.live()).toEqual([]);
    expect(s.revoke).toHaveBeenCalledWith(["grant-1"]);
  });

  it("a cookie named $session revokes exactly this grant, nothing held (CR finding 5)", async () => {
    const s = setup({ fields: [{ name: "$session", value: "dummy-cookie-dollar1", kind: "cookie" }] });
    const r = await s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED);
    expect(r.status).toBe(422);
    expect(s.holder.live()).toEqual([]);
    expect(s.revoke).toHaveBeenCalledWith(["grant-1"]);
  });

  it("a header field named $X is still accepted (header names keep plain TOKEN)", async () => {
    const s = setup({ fields: [{ name: "$X", value: "dummy-header-dollar1", kind: "header" }] });
    const r = await s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED);
    expect(r.status).toBe(200);
    expect(s.holder.live()).toHaveLength(1);
  });

  it("cookie names differing only in case are different cookies: Session and session are held (C-adj F2)", async () => {
    const s = setup({
      fields: [
        { name: "Session", value: "dummy-cookie-a-0001", kind: "cookie" },
        { name: "session", value: "dummy-cookie-b-0001", kind: "cookie" },
      ],
    });
    const r = await s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED);
    expect(r.status).toBe(200);
    expect(s.holder.live()).toHaveLength(1);
  });

  it("a release that succeeds does not revoke", async () => {
    const { svc, revoke } = setup();
    expect((await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED)).status).toBe(200);
    expect(revoke).not.toHaveBeenCalled();
  });

  it("a throw after a successful hold purges (which revokes) and does not also call revoke", async () => {
    const { svc, holder, revoke } = setup();
    // The first live() is card D's pre-check; the second runs after hold.
    const realLive = holder.live.bind(holder);
    vi.spyOn(holder, "live").mockImplementationOnce(realLive).mockImplementationOnce(() => {
      throw new Error("x");
    });
    await svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED);
    expect(holder.live()).toEqual([]);
    expect(revoke).not.toHaveBeenCalled();
  });

  it.each<[string, string, unknown, TransportMeta, Parameters<typeof setup>[0]]>([
    ["HOST_INVALID", "App.Example.com", { ref: "entry-1" }, GRANTED, {}],
    ["a missing grantId", HOST, { ref: "entry-1" }, { operationId: "credentials.release", lookup: false }, {}],
    ["no vault", HOST, { ref: "entry-1" }, GRANTED, { vault: "none" }],
    ["RELEASE_BODY_INVALID", HOST, { ref: "../x" }, GRANTED, {}],
  ])("%s answers before any grant is used and does not revoke", async (_n, host, body, meta, opts) => {
    const { svc, revoke } = setup(opts);
    const r = await svc.release(host, body, meta);
    expect(r.status).toBeGreaterThanOrEqual(400);
    expect(revoke).not.toHaveBeenCalled();
  });

  it("without a revoke dep the same refusals answer the same, and a throwing revoke changes nothing", async () => {
    const a = setup({ noRevoke: true, fields: [{ name: "pw", value: "dummy-password-0001", kind: "password" }] });
    const ra = await json(await a.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(ra.status).toBe(422);
    expect(errorOf(ra.body).code).toBe("PASSWORD_REFUSED");
    const b = setup({ fields: [{ name: "pw", value: "dummy-password-0001", kind: "password" }] });
    b.revoke.mockImplementation(() => {
      throw new Error("REVOKE-TEXT");
    });
    const rb = await json(await b.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(rb.status).toBe(422);
    expect(rb.text).not.toContain("REVOKE-TEXT");
  });
});

describe("card D (fix round, DK-adj fix 1): the release closes what it cannot vouch for", () => {
  const OFF = { code: "OFF_SITE_PAGES_OPEN", message: BROWSER_TEXTS.OFF_SITE_PAGES_OPEN };
  const DURING = { code: "OFF_SITE_PAGE_DURING_RELEASE", message: BROWSER_TEXTS.OFF_SITE_PAGE_DURING_RELEASE };
  const ON_SITE_URL = `https://${HOST}/home`;
  const closed = (s: ReturnType<typeof setup>) =>
    s.channel.sends.filter((x) => x.method === "Target.closeTarget").map((x) => (x.params as { targetId: string }).targetId);
  const created = (s: ReturnType<typeof setup>) => s.channel.sends.filter((x) => x.method === "Target.createTarget");

  it("[on-site page, about:blank page]: the blank page is closed, nothing created, released", async () => {
    const s = setup();
    s.targets.targets.splice(0, s.targets.targets.length, { targetId: "ON", type: "page", url: ON_SITE_URL }, { targetId: "B", type: "page", url: "about:blank" });
    const r = await json(await s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(200);
    expect(closed(s)).toEqual(["B"]);
    expect(created(s)).toEqual([]);
  });

  it("[foreign page only]: closed, a fresh about:blank created, then released with the vault asked once", async () => {
    const s = setup();
    s.targets.targets.splice(0, s.targets.targets.length, { targetId: "F", type: "page", url: "https://evil.test/" });
    const r = await json(await s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(200);
    expect(closed(s)).toEqual(["F"]);
    expect(created(s).map((x) => x.params)).toEqual([{ url: "about:blank" }]);
    expect(s.stub.callsOf("release")).toHaveLength(1);
    const methods = s.channel.sends.map((x) => x.method);
    expect(methods.indexOf("Target.createTarget")).toBeLessThan(methods.lastIndexOf("Target.getTargets"));
  });

  it.each([
    ["about:blank#x", { type: "page", url: "about:blank#x" }],
    ["data:", { type: "page", url: "data:text/html,x" }],
    ["chrome-error:", { type: "page", url: "chrome-error://chromewebdata/" }],
    ["an empty url", { type: "page", url: "" }],
    ["about:srcdoc", { type: "iframe", url: "about:srcdoc" }],
    ["a foreign blob:", { type: "worker", url: "blob:https://evil.test/0b7c0c2e" }],
    ["http on the site", { type: "page", url: "http://www.example.com/" }],
    ["a target without a url", { type: "page" }],
    ["a foreign iframe", { type: "iframe", url: "https://ads.evil.test/f" }],
  ])("a target at %s is closed; the release proceeds", async (_n, t) => {
    const s = setup();
    s.targets.targets.splice(0, s.targets.targets.length, { targetId: "ON", type: "page", url: ON_SITE_URL }, { targetId: "X", ...t });
    const r = await json(await s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(200);
    expect(closed(s)).toEqual(["X"]);
  });

  it("the steps run on the root session with the default filter, after Fetch.enable and before the vault", async () => {
    const s = setup();
    await s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED);
    expect(s.channel.sends.slice(0, 2).map((x) => x.method)).toEqual(["Fetch.enable", "Target.getTargets"]);
    expect(s.channel.sends[1]!.params).toEqual({ filter: [{ type: "browser", exclude: true }, { type: "tab", exclude: true }, {}] });
    expect(s.channel.sends.every((x) => x.sessionId === undefined)).toBe(true);
  });

  it("a foreign service_worker that will not stop: 409 after the settle window, no vault call, revoked, fixed text naming no host", async () => {
    vi.useFakeTimers();
    try {
      const s = setup();
      s.targets.targets.splice(0, s.targets.targets.length, { targetId: "ON", type: "page", url: ON_SITE_URL }, { targetId: "SW", type: "service_worker", url: "https://evil.test/sw.js" });
      s.targets.unclosable.add("SW");
      let done: Awaited<ReturnType<typeof json>> | undefined;
      const p = s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED).then(async (r) => (done = await json(r)));
      // Re-check fix B: a second pass (pages closed) gets its own window.
      await vi.advanceTimersByTimeAsync(2 * ARM_SETTLE_MS - ARM_POLL_MS);
      expect(done).toBeUndefined();
      await vi.advanceTimersByTimeAsync(ARM_POLL_MS * 3);
      await p;
      expect(done!.status).toBe(409);
      expect(errorOf(done!.body)).toEqual(OFF);
      expect(done!.text).not.toContain("evil");
      expect(s.stub.callsOf("release")).toEqual([]);
      expect(s.holder.live()).toEqual([]);
      expect(s.revoke).toHaveBeenCalledWith(["grant-1"]);
      expect(s.audit).toHaveBeenCalledWith({ event: "credentials-release", host: HOST, outcome: "OFF_SITE_PAGES_OPEN", decision: "deny" });
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    ["getTargets rejecting", "reject"],
    ["getTargets malformed", "malformed"],
    ["createTarget rejecting", "create"],
    ["createTarget without an id", "create-noid"],
    ["a target without an id", "noid"],
  ])("CR3 fix 5: %s is a CDP failure: 502 INTERCEPT_UNAVAILABLE, revoked, no vault release, nothing held", async (_n, how) => {
    const s = setup();
    if (how === "create") s.channel.reply("Target.createTarget", { error: new Error("CDP-TEXT") });
    else if (how === "create-noid") s.targets.createNoId = true;
    else if (how === "malformed") s.targets.nextAnswer = { targetInfos: "x" };
    else if (how === "noid") s.targets.targets.push({ type: "page", url: "https://evil.test/" } as never);
    else s.channel.reply("Target.getTargets", { error: new Error("CDP-TEXT"), once: true });
    const r = await json(await s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(502);
    expect(errorOf(r.body)).toEqual({ code: "INTERCEPT_UNAVAILABLE", message: BROWSER_TEXTS.INTERCEPT_UNAVAILABLE });
    expect(s.revoke).toHaveBeenCalledWith(["grant-1"]);
    expect(s.audit).toHaveBeenCalledWith({ event: "credentials-release", host: HOST, outcome: "INTERCEPT_UNAVAILABLE", decision: "deny" });
    expect(r.text).not.toContain("CDP-TEXT");
    expect(s.stub.callsOf("release")).toEqual([]);
    expect(s.holder.live()).toEqual([]);
  });

  it.each([
    ["a blank page that is neither fresh nor a survivor", { targetId: "POPUP", type: "page", url: "about:blank" }],
    ["a foreign page", { targetId: "EVIL", type: "page", url: "https://evil.test/" }],
  ])("after hold, %s (opened while the vault answered): purged, 409 OFF_SITE_PAGE_DURING_RELEASE (CR3 fix 4)", async (_n, t) => {
    const holder = { model: undefined as ReturnType<typeof withTargets> | undefined };
    const fake: VaultClient = {
      listEntries: async () => [ENTRY],
      release: async () => {
        holder.model!.targets.push(t);
        return { fields: [{ name: "X-Api-Key", value: HEADER_VALUE, kind: "header" }], locators: ENTRY.locators, leaseSeconds: 15 };
      },
    };
    const s = setup({ vault: fake });
    holder.model = s.targets;
    const r = await json(await s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(409);
    expect(errorOf(r.body)).toEqual(DURING);
    expect(r.text).not.toContain("evil");
    expect(s.holder.live()).toEqual([]);
    expect(r.text).not.toContain(HEADER_VALUE);
  });

  it("after hold, a survivor that went blank (and the fresh page) still pass: released", async () => {
    const ref = { model: undefined as ReturnType<typeof withTargets> | undefined };
    const fake: VaultClient = {
      listEntries: async () => [ENTRY],
      release: async () => {
        // The surviving on-site page navigates to about:blank meanwhile.
        ref.model!.targets[0]!.url = "about:blank";
        return { fields: [{ name: "X-Api-Key", value: HEADER_VALUE, kind: "header" }], locators: ENTRY.locators, leaseSeconds: 15 };
      },
    };
    const s = setup({ vault: fake });
    ref.model = s.targets;
    s.targets.targets.splice(0, s.targets.targets.length, { targetId: "ON", type: "page", url: ON_SITE_URL });
    const r = await json(await s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(200);
  });

  it("re-check fix A: after hold, a trusted survivor that now shows a foreign URL: purged, 409", async () => {
    const ref = { model: undefined as ReturnType<typeof withTargets> | undefined };
    const fake: VaultClient = {
      listEntries: async () => [ENTRY],
      release: async () => {
        ref.model!.targets[0]!.url = "https://evil.test/";
        return { fields: [{ name: "X-Api-Key", value: HEADER_VALUE, kind: "header" }], locators: ENTRY.locators, leaseSeconds: 15 };
      },
    };
    const s = setup({ vault: fake });
    ref.model = s.targets;
    s.targets.targets.splice(0, s.targets.targets.length, { targetId: "ON", type: "page", url: ON_SITE_URL });
    const r = await json(await s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(409);
    expect(errorOf(r.body)).toEqual(DURING);
    expect(r.text).not.toContain("evil");
    expect(s.holder.live()).toEqual([]);
  });

  it("re-check fix A: the fresh page listed with a foreign URL is not accepted: 409 after the deadline", async () => {
    vi.useFakeTimers();
    try {
      const s = setup();
      s.targets.createUrl = "https://evil.test/";
      let done: Awaited<ReturnType<typeof json>> | undefined;
      const p = s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED).then(async (r) => (done = await json(r)));
      await vi.advanceTimersByTimeAsync(3 * ARM_SETTLE_MS);
      await p;
      expect(done!.status).toBe(409);
      expect(s.stub.callsOf("release")).toEqual([]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("re-check fix B: an iframe whose close is rejected goes with its parent page in a second pass: released, the parent closed", async () => {
    vi.useFakeTimers();
    try {
      const s = setup();
      s.targets.targets.splice(
        0,
        s.targets.targets.length,
        { targetId: "ON", type: "page", url: ON_SITE_URL },
        { targetId: "IF", type: "iframe", url: "https://ads.evil.test/embed", parentId: "ON" },
      );
      s.targets.rejectClose.add("IF");
      let done: Awaited<ReturnType<typeof json>> | undefined;
      const p = s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED).then(async (r) => (done = await json(r)));
      await vi.advanceTimersByTimeAsync(ARM_SETTLE_MS + 2 * ARM_POLL_MS);
      await p;
      expect(done!.status).toBe(200);
      expect(closed(s)).toEqual(["IF", "ON"]);
      expect(s.targets.targets.map((t) => t.targetId)).toEqual(["NEW-1"]);
      expect(s.stub.callsOf("release")).toHaveLength(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("re-check fix B: a clean first pass runs no second pass (on-site pages stay open)", async () => {
    const s = setup();
    s.targets.targets.splice(0, s.targets.targets.length, { targetId: "ON", type: "page", url: ON_SITE_URL }, { targetId: "ON2", type: "page", url: "https://www.example.com/" });
    const r = await json(await s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(200);
    expect(closed(s)).toEqual([]);
  });

  it("two live grants: the first grant's on-site pages are not closed", async () => {
    const s = setup();
    s.holder.hold("grant-0", { host: "portal.other.test", fields: [{ name: "X-Other", value: "dummy-other-value-01", kind: "header" }], leaseSeconds: 15 });
    s.targets.targets.splice(0, s.targets.targets.length, { targetId: "A", type: "page", url: "https://www.other.test/" }, { targetId: "ON", type: "page", url: ON_SITE_URL });
    const r = await json(await s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED));
    expect(r.status).toBe(200);
    expect(closed(s)).toEqual([]);
  });
});

describe("CR3 fix 2: one release at a time", () => {
  it("two releases started together both succeed; B's first CDP command is sent only after A answered", async () => {
    const s = setup();
    s.stub.allowGrant("grant-2");
    let sentWhenAAnswered = -1;
    const a = s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED).then(async (r) => {
      sentWhenAAnswered = s.channel.sends.length;
      return json(r);
    });
    const b = s.svc.release(HOST, { ref: "entry-1", version: "v1" }, { ...GRANTED, grantId: "grant-2" }).then(json);
    const [ra, rb] = await Promise.all([a, b]);
    expect(ra.status).toBe(200);
    expect(rb.status).toBe(200);
    expect(s.holder.live().map((g) => g.grantId).sort()).toEqual(["grant-1", "grant-2"]);
    expect(s.channel.sends.slice(0, sentWhenAAnswered).map((x) => x.method)).toEqual([
      "Fetch.enable",
      "Target.getTargets",
      "Target.closeTarget",
      "Target.createTarget",
      "Target.getTargets",
      "Target.getTargets",
    ]);
    expect(s.channel.sends.length).toBeGreaterThan(sentWhenAAnswered);
  });

  it.each(["throws", "409s"])("a release that %s does not block the next one", async (how) => {
    const s = setup();
    s.stub.allowGrant("grant-2");
    if (how === "throws") s.connect.mockRejectedValueOnce(new Error("x"));
    else s.channel.reply("Target.getTargets", { error: new Error("CDP-TEXT"), once: true });
    const a = s.svc.release(HOST, { ref: "entry-1", version: "v1" }, GRANTED);
    const b = s.svc.release(HOST, { ref: "entry-1", version: "v1" }, { ...GRANTED, grantId: "grant-2" });
    const [ra, rb] = await Promise.all([a, b]);
    expect(ra.status).toBeGreaterThanOrEqual(400);
    expect(rb.status).toBe(200);
  });
});
