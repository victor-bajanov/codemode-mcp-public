import { describe, it, expect, vi, afterEach } from "vitest";
import { VAULT_CONTRACT, VAULT_LIMITS, type ConsumerEntry } from "@papers-please/contract";
import { vaultClient, VAULT_RPC_TIMEOUT_MS, MAX_LIST_PAGES, type VaultClient } from "../vault-client";
import { SecretUnavailable } from "../errors";
import * as T from "../texts";
import { ToolError } from "../../elicit";
import { createStubConsumerApi, type StubConsumerApi } from "../testing/stub-consumer-api";

const CALLER = { principal: "user-1", sessionRef: "0123456789abcdef" };
const HOST = "app.example.com";
const VALUE = "dummy-cookie-value-0001";
const ENTRY: ConsumerEntry = { ref: "entry-1", version: "v1", label: "App", locators: [{ host: HOST, match: "exact" }] };

function stub(): StubConsumerApi {
  return createStubConsumerApi({
    entries: [ENTRY],
    secrets: { "entry-1": { fields: [{ name: "session", value: VALUE, kind: "cookie" }], leaseSeconds: 15 } },
  }).allowGrant("grant-1");
}

function client(vault: unknown, opts: { approvals?: unknown; caller?: unknown } = {}): VaultClient {
  const env = { VAULT: vault, APPROVALS: "approvals" in opts ? opts.approvals : {} };
  const c = vaultClient(env as never, { caller: ("caller" in opts ? opts.caller : CALLER) as never });
  if (c === undefined) throw new Error("expected a client");
  return c;
}

const RELEASE = {
  grantId: "grant-1",
  capability: "browser:credentials.release",
  target: { kind: "host" as const, value: HOST },
  ref: "entry-1",
  version: "v1",
};

async function refusal(p: Promise<unknown>): Promise<SecretUnavailable> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(SecretUnavailable);
    expect(e).toBeInstanceOf(ToolError);
    return e as SecretUnavailable;
  }
  throw new Error("expected a refusal");
}

afterEach(() => {
  vi.useRealTimers();
});

describe("vaultClient: bindings", () => {
  it("is undefined without VAULT", () => {
    expect(vaultClient({ APPROVALS: {} } as never, { caller: CALLER })).toBeUndefined();
    expect(vaultClient({} as never, { caller: CALLER })).toBeUndefined();
  });

  it("refuses every call with NO_RELEASE and makes no RPC when APPROVALS is absent", async () => {
    const v = stub();
    const c = client(v, { approvals: undefined });
    const e1 = await refusal(c.listEntries(HOST));
    const e2 = await refusal(c.release(RELEASE));
    for (const e of [e1, e2]) {
      expect(e.code).toBe("no-release");
      expect(e.message).toBe(T.NO_RELEASE);
    }
    expect(v.calls).toEqual([]);
  });

  it("refuses with NO_RELEASE and no RPC when the caller has no principal or no session ref", async () => {
    for (const caller of [
      null,
      () => null,
      { principal: "", sessionRef: "0123456789abcdef" },
      { principal: "user-1", sessionRef: null },
      { principal: "user-1", sessionRef: "not-hex" },
      () => {
        throw new Error("boom");
      },
    ]) {
      const v = stub();
      const c = client(v, { caller });
      expect((await refusal(c.listEntries(HOST))).code).toBe("no-release");
      expect((await refusal(c.release(RELEASE))).code).toBe("no-release");
      expect(v.calls).toEqual([]);
    }
  });
});

describe("vaultClient: hello", () => {
  it("refuses with VAULT_UNAVAILABLE when hello is out of range or malformed, before any other RPC", async () => {
    for (const hello of [
      { contract: VAULT_CONTRACT - 1, minContract: VAULT_CONTRACT - 1, features: [] },
      { contract: VAULT_CONTRACT + 2, minContract: VAULT_CONTRACT + 1, features: [] },
      { contract: String(VAULT_CONTRACT), minContract: VAULT_CONTRACT, features: [] },
      { contract: VAULT_CONTRACT + 0.5, minContract: 1, features: [] },
      null,
      42,
    ]) {
      const v = stub();
      v.script("hello", { returns: hello });
      const e = await refusal(client(v).listEntries(HOST));
      expect(e.code).toBe("unavailable");
      expect(e.message).toBe(T.VAULT_UNAVAILABLE);
      expect(v.calls.map((c) => c.method)).toEqual(["hello"]);
    }
  });

  it("calls hello once per binding while it succeeds, and again after a failure", async () => {
    const v = stub();
    const c = client(v);
    await c.listEntries(HOST);
    await c.listEntries(HOST);
    expect(v.callsOf("hello")).toHaveLength(1);

    const w = stub();
    w.script("hello", { throws: new Error("down"), once: true });
    const d = client(w);
    await refusal(d.listEntries(HOST));
    await d.listEntries(HOST);
    expect(w.callsOf("hello")).toHaveLength(2);
  });

  it("accepts a range that contains VAULT_CONTRACT", async () => {
    const v = stub();
    v.script("hello", { returns: { contract: VAULT_CONTRACT + 3, minContract: 1, features: [] } });
    expect(await client(v).listEntries(HOST)).toHaveLength(1);
  });
});

describe("vaultClient: deadline", () => {
  it("gives up after 5 s on a hanging RPC with VAULT_UNAVAILABLE", async () => {
    expect(VAULT_RPC_TIMEOUT_MS).toBe(5_000);
    vi.useFakeTimers();
    for (const method of ["hello", "listEntries", "release"] as const) {
      const v = stub();
      v.script(method, { hang: true });
      const c = client(v);
      const p = method === "release" ? c.release(RELEASE) : c.listEntries(HOST);
      const settled = refusal(p);
      await vi.advanceTimersByTimeAsync(VAULT_RPC_TIMEOUT_MS - 1);
      let done = false;
      void settled.then(() => (done = true));
      await Promise.resolve();
      expect(done).toBe(false);
      await vi.advanceTimersByTimeAsync(2);
      const e = await settled;
      expect(e.code).toBe("unavailable");
    }
  });
});

describe("vaultClient: listEntries", () => {
  it("returns copies of well-formed entries with only the contract's fields", async () => {
    const v = stub();
    v.script("listEntries", {
      returns: {
        entries: [{ ...ENTRY, extra: "x", locators: [{ host: HOST, match: "exact", more: 1 }] }],
        extraTop: 1,
      },
    });
    expect(await client(v).listEntries(HOST)).toEqual([ENTRY]);
  });

  it("refuses the whole list with VAULT_UNAVAILABLE when any entry is malformed (R7)", async () => {
    const good = ENTRY;
    const bad: unknown[] = [
      { ...ENTRY, ref: ".." },
      { ...ENTRY, ref: "a b" },
      { ...ENTRY, ref: 7 },
      { ...ENTRY, version: "" },
      { ...ENTRY, version: "a/b" },
      { ...ENTRY, label: 5 },
      { ...ENTRY, label: "x".repeat(VAULT_LIMITS.label + 1) },
      { ...ENTRY, locators: "app.example.com" },
      { ...ENTRY, locators: [] },
      { ...ENTRY, locators: [{ host: HOST, match: "prefix" }] },
      { ...ENTRY, locators: [{ host: 5, match: "exact" }] },
      { ...ENTRY, locators: [{ host: "", match: "exact" }] },
      { ...ENTRY, locators: Array.from({ length: VAULT_LIMITS.locatorsPerEntry + 1 }, () => ({ host: HOST, match: "exact" })) },
      null,
      "entry",
    ];
    for (const b of bad) {
      const v = stub();
      v.script("listEntries", { returns: { entries: [good, b] } });
      expect((await refusal(client(v).listEntries(HOST))).code).toBe("unavailable");
    }
  });

  it("treats a malformed page as VAULT_UNAVAILABLE", async () => {
    for (const page of [null, {}, { entries: "x" }, { entries: [], cursor: 5 }, { entries: [], cursor: "" }, { entries: [], cursor: "c".repeat(VAULT_LIMITS.cursor + 1) }, { entries: Array.from({ length: VAULT_LIMITS.entriesPerPage + 1 }, () => ENTRY) }]) {
      const v = stub();
      v.script("listEntries", { returns: page });
      expect((await refusal(client(v).listEntries(HOST))).code).toBe("unavailable");
    }
  });

  it("follows the cursor for at most 5 pages; more pages is VAULT_UNAVAILABLE", async () => {
    expect(MAX_LIST_PAGES).toBe(5);
    const many = Array.from({ length: 5 }, (_, i) => ({ ...ENTRY, ref: `e${i}` }));
    const v = createStubConsumerApi({ entries: many, pageSize: 1 });
    const got = await client(v).listEntries(HOST);
    expect(got.map((e) => e.ref)).toEqual(["e0", "e1", "e2", "e3", "e4"]);
    expect(v.callsOf("listEntries").map((a) => (a as { cursor?: string }).cursor)).toEqual([undefined, "1", "2", "3", "4"]);

    const w = createStubConsumerApi({ entries: [...many, { ...ENTRY, ref: "e5" }], pageSize: 1 });
    expect((await refusal(client(w).listEntries(HOST))).code).toBe("unavailable");
    expect(w.callsOf("listEntries")).toHaveLength(5);
  });

  it("refuses an unnormalised host with HOST_INVALID and makes no RPC", async () => {
    for (const h of ["App.Example.com", "app.example.com.", "https://app.example.com", "app.example.com:443", ""]) {
      const v = stub();
      const e = await refusal(client(v).listEntries(h));
      expect(e.code).toBe("host-invalid");
      expect(e.message).toBe(T.HOST_INVALID);
      expect(v.calls).toEqual([]);
    }
  });
});

describe("vaultClient: release", () => {
  it("returns copies of the fields, locators, lease and notAfter", async () => {
    const v = stub();
    v.secrets["entry-1"]!.notAfter = 1_900_000_000_000;
    const r = await client(v).release(RELEASE);
    expect(r).toEqual({
      fields: [{ name: "session", value: VALUE, kind: "cookie" }],
      locators: ENTRY.locators,
      leaseSeconds: 15,
      notAfter: 1_900_000_000_000,
    });
  });

  it("maps every refusal code to its fixed text", async () => {
    const cases: [unknown, string, string][] = [
      ["no_grant", "grant-invalid", T.GRANT_INVALID],
      ["not_found", "entry-changed", T.ENTRY_CHANGED],
      ["locator_mismatch", "entry-changed", T.ENTRY_CHANGED],
      ["entry_inactive", "entry-changed", T.ENTRY_CHANGED],
      ["too_short", "too-short", T.TOO_SHORT],
      ["unavailable", "unavailable", T.VAULT_UNAVAILABLE],
      ["something_new", "unavailable", T.VAULT_UNAVAILABLE],
      [undefined, "unavailable", T.VAULT_UNAVAILABLE],
    ];
    for (const [code, want, text] of cases) {
      const v = stub();
      v.script("release", { returns: { ok: false, code, message: "vault says no" } });
      const e = await refusal(client(v).release(RELEASE));
      expect(e.code).toBe(want);
      expect(e.message).toBe(text);
    }
  });

  it("refuses a value under 8 characters with TOO_SHORT", async () => {
    const v = stub();
    v.secrets["entry-1"]!.fields = [
      { name: "a", value: "long-enough-1", kind: "header" },
      { name: "b", value: "x".repeat(VAULT_LIMITS.minValueLength - 1), kind: "header" },
    ];
    const e = await refusal(client(v).release(RELEASE));
    expect(e.code).toBe("too-short");
    expect(e.message).toBe(T.TOO_SHORT);
  });

  it("treats a malformed result as VAULT_UNAVAILABLE", async () => {
    const okField = { name: "session", value: VALUE, kind: "cookie" };
    const base = { ok: true, fields: [okField], locators: ENTRY.locators, leaseSeconds: 15 };
    const bad: unknown[] = [
      null,
      "ok",
      { ok: "true" },
      { ...base, fields: [] },
      { ...base, fields: Array.from({ length: VAULT_LIMITS.fieldsPerRelease + 1 }, () => okField) },
      { ...base, fields: [{ ...okField, value: 12345678 }] },
      { ...base, fields: [{ ...okField, value: "é".repeat(VAULT_LIMITS.maxValueBytes / 2 + 1) }] },
      { ...base, fields: [{ ...okField, name: "" }] },
      { ...base, fields: [{ ...okField, name: "n".repeat(VAULT_LIMITS.fieldName + 1) }] },
      { ...base, fields: [{ ...okField, kind: "secret" }] },
      { ...base, fields: "x" },
      { ...base, locators: "x" },
      { ...base, locators: [{ host: HOST, match: "nope" }] },
      { ...base, leaseSeconds: 0 },
      { ...base, leaseSeconds: 1.5 },
      { ...base, leaseSeconds: 301 },
      { ...base, leaseSeconds: "15" },
      { ...base, notAfter: Number.NaN },
      { ...base, notAfter: Number.POSITIVE_INFINITY },
      { ...base, notAfter: "soon" },
    ];
    for (const r of bad) {
      const v = stub();
      v.script("release", { returns: r });
      const e = await refusal(client(v).release(RELEASE));
      expect(e.code).toBe("unavailable");
      expect(e.message).toBe(T.VAULT_UNAVAILABLE);
    }
  });

  it("accepts a field with no kind (the consumer decides what to do with it)", async () => {
    const v = stub();
    v.secrets["entry-1"]!.fields = [{ name: "session", value: VALUE }];
    expect((await client(v).release(RELEASE)).fields).toEqual([{ name: "session", value: VALUE }]);
  });

  it("refuses malformed arguments before any RPC", async () => {
    const bad = [
      { ...RELEASE, grantId: "" },
      { ...RELEASE, ref: ".." },
      { ...RELEASE, version: "a/b" },
      { ...RELEASE, capability: "" },
      { ...RELEASE, target: { kind: "host" as const, value: "App.example.com" } },
      { ...RELEASE, target: { kind: "url", value: HOST } },
    ];
    for (const a of bad) {
      const v = stub();
      await refusal(client(v).release(a as never));
      expect(v.calls).toEqual([]);
    }
  });

  it("a thrown RPC error is VAULT_UNAVAILABLE", async () => {
    const v = stub();
    v.script("release", { throws: new Error("papers-please: no_grant") });
    const e = await refusal(client(v).release(RELEASE));
    expect(e.code).toBe("unavailable");
  });
});

describe("vaultClient: RPC arguments (C13 style)", () => {
  it("sends only the contract's fields, the caller as a fresh object, never tenant, provider or deployment", async () => {
    const v = stub();
    const caller = { ...CALLER, clientLabel: "Claude", tenant: "tenantmark", deployment: "deploymark", provider: "provmark" };
    const c = client(v, { caller: () => caller });
    await c.listEntries(HOST);
    await c.release({ ...RELEASE, tenant: "tenantmark", deployment: "deploymark" } as never);
    const list = v.callsOf("listEntries")[0] as Record<string, unknown>;
    const rel = v.callsOf("release")[0] as Record<string, unknown>;
    expect(Object.keys(list).sort()).toEqual(["caller", "host"]);
    expect(Object.keys(rel).sort()).toEqual(["caller", "capability", "grantId", "ref", "target", "version"]);
    for (const a of [list, rel]) {
      expect(a.caller).toEqual({ principal: "user-1", sessionRef: "0123456789abcdef", clientLabel: "Claude" });
      const s = JSON.stringify(a);
      for (const m of ["tenantmark", "deploymark", "provmark"]) expect(s).not.toContain(m);
    }
    expect(rel.target).toEqual({ kind: "host", value: HOST });
  });

  it("omits version when it is not given", async () => {
    const v = stub();
    const { version: _v, ...noVersion } = RELEASE;
    v.entries = [{ ...ENTRY, version: undefined } as never];
    await client(v).release(noVersion);
    expect(Object.keys(v.callsOf("release")[0] as object)).not.toContain("version");
  });
});

describe("vaultClient: release refuses what its own request shows is unusable (R8)", () => {
  const NOW = 1_800_000_000_000;
  const at = (v: StubConsumerApi) => {
    const c = vaultClient({ VAULT: v, APPROVALS: {} }, { caller: CALLER, now: () => NOW });
    if (c === undefined) throw new Error("expected a client");
    return c;
  };

  it("refuses locators that do not cover the host exactly with ENTRY_CHANGED", async () => {
    for (const locators of [[], [{ host: "example.com", match: "subdomains" as const }], [{ host: HOST, match: "subdomains" as const }], [{ host: "other.example.com", match: "exact" as const }]]) {
      const v = stub();
      v.secrets["entry-1"]!.locators = locators;
      const e = await refusal(at(v).release(RELEASE));
      expect(e.code).toBe("entry-changed");
      expect(e.message).toBe(T.ENTRY_CHANGED);
    }
  });

  it("refuses a notAfter at or before now with GRANT_INVALID", async () => {
    for (const notAfter of [NOW, NOW - 1]) {
      const v = stub();
      v.secrets["entry-1"]!.notAfter = notAfter;
      const e = await refusal(at(v).release(RELEASE));
      expect(e.code).toBe("grant-invalid");
      expect(e.message).toBe(T.GRANT_INVALID);
    }
    const v = stub();
    v.secrets["entry-1"]!.notAfter = NOW + 1;
    expect((await at(v).release(RELEASE)).notAfter).toBe(NOW + 1);
  });

  it("refuses a cookie or header field whose name is not a token with VAULT_UNAVAILABLE", async () => {
    for (const kind of ["cookie", "header"] as const) {
      for (const name of ["X-A\r\nX-B", "bad name", "a:b", "é"]) {
        const v = stub();
        v.secrets["entry-1"]!.fields = [{ name, value: VALUE, kind }];
        expect((await refusal(at(v).release(RELEASE))).code).toBe("unavailable");
      }
    }
  });

  it("lets a password or text field with any name through, for the consumer's own refusal", async () => {
    const v = stub();
    v.secrets["entry-1"]!.fields = [{ name: "my password", value: VALUE, kind: "password" }];
    expect((await at(v).release(RELEASE)).fields[0]!.kind).toBe("password");
  });
});
