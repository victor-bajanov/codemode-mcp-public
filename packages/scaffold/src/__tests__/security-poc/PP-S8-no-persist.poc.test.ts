// PP-S8 — The holder and the vault client persist nothing
// (browser provider plan §2.2 Suite S, Card C; integration design §5.2, §5.3, §9.2 S8).
//
// Attacker: anyone who later reads Durable Object storage, KV, R2 or D1 (an
//   operator dashboard, a backup, a bug that returns stored rows, a future
//   provider that lists storage). A released credential written there would
//   outlive its grant and its lease.
// Precondition: the vault client gets an `env` that also carries fake DO
//   storage, KV, R2 and D1 bindings; the holder gets only its five
//   dependencies. A full release → hold → check → purge → dispose runs.
// Payloads: an `env` and a deps object that record every property read;
//   fake stores that record every call.
// Control: `vaultClient` reads only `env.VAULT` and `env.APPROVALS`; the
//   holder reads only its five dependencies and keeps its state in private
//   fields; no non-test file under `secrets/` names a storage API.
//   (Card I's `secrets-session-no-persist.test.ts` proves the same for the
//   session as a whole.)
//
// Pre-fix reasoning: a holder that took `ctx.storage` "to survive eviction"
// or a client that cached releases in KV reads a forbidden key (the access
// log assertion fails) and writes to a fake store (the zero-writes
// assertion fails). A holder with a public `grants` map shows the value in
// `JSON.stringify(holder)`.
//
// Dummy values only. No network.
import { describe, it, expect, vi, afterEach } from "vitest";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { vaultClient } from "../../secrets/vault-client";
import { SecretHolder, type SecretHolderDeps } from "../../secrets/holder";
import { createStubConsumerApi } from "../../secrets/testing/stub-consumer-api";

const VALUE = "s8-dummy-session-cookie-0008";
const HOST = "app.example.com";
const SECRETS_DIR = fileURLToPath(new URL("../../secrets/", import.meta.url));

function recordingStore(writes: string[], name: string): object {
  return new Proxy(
    {},
    {
      get: (_t, p) => (...args: unknown[]) => {
        writes.push(`${name}.${String(p)}(${JSON.stringify(args)})`);
        return Promise.resolve(undefined);
      },
    },
  );
}

function tracked<T extends object>(target: T, reads: string[]): T {
  return new Proxy(target, {
    get: (t, p, r) => {
      reads.push(String(p));
      return Reflect.get(t, p, r);
    },
  });
}

afterEach(() => {
  vi.useRealTimers();
});

describe("PP-S8: no persist", () => {
  it("REFUTED: nothing is written to Durable Object storage, KV or R2 during release", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_800_000_000_000);
    const writes: string[] = [];
    const envReads: string[] = [];
    const depReads: string[] = [];
    const vault = createStubConsumerApi({
      entries: [{ ref: "e1", label: "L", locators: [{ host: HOST, match: "exact" }] }],
      secrets: { e1: { fields: [{ name: "sid", value: VALUE, kind: "cookie" }] } },
    }).allowGrant("g1");
    const env = tracked(
      {
        VAULT: vault,
        APPROVALS: {},
        STORAGE: recordingStore(writes, "storage"),
        KV: recordingStore(writes, "kv"),
        BUCKET: recordingStore(writes, "r2"),
        DB: recordingStore(writes, "d1"),
      },
      envReads,
    );
    const client = vaultClient(env, { caller: { principal: "p", sessionRef: "0123456789abcdef" } })!;
    expect(await client.listEntries(HOST)).toHaveLength(1);
    const r = await client.release({ grantId: "g1", capability: "x:y", target: { kind: "host", value: HOST }, ref: "e1" });

    const deps: SecretHolderDeps & { storage?: unknown } = {
      now: () => Date.now(),
      checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
      onPurge: () => {},
      setTimer: (fn, ms) => setTimeout(fn, ms),
      clearTimer: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
      storage: recordingStore(writes, "deps.storage"),
    };
    const holder = new SecretHolder(tracked(deps, depReads));
    holder.hold("g1", { host: HOST, fields: r.fields, leaseSeconds: r.leaseSeconds });
    await vi.advanceTimersByTimeAsync(15_000);
    vi.setSystemTime(Date.now() + 15_000);
    await holder.ensureFresh("g1");
    expect(JSON.stringify(holder)).not.toContain(VALUE);
    expect(Object.getOwnPropertyNames(holder)).toEqual([]);
    holder.purge("g1", "closed");
    holder.dispose();

    expect(writes).toEqual([]);
    expect([...new Set(envReads)].sort()).toEqual(["APPROVALS", "VAULT"]);
    expect(new Set(depReads)).toEqual(new Set(["now", "checkGrant", "onPurge", "setTimer", "clearTimer"]));
  });

  it("REFUTED: a non-test file under secrets/ names a storage API", () => {
    const files: string[] = [];
    const walk = (d: string) => {
      for (const n of readdirSync(d)) {
        const p = join(d, n);
        if (statSync(p).isDirectory()) {
          if (n !== "__tests__") walk(p);
        } else if (n.endsWith(".ts") && !n.endsWith(".test.ts")) files.push(p);
      }
    };
    walk(SECRETS_DIR);
    expect(files.length).toBeGreaterThan(0);
    const banned = /\b(storage|KVNamespace|R2Bucket|D1Database|DurableObjectStorage|localStorage|sessionStorage|indexedDB|caches|writeFile\w*|appendFile\w*)\b|\.put\(|\.prepare\(/;
    const offenders = files.filter((f) => banned.test(readFileSync(f, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "")));
    expect(offenders).toEqual([]);
  });
});
