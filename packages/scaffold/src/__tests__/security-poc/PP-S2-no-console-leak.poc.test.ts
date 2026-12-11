// PP-S2 — No live value in console output, release through purge
// (browser provider plan §2.2 Suite S, Card C; integration design §5.4, §9.2 S2).
//
// Attacker: anyone who can read the Worker's logs (Workers Logs, a Tail
//   Worker, Logpush to a third party) or a future maintainer who adds a debug
//   line. A `console.log(request)` or a logged error built from a vault answer
//   would put a released credential into a log store that is neither scrubbed
//   nor access-controlled like the vault.
// Precondition: every `console` method is captured; the vault client, the
//   holder and their failure paths run end to end against the stub vault and
//   a fake clock: release, hold, a stale-lease check, a revoke, an
//   unreachable purge, a not-after purge, dispose, and malformed or throwing
//   vault answers that embed the value.
// Payloads: dummy values; vault errors and answers that carry the value.
// Control: the secrets package never calls `console` (static: no `console`
//   reference in any non-test file under `packages/scaffold/src/secrets/` or
//   `packages/providers/browser/src/`), and its errors are fixed text.
//
// Pre-fix reasoning: a client that logged "vault refused: " + JSON of the
// answer, or a holder that logged the purged grant's fields, puts the value
// in the capture: the dynamic assertion fails. A `console.debug` left in any
// non-test secrets or browser file fails the static scan even when no test
// reaches it.
//
// Dummy values only. No network.
import { describe, it, expect, vi, afterEach } from "vitest";
import { readdirSync, readFileSync, existsSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { vaultClient } from "../../secrets/vault-client";
import { SecretHolder, type PurgeReason } from "../../secrets/holder";
import { createStubConsumerApi } from "../../secrets/testing/stub-consumer-api";

const VALUE = "s2-dummy-session-cookie-0002";
const HOST = "app.example.com";
const SECRETS_DIR = fileURLToPath(new URL("../../secrets/", import.meta.url));
const BROWSER_SRC = fileURLToPath(new URL("../../../../providers/browser/src/", import.meta.url));

function capture(): { text: () => string; restore: () => void } {
  const lines: string[] = [];
  const spies = (Object.keys(console) as (keyof Console)[])
    .filter((k) => typeof console[k] === "function")
    .map((k) =>
      vi.spyOn(console, k as never).mockImplementation(((...args: unknown[]) => {
        lines.push(args.map((a) => (a instanceof Error ? `${a.message} ${a.stack}` : typeof a === "string" ? a : JSON.stringify(a))).join(" "));
      }) as never),
    );
  return { text: () => lines.join("\n"), restore: () => spies.forEach((s) => s.mockRestore()) };
}

function sourceFiles(dir: string): string[] {
  if (!existsSync(dir)) return [];
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) {
      if (name === "__tests__" || name === "node_modules") continue;
      out.push(...sourceFiles(p));
    } else if (/\.(ts|js|mjs)$/.test(name) && !/\.test\.(ts|js)$/.test(name)) {
      out.push(p);
    }
  }
  return out;
}

/** Any `console` identifier outside block comments and whole-line `//`
 *  comments (a trailing `//` is not stripped, so a URL in a string cannot
 *  hide code after it). Aliasing (`const c = console`) counts. */
function usesConsole(src: string): boolean {
  const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  return /\bconsole\b/.test(code);
}

afterEach(() => {
  vi.useRealTimers();
});

describe("PP-S2: no console leak", () => {
  it("REFUTED: no live value appears in captured console output across the release, inject and purge paths", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_800_000_000_000);
    const cap = capture();
    try {
      const vault = createStubConsumerApi({
        entries: [{ ref: "e1", label: "L", locators: [{ host: HOST, match: "exact" }] }],
        secrets: { e1: { fields: [{ name: "sid", value: VALUE, kind: "cookie" }], leaseSeconds: 15, notAfter: Date.now() + 600_000 } },
      }).allowGrant("g1");
      const client = vaultClient({ VAULT: vault, APPROVALS: {} }, { caller: { principal: "p", sessionRef: "0123456789abcdef" } })!;
      const req = { grantId: "g1", capability: "browser:credentials.release", target: { kind: "host" as const, value: HOST }, ref: "e1" };
      const released = await client.release(req);

      // Vault failures that embed the value.
      for (const b of [
        { throws: new Error(`vault: ${VALUE}`) },
        { returns: { ok: false, code: "unavailable", detail: VALUE } },
        { returns: { ok: true, fields: [{ name: "sid", value: VALUE, kind: "weird" }], locators: [], leaseSeconds: 15 } },
        { returns: { ok: true, fields: [{ name: "sid", value: VALUE }], locators: [], leaseSeconds: VALUE } },
      ]) {
        vault.script("release", { ...b, once: true });
        await client.release(req).catch(() => {});
      }

      let check: () => Promise<{ valid: boolean; leaseSeconds: number }> = async () => ({ valid: true, leaseSeconds: 15 });
      const purged: PurgeReason[] = [];
      const holder = new SecretHolder({
        now: () => Date.now(),
        checkGrant: () => check(),
        onPurge: (_g, r) => purged.push(r),
        setTimer: (fn, ms) => setTimeout(fn, ms),
        clearTimer: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
      });
      holder.hold("g1", { host: HOST, fields: released.fields, leaseSeconds: released.leaseSeconds, ...(released.notAfter ? { notAfter: released.notAfter } : {}) });
      await vi.advanceTimersByTimeAsync(15_000); // lease tick, valid
      await holder.ensureFresh("g1");
      await holder.use(HOST);
      check = async () => {
        throw new Error(`down ${VALUE}`);
      };
      await vi.advanceTimersByTimeAsync(30_000); // unreachable past the lease
      holder.hold("g2", { host: HOST, fields: released.fields, leaseSeconds: 15 });
      check = async () => ({ valid: false, leaseSeconds: 0 });
      await vi.advanceTimersByTimeAsync(15_000); // revoked
      holder.hold("g3", { host: HOST, fields: released.fields, leaseSeconds: 15, notAfter: Date.now() + 1_000 });
      await vi.advanceTimersByTimeAsync(1_000); // not-after
      holder.hold("g4", { host: HOST, fields: released.fields, leaseSeconds: 15 });
      try {
        holder.hold("g4", { host: HOST, fields: released.fields, leaseSeconds: 15 });
      } catch {
        // refused second hold
      }
      try {
        holder.hold("g5", { host: HOST, fields: [{ name: "x", value: "zq7xw" }], leaseSeconds: 15 });
      } catch {
        // refused short value
      }
      holder.dispose();
      expect(purged).toEqual(["unreachable", "revoked", "not-after", "session-end"]);
    } finally {
      cap.restore();
    }
    expect(cap.text()).not.toContain(VALUE);
    expect(cap.text()).not.toContain("zq7xw");
  });

  it("REFUTED: a non-test file under secrets/ or providers/browser/src/ calls console", () => {
    const files = [...sourceFiles(SECRETS_DIR), ...sourceFiles(BROWSER_SRC)];
    expect(files.length).toBeGreaterThan(0);
    const offenders = files.filter((f) => usesConsole(readFileSync(f, "utf8")));
    expect(offenders).toEqual([]);
  });

  it("the static scan bites", () => {
    expect(usesConsole("const x = 1;\nconsole.log(x);")).toBe(true);
    expect(usesConsole("globalThis.console['log'](x)")).toBe(true);
    expect(usesConsole("const c = console; c.log(x)")).toBe(true);
    expect(usesConsole('const u = "https://a.test"; console.log(u)')).toBe(true);
    expect(usesConsole("  // never console.log a request\nconst x = 1;")).toBe(false);
    expect(usesConsole("/* console.log */ const x = 1;")).toBe(false);
  });
});
