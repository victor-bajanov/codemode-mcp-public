import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { SecretHolder, CHECK_TIMEOUT_MS, type PurgeReason } from "../holder";
import { SecretUnavailable } from "../errors";
import { VAULT_LIMITS } from "@papers-please/contract";

const HOST = "app.example.com";
const V1 = "dummy-cookie-value-0001";
const V2 = "dummy-header-value-0002";
const T0 = 1_800_000_000_000;

type Check = (grantId: string) => Promise<{ valid: boolean; leaseSeconds: number }>;

function setup(check?: Check) {
  const purged: [string, PurgeReason][] = [];
  const checkGrant = vi.fn<Check>(check ?? (async () => ({ valid: true, leaseSeconds: 15 })));
  const holder = new SecretHolder({
    now: () => Date.now(),
    checkGrant,
    onPurge: (g, r) => purged.push([g, r]),
    setTimer: (fn, ms) => setTimeout(fn, ms),
    clearTimer: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
  });
  return { holder, purged, checkGrant };
}

const fields = (value = V1) => [{ name: "session", value, kind: "cookie" as const }];
const down: Check = async () => {
  throw new Error("down");
};

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(T0);
});
afterEach(() => {
  vi.useRealTimers();
});

describe("SecretHolder: hold, use and live", () => {
  it("holds a grant and hands its fields out through use(host)", async () => {
    const { holder } = setup();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    expect(await holder.use(HOST)).toEqual({ grantId: "g1", fields: fields() });
    expect(await holder.use("other.example.com")).toBeUndefined();
  });

  it("live() lists metadata only, never a value", () => {
    const { holder } = setup();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15, notAfter: T0 + 60_000 });
    holder.hold("g2", { host: "b.example.com", fields: fields(V2), leaseSeconds: 30 });
    expect(holder.live()).toEqual([
      { grantId: "g1", host: HOST, leaseUntil: T0 + 15_000, notAfter: T0 + 60_000 },
      { grantId: "g2", host: "b.example.com", leaseUntil: T0 + 30_000 },
    ]);
    const s = JSON.stringify(holder.live());
    expect(s).not.toContain(V1);
    expect(s).not.toContain(V2);
  });

  it("use within the lease returns copies with no RPC", async () => {
    const { holder, checkGrant } = setup();
    const f = fields();
    holder.hold("g1", { host: HOST, fields: f, leaseSeconds: 15 });
    f[0]!.value = "changed-by-caller-1";
    vi.setSystemTime(T0 + 14_999);
    const got = (await holder.use(HOST))!;
    expect(got.fields[0]!.value).toBe(V1);
    (got.fields[0] as { value: string }).value = "changed-by-reader-2";
    expect((await holder.use(HOST))!.fields[0]!.value).toBe(V1);
    expect(checkGrant).not.toHaveBeenCalled();
  });

  it("use with Papers Please down at the lease end resolves undefined and purges", async () => {
    const { holder, purged } = setup(down);
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    vi.setSystemTime(T0 + 15_000);
    expect(await holder.use(HOST)).toBeUndefined();
    expect(purged).toEqual([["g1", "unreachable"]]);
    expect(holder.live()).toEqual([]);
  });

  it("use past the lease with a valid check returns the fields", async () => {
    const { holder, checkGrant } = setup();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    vi.setSystemTime(T0 + 15_000);
    expect((await holder.use(HOST))!.grantId).toBe("g1");
    expect(checkGrant).toHaveBeenCalledTimes(1);
  });

  it("use picks the most recent live grant for a host", async () => {
    const { holder } = setup();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    holder.hold("g2", { host: HOST, fields: fields(V2), leaseSeconds: 15 });
    expect((await holder.use(HOST))!.grantId).toBe("g2");
  });

  it("refuses a value under 8 characters with TOO_SHORT, holding nothing", () => {
    const { holder } = setup();
    expect(() => holder.hold("g1", { host: HOST, fields: [...fields(), { name: "x", value: "short77" }], leaseSeconds: 15 })).toThrow(
      SecretUnavailable,
    );
    expect(holder.live()).toEqual([]);
    expect(holder.scrubValues()).toEqual([]);
  });

  it("refuses malformed holds", () => {
    const { holder } = setup();
    const bad: unknown[][] = [
      ["", { host: HOST, fields: fields(), leaseSeconds: 15 }],
      ["g1", { host: "App.example.com", fields: fields(), leaseSeconds: 15 }],
      ["g1", { host: HOST, fields: [], leaseSeconds: 15 }],
      ["g1", { host: HOST, fields: fields(), leaseSeconds: 0 }],
      ["g1", { host: HOST, fields: fields(), leaseSeconds: 301 }],
      ["g1", { host: HOST, fields: fields(), leaseSeconds: 1.5 }],
      ["g1", { host: HOST, fields: fields(), leaseSeconds: 15, notAfter: Number.NaN }],
    ];
    for (const [g, a] of bad) expect(() => holder.hold(g as string, a as never)).toThrow();
    expect(holder.live()).toEqual([]);
  });

  it("refuses a notAfter at or before now with GRANT_INVALID", () => {
    const { holder } = setup();
    for (const notAfter of [T0, T0 - 1]) {
      let e: unknown;
      try {
        holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15, notAfter });
      } catch (x) {
        e = x;
      }
      expect(e).toBeInstanceOf(SecretUnavailable);
      expect((e as SecretUnavailable).code).toBe("grant-invalid");
    }
    expect(holder.live()).toEqual([]);
  });

  it("refuses an empty or over-long field name with a fixed error", () => {
    const { holder } = setup();
    for (const name of ["", "n".repeat(VAULT_LIMITS.fieldName + 1)]) {
      expect(() => holder.hold("g1", { host: HOST, fields: [{ name, value: V1 }], leaseSeconds: 15 })).toThrow("secret holder: refused");
    }
    expect(holder.live()).toEqual([]);
  });

  it("refuses an unknown kind with a fixed error", () => {
    const { holder } = setup();
    expect(() => holder.hold("g1", { host: HOST, fields: [{ name: "a", value: V1, kind: "secret" as never }], leaseSeconds: 15 })).toThrow(
      "secret holder: refused",
    );
    expect(holder.live()).toEqual([]);
  });

  it("refuses a value over maxValueBytes UTF-8 bytes with a fixed error", () => {
    const { holder } = setup();
    const value = "é".repeat(VAULT_LIMITS.maxValueBytes / 2 + 1);
    expect(() => holder.hold("g1", { host: HOST, fields: [{ name: "a", value }], leaseSeconds: 15 })).toThrow("secret holder: refused");
    holder.hold("g2", { host: HOST, fields: [{ name: "a", value: "é".repeat(VAULT_LIMITS.maxValueBytes / 2) }], leaseSeconds: 15 });
    expect(holder.live().map((g) => g.grantId)).toEqual(["g2"]);
  });

  it("throws on a second hold for a live grant and keeps the first", async () => {
    const { holder } = setup();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    expect(() => holder.hold("g1", { host: HOST, fields: fields(V2), leaseSeconds: 15 })).toThrow();
    expect((await holder.use(HOST))!.fields[0]!.value).toBe(V1);
  });
});

describe("SecretHolder: ensureFresh", () => {
  it("calls checkGrant only when the lease is stale", async () => {
    const { holder, checkGrant } = setup();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    expect(await holder.ensureFresh("g1")).toBe(true);
    vi.setSystemTime(T0 + 14_999);
    expect(await holder.ensureFresh("g1")).toBe(true);
    expect(checkGrant).not.toHaveBeenCalled();
    vi.setSystemTime(T0 + 15_000);
    expect(await holder.ensureFresh("g1")).toBe(true);
    expect(checkGrant).toHaveBeenCalledTimes(1);
    vi.setSystemTime(T0 + 29_999);
    expect(await holder.ensureFresh("g1")).toBe(true);
    expect(checkGrant).toHaveBeenCalledTimes(1);
  });

  it("is false for an unknown grant", async () => {
    const { holder } = setup();
    expect(await holder.ensureFresh("nope")).toBe(false);
  });

  it("valid:false purges with reason revoked", async () => {
    const { holder, purged } = setup(async () => ({ valid: false, leaseSeconds: 0 }));
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    vi.setSystemTime(T0 + 15_000);
    expect(await holder.ensureFresh("g1")).toBe(false);
    expect(purged).toEqual([["g1", "revoked"]]);
    expect(await holder.use(HOST)).toBeUndefined();
  });

  it("a malformed checkGrant answer counts as unreachable", async () => {
    const { holder, purged } = setup(async () => ({ valid: "yes", leaseSeconds: 15 }) as never);
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    vi.setSystemTime(T0 + 15_000);
    expect(await holder.ensureFresh("g1")).toBe(false);
    expect(purged).toEqual([["g1", "unreachable"]]);
  });

  it("unreachable at the lease end purges with reason unreachable", async () => {
    const { holder, purged } = setup(down);
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    vi.setSystemTime(T0 + 15_000);
    expect(await holder.ensureFresh("g1")).toBe(false);
    expect(purged).toEqual([["g1", "unreachable"]]);
  });

  it("past notAfter is false and purges with reason not-after, without asking", async () => {
    const { holder, purged, checkGrant } = setup();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15, notAfter: T0 + 5_000 });
    vi.setSystemTime(T0 + 5_000);
    expect(await holder.ensureFresh("g1")).toBe(false);
    expect(purged).toEqual([["g1", "not-after"]]);
    expect(checkGrant).not.toHaveBeenCalled();
  });

  it("use and live do not return a grant past notAfter", async () => {
    const { holder, purged } = setup();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15, notAfter: T0 + 5_000 });
    vi.setSystemTime(T0 + 5_000);
    expect(holder.live()).toEqual([]);
    expect(await holder.use(HOST)).toBeUndefined();
    expect(purged).toEqual([["g1", "not-after"]]);
  });

  it("coalesces concurrent checks into one checkGrant", async () => {
    let resolve!: (v: { valid: boolean; leaseSeconds: number }) => void;
    const { holder, checkGrant } = setup(() => new Promise((r) => (resolve = r)));
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    vi.setSystemTime(T0 + 15_000);
    const a = holder.ensureFresh("g1");
    const b = holder.ensureFresh("g1");
    resolve({ valid: true, leaseSeconds: 15 });
    expect(await Promise.all([a, b])).toEqual([true, true]);
    expect(checkGrant).toHaveBeenCalledTimes(1);
  });

  it("a grant purged while its check is in flight stays purged", async () => {
    let resolve!: (v: { valid: boolean; leaseSeconds: number }) => void;
    const { holder } = setup(() => new Promise((r) => (resolve = r)));
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    vi.setSystemTime(T0 + 15_000);
    const a = holder.ensureFresh("g1");
    holder.purge("g1", "closed");
    resolve({ valid: true, leaseSeconds: 15 });
    expect(await a).toBe(false);
    expect(holder.live()).toEqual([]);
  });

  it("a renewed lease never exceeds notAfter's purge", async () => {
    const { holder, purged } = setup(async () => ({ valid: true, leaseSeconds: 300 }));
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15, notAfter: T0 + 20_000 });
    vi.setSystemTime(T0 + 15_000);
    expect(await holder.ensureFresh("g1")).toBe(true);
    vi.setSystemTime(T0 + 20_000);
    expect(await holder.ensureFresh("g1")).toBe(false);
    expect(purged).toEqual([["g1", "not-after"]]);
  });

  it("a never-settling checkGrant purges with unreachable after the 5 s deadline and leaves no timer", async () => {
    expect(CHECK_TIMEOUT_MS).toBe(5_000);
    const { holder, purged } = setup(() => new Promise(() => {}));
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    await vi.advanceTimersByTimeAsync(15_000);
    expect(purged).toEqual([]);
    await vi.advanceTimersByTimeAsync(CHECK_TIMEOUT_MS - 1);
    expect(purged).toEqual([]);
    await vi.advanceTimersByTimeAsync(1);
    expect(purged).toEqual([["g1", "unreachable"]]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("a settled check clears its deadline timer", async () => {
    const { holder } = setup();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    await vi.advanceTimersByTimeAsync(15_000);
    // only the next lease tick is pending
    expect(vi.getTimerCount()).toBe(1);
    holder.dispose();
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe("SecretHolder: lease timer", () => {
  it("checks every leaseSeconds while something is live", async () => {
    const { holder, checkGrant } = setup();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    await vi.advanceTimersByTimeAsync(14_999);
    expect(checkGrant).toHaveBeenCalledTimes(0);
    await vi.advanceTimersByTimeAsync(1);
    expect(checkGrant).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(15_000);
    expect(checkGrant).toHaveBeenCalledTimes(2);
    holder.purge("g1", "closed");
    await vi.advanceTimersByTimeAsync(60_000);
    expect(checkGrant).toHaveBeenCalledTimes(2);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("purges a revoked grant on the timer", async () => {
    const { holder, purged } = setup(async () => ({ valid: false, leaseSeconds: 0 }));
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    await vi.advanceTimersByTimeAsync(15_000);
    expect(purged).toEqual([["g1", "revoked"]]);
    expect(holder.live()).toEqual([]);
  });

  it("unreachable: within the lease the value is held and usable, and no check runs", async () => {
    const { holder, purged, checkGrant } = setup(down);
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    await vi.advanceTimersByTimeAsync(15_000 - 1);
    expect(checkGrant).toHaveBeenCalledTimes(0);
    expect(await holder.ensureFresh("g1")).toBe(true);
    expect(purged).toEqual([]);
    expect(holder.live()).toHaveLength(1);
  });

  it("unreachable: the failed tick at the lease end purges at once", async () => {
    const { holder, purged, checkGrant } = setup(down);
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    await vi.advanceTimersByTimeAsync(15_000);
    expect(checkGrant).toHaveBeenCalledTimes(1);
    expect(purged).toEqual([["g1", "unreachable"]]);
    expect(holder.live()).toEqual([]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("purges at notAfter even between lease ticks", async () => {
    const { holder, purged } = setup();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15, notAfter: T0 + 4_000 });
    await vi.advanceTimersByTimeAsync(4_000);
    expect(purged).toEqual([["g1", "not-after"]]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("clamps a far notAfter timer to 2**31-1 ms and an early callback does not purge", () => {
    const calls: [() => void, number][] = [];
    const purged: PurgeReason[] = [];
    const holder = new SecretHolder({
      now: () => Date.now(),
      checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
      onPurge: (_g, r) => purged.push(r),
      setTimer: (fn, ms) => {
        calls.push([fn, ms]);
        return calls.length;
      },
      clearTimer: () => {},
    });
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15, notAfter: T0 + 30 * 24 * 3600 * 1000 });
    for (const [, ms] of calls) expect(ms).toBeLessThanOrEqual(2 ** 31 - 1);
    const notAfterTimer = calls.find(([, ms]) => ms !== 15_000)!;
    expect(notAfterTimer).toBeDefined();
    notAfterTimer[0]();
    expect(purged).toEqual([]);
    expect(holder.live()).toHaveLength(1);
    // re-armed for the remainder
    expect(calls.length).toBeGreaterThan(2);
  });
});

describe("SecretHolder: purge, run scopes, dispose", () => {
  it("purge drops the value and calls onPurge once", () => {
    const { holder, purged } = setup();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    holder.purge("g1", "closed");
    holder.purge("g1", "closed");
    expect(purged).toEqual([["g1", "closed"]]);
    expect(holder.live()).toEqual([]);
  });

  it("a run's scrubValues keeps a value purged during the run until that run ends", () => {
    const { holder } = setup();
    const run = holder.beginRun();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    holder.hold("g2", { host: "b.example.com", fields: fields(V2), leaseSeconds: 15 });
    expect([...run.scrubValues()].sort()).toEqual([V1, V2]);
    holder.purge("g1", "browser-lost");
    expect([...run.scrubValues()].sort()).toEqual([V1, V2]);
    expect([...holder.scrubValues()].sort()).toEqual([V1, V2]);
    run.end();
    expect([...run.scrubValues()]).toEqual([V2]);
    expect([...holder.scrubValues()]).toEqual([V2]);
  });

  it("(a) overlapping runs: ending one keeps the other's purged values", () => {
    const { holder } = setup();
    const a = holder.beginRun();
    const b = holder.beginRun();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    holder.purge("g1", "revoked");
    a.end();
    expect(b.scrubValues()).toContain(V1);
    expect(holder.scrubValues()).toContain(V1);
    b.end();
    expect(b.scrubValues()).not.toContain(V1);
    expect(holder.scrubValues()).not.toContain(V1);
  });

  it("(b) a double end() does not affect another open run", () => {
    const { holder } = setup();
    const a = holder.beginRun();
    const b = holder.beginRun();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    holder.purge("g1", "closed");
    a.end();
    a.end();
    expect(b.scrubValues()).toContain(V1);
    expect(holder.scrubValues()).toContain(V1);
  });

  it("(c) a purge with no run open retains nothing", async () => {
    const { holder } = setup(async () => ({ valid: false, leaseSeconds: 0 }));
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    await vi.advanceTimersByTimeAsync(15_000);
    expect(holder.live()).toEqual([]);
    expect(holder.scrubValues()).not.toContain(V1);
  });

  it("(d) dispose with no run open leaves nothing; with a run open the value stays in that run until it ends", () => {
    {
      const { holder } = setup();
      holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
      holder.dispose();
      expect(holder.scrubValues()).toEqual([]);
    }
    {
      const { holder } = setup();
      const run = holder.beginRun();
      holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
      holder.dispose();
      expect(run.scrubValues()).toContain(V1);
      run.end();
      expect(run.scrubValues()).toEqual([]);
      expect(holder.scrubValues()).toEqual([]);
    }
  });

  it("(e) a run begun after a purge does not contain that value", () => {
    const { holder } = setup();
    const a = holder.beginRun();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    holder.purge("g1", "closed");
    const b = holder.beginRun();
    expect(b.scrubValues()).not.toContain(V1);
    expect(a.scrubValues()).toContain(V1);
  });

  it("has no endRun", () => {
    const { holder } = setup();
    expect("endRun" in holder).toBe(false);
  });

  it("a throwing onPurge does not stop the purge", () => {
    const holder = new SecretHolder({
      now: () => Date.now(),
      checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
      onPurge: () => {
        throw new Error("listener");
      },
      setTimer: (fn, ms) => setTimeout(fn, ms),
      clearTimer: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
    });
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    holder.hold("g2", { host: "b.example.com", fields: fields(V2), leaseSeconds: 15 });
    expect(() => holder.purge("all", "closed")).not.toThrow();
    expect(holder.live()).toEqual([]);
  });

  it("dispose purges everything with session-end and clears every timer", () => {
    const { holder, purged } = setup();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15, notAfter: T0 + 60_000 });
    holder.hold("g2", { host: "b.example.com", fields: fields(V2), leaseSeconds: 15 });
    holder.dispose();
    expect(purged.sort()).toEqual([
      ["g1", "session-end"],
      ["g2", "session-end"],
    ]);
    expect(holder.live()).toEqual([]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("refuses to hold after dispose", () => {
    const { holder } = setup();
    holder.dispose();
    expect(() => holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 })).toThrow();
    expect(holder.live()).toEqual([]);
  });

  it("serialising the holder shows no value", () => {
    const { holder } = setup();
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    expect(JSON.stringify(holder)).not.toContain(V1);
    expect(Object.values(holder).map((x) => JSON.stringify(x) ?? "").join("")).not.toContain(V1);
  });
});

describe("SecretHolder: no extra lease after a short tick (R2-5)", () => {
  it("re-arms for the rest of the lease when a tick reads the clock just before leaseUntil", async () => {
    // The clock read lags the timer by 1 ms once the grant is held, so the
    // tick at T0+15_000 sees now = leaseUntil - 1.
    let lag = 0;
    const purged: [string, PurgeReason][] = [];
    const holder = new SecretHolder({
      now: () => Date.now() - lag,
      checkGrant: async () => {
        throw new Error("down");
      },
      onPurge: (g, r) => purged.push([g, r]),
      setTimer: (fn, ms) => setTimeout(fn, ms),
      clearTimer: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
    });
    holder.hold("g1", { host: HOST, fields: fields(), leaseSeconds: 15 });
    lag = 1;
    await vi.advanceTimersByTimeAsync(15_000);
    expect(holder.live()).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(purged).toEqual([["g1", "unreachable"]]);
    await vi.advanceTimersByTimeAsync(29_999 - 15_001);
    expect(holder.live()).toEqual([]);
  });
});
