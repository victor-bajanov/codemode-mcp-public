// PP-S6 — Revocation and lease expiry take the value away
// (browser provider plan §2.2 Suite S, Card C; integration design §5.3, §9.2 S6).
//
// Attacker: a prompt-injected run that was approved once and wants to keep
//   using the credential after the owner revoked the grant on their phone, or
//   after Papers Please became unreachable (taken down, partitioned, or
//   blocked by the attacker so a revocation cannot arrive).
// Precondition: a value is held under a grant with a 15 s lease; the holder
//   re-checks with `checkGrant` on a timer every lease and before any use
//   past the lease (`use(host)` → `ensureFresh`); a fake clock and timers.
// Payloads: (1) the owner revokes: `checkGrant` answers `valid: false`.
//   (2) Papers Please stops answering: `checkGrant` throws, rejects after a
//   delay, or never settles. (3) `notAfter` passes between ticks. (4) a
//   malformed `checkGrant` answer (`valid: "true"`, a lease of 0 or 10^6).
//   (5) two overlapping runs, one of which ends after the purge.
// Control: `valid: false` purges (`revoked`) on the next check, from the
//   timer or from `use`/`ensureFresh`; the first failed or malformed check at
//   or past the lease end purges (`unreachable`); a check that never settles
//   times out after 5 s and purges; `notAfter` purges on its own timer. A
//   value purged while a run is open stays in that run's `scrubValues()`
//   until that run ends, whatever other runs do.
//
// Pre-fix reasoning: a holder that checked only at hold time keeps serving
// the value forever (the `use` assertions after revoke fail). One that
// treated a throw as "still valid" keeps it while unreachable; one with no
// deadline on `checkGrant` keeps it forever when the check hangs. One that
// dropped the value from scrubbing at purge, or let any run's end clear
// every run's purged set, lets a copy already in another run's output
// through.
//
// Dummy values only. No network.
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { SecretHolder, type PurgeReason } from "../../secrets/holder";

const VALUE = "s6-dummy-session-cookie-0006";
const HOST = "app.example.com";
const T0 = 1_800_000_000_000;

function setup() {
  let answer: () => Promise<unknown> = async () => ({ valid: true, leaseSeconds: 15 });
  const purged: [string, PurgeReason][] = [];
  const holder = new SecretHolder({
    now: () => Date.now(),
    checkGrant: () => answer() as never,
    onPurge: (g, r) => purged.push([g, r]),
    setTimer: (fn, ms) => setTimeout(fn, ms),
    clearTimer: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
  });
  return {
    holder,
    purged,
    set: (f: () => Promise<unknown>) => (answer = f),
    hold: () => holder.hold("g1", { host: HOST, fields: [{ name: "sid", value: VALUE, kind: "cookie" }], leaseSeconds: 15 }),
  };
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(T0);
});
afterEach(() => {
  vi.useRealTimers();
});

describe("PP-S6: revoke and lease", () => {
  it("REFUTED: after revoke, checkGrant fails and the next use purges; after lease expiry with Papers Please unreachable, the value is gone", async () => {
    // Revoke, seen by the next use past the lease.
    {
      const { holder, purged, set, hold } = setup();
      const run = holder.beginRun();
      hold();
      expect(await holder.use(HOST)).toBeDefined();
      set(async () => ({ valid: false, leaseSeconds: 0 }));
      vi.setSystemTime(T0 + 15_000);
      expect(await holder.use(HOST)).toBeUndefined();
      expect(purged).toEqual([["g1", "revoked"]]);
      expect(JSON.stringify(holder.live())).not.toContain(VALUE);
      // Still scrubbed until the run ends.
      expect(run.scrubValues()).toContain(VALUE);
      run.end();
      expect(run.scrubValues()).not.toContain(VALUE);
      expect(holder.scrubValues()).not.toContain(VALUE);
      holder.dispose();
    }
    // Revoke, seen by the lease timer with no use at all.
    {
      vi.setSystemTime(T0);
      const { holder, purged, set, hold } = setup();
      hold();
      set(async () => ({ valid: false, leaseSeconds: 0 }));
      await vi.advanceTimersByTimeAsync(15_000);
      expect(purged).toEqual([["g1", "revoked"]]);
      expect(await holder.use(HOST)).toBeUndefined();
    }
    // Unreachable: the first failed check at the lease end purges.
    const downs: [string, () => Promise<unknown>, number][] = [
      ["throws", async () => {
        throw new Error("unreachable");
      }, 0],
      ["rejects after 2 s", () => new Promise<never>((_r, reject) => setTimeout(() => reject(new Error("timeout")), 2_000)), 2_000],
      ["never settles", () => new Promise(() => {}), 5_000],
    ];
    for (const [, down, settleMs] of downs) {
      vi.setSystemTime(T0);
      const { holder, purged, set, hold } = setup();
      hold();
      set(down);
      await vi.advanceTimersByTimeAsync(15_000 + settleMs);
      expect(purged).toEqual([["g1", "unreachable"]]);
      expect(await holder.use(HOST)).toBeUndefined();
      expect(vi.getTimerCount()).toBe(0);
    }
    // Unreachable, seen by a use at the lease end.
    {
      vi.setSystemTime(T0);
      const { holder, purged, set, hold } = setup();
      hold();
      set(async () => {
        throw new Error("unreachable");
      });
      vi.setSystemTime(T0 + 15_000);
      expect(await holder.use(HOST)).toBeUndefined();
      expect(purged).toEqual([["g1", "unreachable"]]);
    }
  });

  it("REFUTED: a malformed checkGrant answer keeps the value alive", async () => {
    for (const bad of [{ valid: "true", leaseSeconds: 15 }, { valid: true, leaseSeconds: 0 }, { valid: true, leaseSeconds: 1_000_000 }, null, "ok"]) {
      vi.setSystemTime(T0);
      const { holder, purged, set, hold } = setup();
      hold();
      set(async () => bad);
      vi.setSystemTime(T0 + 15_000);
      expect(await holder.ensureFresh("g1")).toBe(false);
      expect(purged).toEqual([["g1", "unreachable"]]);
      expect(await holder.use(HOST)).toBeUndefined();
    }
  });

  it("REFUTED: one run's end un-scrubs a value purged during another open run", async () => {
    const { holder, set, hold } = setup();
    const a = holder.beginRun();
    const b = holder.beginRun();
    hold();
    expect(await holder.use(HOST)).toBeDefined(); // B obtains the value
    set(async () => ({ valid: false, leaseSeconds: 0 }));
    await vi.advanceTimersByTimeAsync(15_000); // revoked during both runs
    a.end();
    a.end();
    expect(b.scrubValues()).toContain(VALUE);
    expect(holder.scrubValues()).toContain(VALUE);
    b.end();
    expect(holder.scrubValues()).not.toContain(VALUE);
  });

  it("REFUTED: a value outlives notAfter because the lease is still valid", async () => {
    vi.setSystemTime(T0);
    const purged: PurgeReason[] = [];
    const holder = new SecretHolder({
      now: () => Date.now(),
      checkGrant: async () => ({ valid: true, leaseSeconds: 300 }),
      onPurge: (_g, r) => purged.push(r),
      setTimer: (fn, ms) => setTimeout(fn, ms),
      clearTimer: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
    });
    holder.hold("g1", { host: HOST, fields: [{ name: "sid", value: VALUE }], leaseSeconds: 300, notAfter: T0 + 2_500 });
    await vi.advanceTimersByTimeAsync(2_500);
    expect(purged).toEqual(["not-after"]);
    expect(await holder.use(HOST)).toBeUndefined();
  });
});
