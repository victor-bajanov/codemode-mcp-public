/**
 * Released values, in memory only (plan §2.2; spec §5.3; C adjudication
 * R1, R3, R5, R6). The holder is given no storage handle and reaches none:
 * its state lives in private fields, so serialising or cloning the instance
 * shows nothing.
 *
 * A grant is purged (values dropped, `onPurge` called once) when:
 *
 * - `checkGrant` answers `valid: false` (`revoked`);
 * - a check at or past the lease end (`now >= leaseUntil`) throws, answers
 *   malformed, or does not settle within `CHECK_TIMEOUT_MS` (`unreachable`).
 *   A check only runs at or past the lease end, so the first failed check
 *   purges; within the lease no check runs and the value stays usable;
 * - `notAfter` passes (`not-after`; a timer fires at `notAfter`, and every
 *   read checks it too);
 * - the owner purges it (`closed`, `browser-lost`, …) or disposes the holder
 *   (`session-end`).
 *
 * While a grant is live a timer re-checks it every `leaseSeconds`, so a
 * revocation tears down a running use within one lease period (R4).
 *
 * Values leave the holder only through `use(host)`, which re-checks a stale
 * lease first, and through the scrub sets. `live()` is metadata only.
 *
 * Run scopes: `beginRun()` returns a handle. A purge adds the purged values
 * to the set of every run open at that moment (none are kept when no run is
 * open); `run.scrubValues()` is the live values plus that run's set, and
 * `run.end()` (idempotent) drops only that run's set. There is no global
 * clear, so one run ending can never un-scrub another run's values.
 */
import { VAULT_LIMITS } from "@papers-please/contract";
import { SecretUnavailable } from "./errors";
import { normaliseTargetHost } from "./select";
import { MAX_LEASE_SECONDS, utf8Length } from "./vault-client";

export type PurgeReason = "expired" | "revoked" | "unreachable" | "not-after" | "session-end" | "closed" | "browser-lost";

/** Deadline on one `checkGrant` call. */
export const CHECK_TIMEOUT_MS = 5_000;
/** The longest delay a timer accepts without overflowing (2^31 - 1 ms). */
export const MAX_TIMER_MS = 2 ** 31 - 1;

export interface HeldField {
  readonly name: string;
  readonly value: string;
  readonly kind?: "cookie" | "header" | "password" | "text";
}

export interface SecretHolderDeps {
  now: () => number;
  /** Throws when Papers Please is unreachable. */
  checkGrant: (grantId: string) => Promise<{ valid: boolean; leaseSeconds: number }>;
  onPurge: (grantId: string, reason: PurgeReason) => void;
  setTimer: (fn: () => void, ms: number) => unknown;
  clearTimer: (h: unknown) => void;
}

export interface HoldArgs {
  host: string;
  fields: readonly HeldField[];
  leaseSeconds: number;
  notAfter?: number;
}

export interface HolderRun {
  /** Live values plus every value purged while this run was open. */
  scrubValues(): readonly string[];
  /** Idempotent; drops only this run's purged values. */
  end(): void;
}

export interface LiveGrant {
  grantId: string;
  host: string;
  leaseUntil: number;
  notAfter?: number;
}

interface Grant {
  readonly grantId: string;
  readonly host: string;
  readonly fields: HeldField[];
  readonly notAfter: number | undefined;
  leaseSeconds: number;
  lastOk: number;
  leaseUntil: number;
  leaseTimer: unknown;
  notAfterTimer: unknown;
  checking: Promise<boolean> | undefined;
}

const FIXED = "secret holder: refused";
const KINDS: ReadonlySet<unknown> = new Set(["cookie", "header", "password", "text"]);
const TIMED_OUT = Symbol("timed out");

function copyFields(fields: readonly HeldField[]): HeldField[] {
  return fields.map((f) => ({ name: f.name, value: f.value, ...(f.kind !== undefined ? { kind: f.kind } : {}) }));
}

function validLease(x: unknown): x is number {
  return typeof x === "number" && Number.isInteger(x) && x >= 1 && x <= MAX_LEASE_SECONDS;
}

export class SecretHolder {
  readonly #deps: SecretHolderDeps;
  readonly #grants = new Map<string, Grant>();
  /** The purged-value set of every open run. */
  readonly #runs = new Set<Set<string>>();
  #disposed = false;

  constructor(deps: SecretHolderDeps) {
    this.#deps = deps;
  }

  hold(grantId: string, a: HoldArgs): void {
    if (this.#disposed) throw new Error(FIXED);
    if (typeof grantId !== "string" || grantId === "") throw new Error(FIXED);
    if (this.#grants.has(grantId)) throw new Error(FIXED);
    if (typeof a !== "object" || a === null) throw new Error(FIXED);
    const host = normaliseTargetHost(a.host);
    if (host === null || host !== a.host) throw new SecretUnavailable("host-invalid");
    if (!Array.isArray(a.fields) || a.fields.length < 1 || a.fields.length > VAULT_LIMITS.fieldsPerRelease) {
      throw new Error(FIXED);
    }
    for (const f of a.fields) {
      if (typeof f !== "object" || f === null || typeof f.name !== "string" || typeof f.value !== "string") {
        throw new Error(FIXED);
      }
      if (f.name === "" || f.name.length > VAULT_LIMITS.fieldName) throw new Error(FIXED);
      if (f.kind !== undefined && !KINDS.has(f.kind)) throw new Error(FIXED);
      if (utf8Length(f.value) > VAULT_LIMITS.maxValueBytes) throw new Error(FIXED);
      if (f.value.length < VAULT_LIMITS.minValueLength) throw new SecretUnavailable("too-short");
    }
    if (!validLease(a.leaseSeconds)) throw new Error(FIXED);
    const now = this.#deps.now();
    if (a.notAfter !== undefined) {
      if (typeof a.notAfter !== "number" || !Number.isFinite(a.notAfter)) throw new Error(FIXED);
      if (a.notAfter <= now) throw new SecretUnavailable("grant-invalid");
    }
    const g: Grant = {
      grantId,
      host,
      fields: copyFields(a.fields),
      notAfter: a.notAfter,
      leaseSeconds: a.leaseSeconds,
      lastOk: now,
      leaseUntil: now + a.leaseSeconds * 1000,
      leaseTimer: undefined,
      notAfterTimer: undefined,
      checking: undefined,
    };
    this.#grants.set(grantId, g);
    this.#armNotAfter(g);
    this.#armLease(g);
  }

  /** Metadata of every live grant; never a value. */
  live(): ReadonlyArray<LiveGrant> {
    this.#sweepNotAfter();
    return [...this.#grants.values()].map((g) => ({
      grantId: g.grantId,
      host: g.host,
      leaseUntil: g.leaseUntil,
      ...(g.notAfter !== undefined ? { notAfter: g.notAfter } : {}),
    }));
  }

  /** Copies of the most recently held live grant for `host`, after
   *  `ensureFresh`; `undefined` when there is none or it may not be used
   *  (an invalid or unreachable grant is purged by then). */
  async use(host: string): Promise<{ grantId: string; fields: readonly HeldField[] } | undefined> {
    this.#sweepNotAfter();
    let found: Grant | undefined;
    for (const g of this.#grants.values()) if (g.host === host) found = g;
    if (found === undefined) return undefined;
    if (!(await this.ensureFresh(found.grantId))) return undefined;
    if (this.#grants.get(found.grantId) !== found) return undefined;
    return { grantId: found.grantId, fields: copyFields(found.fields) };
  }

  /** True when the grant may be used now: live, before `notAfter`, and
   *  either within its lease or confirmed by a fresh `checkGrant`. */
  async ensureFresh(grantId: string): Promise<boolean> {
    const g = this.#grants.get(grantId);
    if (g === undefined) return false;
    if (this.#pastNotAfter(g)) {
      this.purge(grantId, "not-after");
      return false;
    }
    if (this.#deps.now() < g.leaseUntil) return true;
    return this.#check(g);
  }

  purge(grantId: string | "all", reason: PurgeReason): void {
    const ids = grantId === "all" ? [...this.#grants.keys()] : [grantId];
    for (const id of ids) {
      const g = this.#grants.get(id);
      if (g === undefined) continue;
      this.#grants.delete(id);
      this.#clearTimers(g);
      for (const run of this.#runs) for (const f of g.fields) run.add(f.value);
      g.fields.length = 0;
      try {
        this.#deps.onPurge(id, reason);
      } catch {
        // a listener failure must not keep anything alive
      }
    }
  }

  /** Live values plus the purged sets of every open run (scrub at poll time). */
  scrubValues(): readonly string[] {
    const out = new Set<string>();
    for (const run of this.#runs) for (const v of run) out.add(v);
    this.#addLive(out);
    return [...out];
  }

  beginRun(): HolderRun {
    const purged = new Set<string>();
    this.#runs.add(purged);
    let ended = false;
    return {
      scrubValues: () => {
        const out = new Set<string>(ended ? [] : purged);
        this.#addLive(out);
        return [...out];
      },
      end: () => {
        if (ended) return;
        ended = true;
        this.#runs.delete(purged);
        purged.clear();
      },
    };
  }

  dispose(): void {
    this.#disposed = true;
    this.purge("all", "session-end");
  }

  #addLive(out: Set<string>): void {
    for (const g of this.#grants.values()) for (const f of g.fields) out.add(f.value);
  }

  #pastNotAfter(g: Grant): boolean {
    return g.notAfter !== undefined && this.#deps.now() >= g.notAfter;
  }

  #sweepNotAfter(): void {
    for (const g of [...this.#grants.values()]) if (this.#pastNotAfter(g)) this.purge(g.grantId, "not-after");
  }

  #clearTimer(t: unknown): void {
    if (t === undefined) return;
    try {
      this.#deps.clearTimer(t);
    } catch {
      // nothing to undo
    }
  }

  #clearTimers(g: Grant): void {
    this.#clearTimer(g.leaseTimer);
    this.#clearTimer(g.notAfterTimer);
    g.leaseTimer = undefined;
    g.notAfterTimer = undefined;
  }

  /** A timer at `notAfter`, clamped to `MAX_TIMER_MS`; an early firing re-arms. */
  #armNotAfter(g: Grant): void {
    if (g.notAfter === undefined) return;
    const delay = Math.min(Math.max(0, g.notAfter - this.#deps.now()), MAX_TIMER_MS);
    g.notAfterTimer = this.#deps.setTimer(() => {
      g.notAfterTimer = undefined;
      if (this.#grants.get(g.grantId) !== g) return;
      if (this.#pastNotAfter(g)) this.purge(g.grantId, "not-after");
      else this.#armNotAfter(g);
    }, delay);
  }

  /** The lease tick. After a check that left the grant live, the next tick
   *  is at `leaseUntil` (R2-5): a full lease after a renewal, and the rest of
   *  the lease when the tick read the clock just before `leaseUntil`. */
  #armLease(g: Grant, delayMs: number = g.leaseSeconds * 1000): void {
    g.leaseTimer = this.#deps.setTimer(() => {
      g.leaseTimer = undefined;
      if (this.#grants.get(g.grantId) !== g) return;
      void this.#check(g).then(() => {
        if (this.#grants.get(g.grantId) !== g || g.leaseTimer !== undefined) return;
        const left = g.leaseUntil - this.#deps.now();
        this.#armLease(g, left > 0 ? Math.max(1, left) : g.leaseSeconds * 1000);
      });
    }, Math.min(delayMs, MAX_TIMER_MS));
  }

  /** One `checkGrant` at a time per grant; concurrent callers share it. */
  #check(g: Grant): Promise<boolean> {
    if (g.checking !== undefined) return g.checking;
    const p = this.#runCheck(g).finally(() => {
      g.checking = undefined;
    });
    g.checking = p;
    return p;
  }

  /** `checkGrant` raced against `CHECK_TIMEOUT_MS`; the deadline timer is
   *  cleared whichever way it settles. */
  #checkWithDeadline(grantId: string): Promise<unknown> {
    return new Promise<unknown>((resolve, reject) => {
      let settled = false;
      const timer = this.#deps.setTimer(() => {
        if (settled) return;
        settled = true;
        resolve(TIMED_OUT);
      }, CHECK_TIMEOUT_MS);
      const done = (f: () => void) => {
        if (settled) return;
        settled = true;
        this.#clearTimer(timer);
        f();
      };
      let call: Promise<unknown>;
      try {
        call = Promise.resolve(this.#deps.checkGrant(grantId));
      } catch (e) {
        call = Promise.reject(e);
      }
      call.then(
          (r) => done(() => resolve(r)),
          (e) => done(() => reject(e)),
        );
    });
  }

  async #runCheck(g: Grant): Promise<boolean> {
    let ok: boolean | undefined;
    let lease = g.leaseSeconds;
    try {
      const r: unknown = await this.#checkWithDeadline(g.grantId);
      if (typeof r === "object" && r !== null) {
        const { valid, leaseSeconds } = r as { valid?: unknown; leaseSeconds?: unknown };
        if (valid === false) ok = false;
        else if (valid === true && validLease(leaseSeconds)) {
          ok = true;
          lease = leaseSeconds;
        }
      }
    } catch {
      // unreachable: decided below
    }
    // Purged (or replaced) while the check was in flight: stays gone.
    if (this.#grants.get(g.grantId) !== g) return false;
    const now = this.#deps.now();
    if (this.#pastNotAfter(g)) {
      this.purge(g.grantId, "not-after");
      return false;
    }
    if (ok === false) {
      this.purge(g.grantId, "revoked");
      return false;
    }
    if (ok === true) {
      g.lastOk = now;
      g.leaseSeconds = lease;
      g.leaseUntil = now + lease * 1000;
      return true;
    }
    // Unreachable, timed out or malformed: fail closed at or past the lease end.
    if (now >= g.leaseUntil) {
      this.purge(g.grantId, "unreachable");
      return false;
    }
    return false;
  }
}
