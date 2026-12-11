/**
 * Test support: an in-process, scriptable `ConsumerApi` standing in for the
 * Papers Please vault Worker (plan §2.2). For tests in this repository only;
 * never used outside tests. Every value it holds is a dummy.
 *
 * - Every argument and result is `structuredClone`d, as the RPC boundary
 *   would, and every call is recorded (`calls`) after cloning.
 * - Default behaviour follows the contract: `hello` serves `VAULT_CONTRACT`;
 *   `listEntries` answers the configured entries whose locators match the
 *   host (`locatorMatches`), `pageSize` at a time with a cursor; `release`
 *   answers `no_grant` unless `allowGrant(grantId)` was called (and not
 *   `revoke`d), `not_found` for an unknown ref, `locator_mismatch` when the
 *   entry's locators do not cover the target host, otherwise the configured
 *   secret.
 * - `script(method, behaviour)` overrides a method: throw, delay, hang, a
 *   fixed (possibly malformed) result, or a function. `once: true` applies it
 *   to the next call only.
 */
import {
  VAULT_CONTRACT,
  locatorMatches,
  type ConsumerApi,
  type ConsumerEntry,
  type HelloResult,
  type ListEntriesArgs,
  type ListEntriesResult,
  type Locator,
  type ReleaseArgs,
  type ReleasedField,
  type ReleaseResult,
} from "@papers-please/contract";

export type StubConsumerMethod = "hello" | "listEntries" | "release" | "releaseLease";

export interface StubConsumerCall {
  method: StubConsumerMethod;
  args: unknown;
}

export interface StubConsumerBehaviour {
  /** Thrown (after `delayMs`) instead of answering. */
  throws?: unknown;
  /** Answer after this many ms (fake timers advance it). */
  delayMs?: number;
  /** Never settles. */
  hang?: true;
  /** Answer with this value as is (it may be malformed on purpose). */
  returns?: unknown;
  /** Compute the answer from the (cloned) argument. */
  impl?: (args: unknown) => unknown;
  /** Apply to the next call only. */
  once?: true;
}

export interface StubSecret {
  fields: ReleasedField[];
  /** Defaults to the entry's locators. */
  locators?: Locator[];
  /** Default 15. */
  leaseSeconds?: number;
  notAfter?: number;
}

export interface StubConsumerOptions {
  hello?: HelloResult;
  entries?: ConsumerEntry[];
  /** Keyed by entry `ref`. */
  secrets?: Record<string, StubSecret>;
  /** Entries per `listEntries` page (default 200). */
  pageSize?: number;
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

export class StubConsumerApi implements ConsumerApi {
  readonly calls: StubConsumerCall[] = [];
  helloResult: HelloResult;
  entries: ConsumerEntry[];
  secrets: Record<string, StubSecret>;
  pageSize: number;
  private readonly grants = new Set<string>();
  private readonly scripts = new Map<StubConsumerMethod, StubConsumerBehaviour[]>();

  constructor(opts: StubConsumerOptions = {}) {
    this.helloResult = opts.hello ?? { contract: VAULT_CONTRACT, minContract: VAULT_CONTRACT, features: [] };
    this.entries = opts.entries ?? [];
    this.secrets = opts.secrets ?? {};
    this.pageSize = opts.pageSize ?? 200;
  }

  /** Override `method`; `undefined` clears every override for it. Behaviours
   *  queue in order: a `once` behaviour is used for one call and removed; a
   *  persistent (non-`once`) behaviour ends the queue, so later entries are
   *  never reached. */
  script(method: StubConsumerMethod, behaviour: StubConsumerBehaviour | undefined): this {
    if (behaviour === undefined) this.scripts.delete(method);
    else this.scripts.set(method, [...(this.scripts.get(method) ?? []), behaviour]);
    return this;
  }

  callsOf(method: StubConsumerMethod): unknown[] {
    return this.calls.filter((c) => c.method === method).map((c) => c.args);
  }

  /** The approvals Worker would confirm this grant. */
  allowGrant(grantId: string): this {
    this.grants.add(grantId);
    return this;
  }

  revoke(grantId: string): this {
    this.grants.delete(grantId);
    return this;
  }

  private async run<T>(method: StubConsumerMethod, rawArgs: unknown, dflt: (args: unknown) => T): Promise<T> {
    const args = rawArgs === undefined ? undefined : structuredClone(rawArgs);
    this.calls.push({ method, args });
    const queue = this.scripts.get(method);
    const b = queue?.[0];
    if (b?.once) queue!.shift();
    if (b?.hang) return new Promise<T>(() => {});
    if (b?.delayMs !== undefined) await sleep(b.delayMs);
    if (b && "throws" in b) throw b.throws;
    let out: unknown;
    if (b && "returns" in b) out = b.returns;
    else if (b?.impl) out = await b.impl(args);
    else out = dflt(args);
    return (out === undefined ? undefined : structuredClone(out)) as T;
  }

  hello(): Promise<HelloResult> {
    return this.run("hello", undefined, () => this.helloResult);
  }

  listEntries(a: ListEntriesArgs): Promise<ListEntriesResult> {
    return this.run("listEntries", a, (raw) => {
      const args = raw as ListEntriesArgs;
      const all = this.entries.filter((e) => locatorMatches(e.locators, args.host));
      const start = args.cursor === undefined ? 0 : Number(args.cursor);
      const page = all.slice(start, start + this.pageSize);
      const next = start + this.pageSize;
      return { entries: page, ...(next < all.length ? { cursor: String(next) } : {}) };
    });
  }

  release(a: ReleaseArgs): Promise<ReleaseResult> {
    return this.run("release", a, (raw): ReleaseResult => {
      const args = raw as ReleaseArgs;
      if (!this.grants.has(args.grantId)) return { ok: false, code: "no_grant" };
      const entry = this.entries.find((e) => e.ref === args.ref);
      const secret = this.secrets[args.ref];
      if (entry === undefined || secret === undefined) return { ok: false, code: "not_found" };
      if (args.version !== undefined && entry.version !== args.version) return { ok: false, code: "not_found" };
      if (!locatorMatches(entry.locators, args.target.value)) return { ok: false, code: "locator_mismatch" };
      return {
        ok: true,
        fields: secret.fields,
        locators: secret.locators ?? entry.locators,
        leaseSeconds: secret.leaseSeconds ?? 15,
        ...(secret.notAfter !== undefined ? { notAfter: secret.notAfter } : {}),
      };
    });
  }

  releaseLease(a: { caller: unknown; grantId: string }): Promise<void> {
    return this.run("releaseLease", a, () => undefined);
  }
}

export function createStubConsumerApi(opts: StubConsumerOptions = {}): StubConsumerApi {
  return new StubConsumerApi(opts);
}
