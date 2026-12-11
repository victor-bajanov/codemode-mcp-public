/**
 * The `VAULT` binding wrapper (plan §2.2; spec §5.1, §5.2). Fail closed:
 *
 * - No `VAULT` binding: `undefined`; the caller must treat the capability as
 *   absent.
 * - `VAULT` without `APPROVALS`: a client whose every method throws
 *   `SecretUnavailable("no-release")` and makes no RPC (spec §2.2's run-time
 *   refusal; the wrangler battery refuses the configuration statically).
 * - No principal or no session reference: `no-release`, no RPC.
 * - `hello()` once per binding object per isolate (WeakMap; success cached,
 *   failure not), accepted iff `minContract ≤ VAULT_CONTRACT ≤ contract`
 *   with both integers; otherwise `unavailable`.
 * - Every RPC races a 5 s deadline. A throw, a timeout or a malformed
 *   answer is `unavailable`. The thrown error and any answer text are never
 *   read, logged or rethrown: every refusal is a `SecretUnavailable` whose
 *   message is a `texts.ts` constant.
 * - Answers are validated and copied field by field; nothing the vault adds
 *   beyond the contract's fields is passed on. Arguments are rebuilt from
 *   the contract's fields, so no tenant, provider or deployment is ever sent
 *   (identity comes from the binding's props).
 * - `listEntries` refuses the whole list when any entry is malformed (R7).
 * - `release` refuses (`entry-changed`) when the locators returned with the
 *   value do not name the host exactly, (`grant-invalid`) when `notAfter` is
 *   at or before now, and (`unavailable`) when a cookie or header field name
 *   is not an RFC 9110 token; every refusal clears the copied fields (R8).
 * - This module holds no value: `release` hands the copied fields to its
 *   caller and keeps no reference.
 */
import {
  LIMITS,
  RELEASE_REFUSAL_CODES,
  VAULT_CONTRACT,
  VAULT_LIMITS,
  isReleaseRef,
  isReleaseVersion,
  type Caller,
  type ConsumerApi,
  type ConsumerEntry,
  type Locator,
  type ReleasedField,
} from "@papers-please/contract";
import { raceTimeout } from "../elicit";
import { clientLabelOf } from "../approval/caller";
import { isApprovalId } from "../approval/client";
import type { CallerSource } from "../approval/gate";
import { SecretUnavailable, type SecretUnavailableCode } from "./errors";
import { locatorsCoverExact, normaliseTargetHost } from "./select";

export const VAULT_RPC_TIMEOUT_MS = 5_000;
/** `listEntries` follows the cursor for at most this many pages. */
export const MAX_LIST_PAGES = 5;
/** The longest lease the consumer accepts (seconds). */
export const MAX_LEASE_SECONDS = 300;

export interface VaultClientEnv {
  VAULT?: ConsumerApi | unknown;
  APPROVALS?: unknown;
}

export interface VaultClientOptions {
  /** The same caller source as the approval gate. */
  caller: CallerSource;
  /** Epoch ms; default `Date.now`. */
  now?: () => number;
}

export interface VaultReleaseRequest {
  grantId: string;
  capability: string;
  target: { kind: "host"; value: string };
  ref: string;
  version?: string;
}

export interface VaultReleased {
  fields: ReleasedField[];
  locators: Locator[];
  leaseSeconds: number;
  notAfter?: number;
}

export interface VaultClient {
  /** Metadata only. One malformed entry makes the whole call `unavailable`. */
  listEntries(host: string): Promise<ConsumerEntry[]>;
  /** Throws `SecretUnavailable` on every refusal. */
  release(a: VaultReleaseRequest): Promise<VaultReleased>;
}

const SESSION_REF_RE = new RegExp(`^[0-9a-f]{${LIMITS.sessionRefHex}}$`);

function refuse(code: SecretUnavailableCode): never {
  throw new SecretUnavailable(code);
}

function bad(): never {
  return refuse("unavailable");
}

/** A fresh `Caller` with the contract's fields only, or `no-release`. */
function resolveCaller(source: CallerSource): Caller {
  let c: unknown;
  try {
    c = typeof source === "function" ? source() : source;
    if (typeof c !== "object" || c === null) return refuse("no-release");
    const { principal, sessionRef, clientLabel } = c as Record<string, unknown>;
    if (typeof principal !== "string" || principal === "" || principal.length > LIMITS.principal) return refuse("no-release");
    if (typeof sessionRef !== "string" || !SESSION_REF_RE.test(sessionRef)) return refuse("no-release");
    const label = clientLabelOf(clientLabel);
    return { principal, sessionRef, ...(label !== undefined ? { clientLabel: label } : {}) };
  } catch {
    return refuse("no-release");
  }
}

/** Runs one RPC under the deadline; any throw or timeout is `unavailable`,
 *  and the thrown value is never read. */
async function rpc(call: () => unknown): Promise<unknown> {
  try {
    return await raceTimeout(Promise.resolve().then(call), VAULT_RPC_TIMEOUT_MS);
  } catch {
    return bad();
  }
}

/** Runs `check` over an answer; anything but our own refusal (a hostile
 *  getter, a type error) is `unavailable`. */
function checked<T>(check: () => T): T {
  try {
    return check();
  } catch (e) {
    if (e instanceof SecretUnavailable) throw new SecretUnavailable(e.code);
    return bad();
  }
}

const helloCache = new WeakMap<object, Promise<void>>();

function ensureHello(binding: ConsumerApi): Promise<void> {
  if ((typeof binding !== "object" && typeof binding !== "function") || binding === null) {
    return Promise.reject(new SecretUnavailable("unavailable"));
  }
  const cached = helloCache.get(binding);
  if (cached) return cached;
  const p = rpc(() => binding.hello()).then((h) =>
    checked(() => {
      if (typeof h !== "object" || h === null) bad();
      const { contract, minContract } = h as { contract?: unknown; minContract?: unknown };
      if (!Number.isInteger(contract) || !Number.isInteger(minContract)) bad();
      if (!((minContract as number) <= VAULT_CONTRACT && VAULT_CONTRACT <= (contract as number))) bad();
    }),
  );
  helloCache.set(binding, p);
  p.catch(() => {
    if (helloCache.get(binding) === p) helloCache.delete(binding);
  });
  return p;
}

function record(x: unknown): Record<string, unknown> {
  if (typeof x !== "object" || x === null || Array.isArray(x)) bad();
  return x as Record<string, unknown>;
}

/** A copied locator, or `undefined` when malformed. */
function locatorOf(x: unknown): Locator | undefined {
  if (typeof x !== "object" || x === null) return undefined;
  const { host, match } = x as { host?: unknown; match?: unknown };
  if (typeof host !== "string" || host === "" || host.length > VAULT_LIMITS.host) return undefined;
  if (match !== "exact" && match !== "subdomains") return undefined;
  return { host, match };
}

/** Copied locators (`min`..`locatorsPerEntry`), or `undefined` when any is malformed. */
function locatorsOf(x: unknown, min: number): Locator[] | undefined {
  if (!Array.isArray(x) || x.length < min || x.length > VAULT_LIMITS.locatorsPerEntry) return undefined;
  const out: Locator[] = [];
  for (const l of x) {
    const c = locatorOf(l);
    if (c === undefined) return undefined;
    out.push(c);
  }
  return out;
}

/** A copied entry, or `undefined` when malformed (the list is then refused, R7). */
function entryOf(x: unknown): ConsumerEntry | undefined {
  try {
    if (typeof x !== "object" || x === null || Array.isArray(x)) return undefined;
    const { ref, version, label, locators } = x as Record<string, unknown>;
    if (typeof ref !== "string" || !isReleaseRef(ref)) return undefined;
    if (version !== undefined && (typeof version !== "string" || !isReleaseVersion(version))) return undefined;
    if (typeof label !== "string" || label.length > VAULT_LIMITS.label) return undefined;
    const locs = locatorsOf(locators, 1);
    if (locs === undefined) return undefined;
    return { ref, ...(version !== undefined ? { version } : {}), label, locators: locs };
  } catch {
    return undefined;
  }
}

/** UTF-8 byte length without copying the value into a buffer. */
export function utf8Length(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length && (s.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
      n += 4;
      i++;
    } else n += 3;
  }
  return n;
}

const KINDS: ReadonlySet<unknown> = new Set(["cookie", "header", "password", "text"]);

const REFUSAL_TO_CODE: Readonly<Record<string, SecretUnavailableCode>> = Object.freeze({
  no_grant: "grant-invalid",
  not_found: "entry-changed",
  locator_mismatch: "entry-changed",
  entry_inactive: "entry-changed",
  too_short: "too-short",
  unavailable: "unavailable",
});

/** An RFC 9110 token: what a cookie or header name may be. */
const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

function checkRelease(raw: unknown, host: string, now: number): VaultReleased {
  const r = record(raw);
  if (r.ok === false) {
    const code = r.code;
    const known = typeof code === "string" && (RELEASE_REFUSAL_CODES as readonly string[]).includes(code);
    return refuse(known ? REFUSAL_TO_CODE[code as string]! : "unavailable");
  }
  if (r.ok !== true) bad();
  const fields: ReleasedField[] = [];
  try {
    const rawFields = r.fields;
    if (!Array.isArray(rawFields) || rawFields.length < 1 || rawFields.length > VAULT_LIMITS.fieldsPerRelease) bad();
    let tooShort = false;
    for (const f of rawFields) {
      const { name, value, kind } = record(f);
      if (typeof name !== "string" || name === "" || name.length > VAULT_LIMITS.fieldName) bad();
      if (typeof value !== "string") bad();
      if (utf8Length(value) > VAULT_LIMITS.maxValueBytes) bad();
      if (kind !== undefined && !KINDS.has(kind)) bad();
      // Only cookie and header names reach the wire; the consumer refuses
      // password and text fields with its own texts (R8).
      if ((kind === "cookie" || kind === "header") && !TOKEN.test(name)) bad();
      if (value.length < VAULT_LIMITS.minValueLength) tooShort = true;
      fields.push({ name, value, ...(kind !== undefined ? { kind: kind as NonNullable<ReleasedField["kind"]> } : {}) });
    }
    if (tooShort) refuse("too-short");
    const locators = locatorsOf(r.locators, 0);
    if (locators === undefined) bad();
    const lease = r.leaseSeconds;
    if (typeof lease !== "number" || !Number.isInteger(lease) || lease < 1 || lease > MAX_LEASE_SECONDS) bad();
    const notAfter = r.notAfter;
    if (notAfter !== undefined && (typeof notAfter !== "number" || !Number.isFinite(notAfter))) bad();
    // The release is the decision: locators read with the value must still
    // name the host exactly, and the value must not be dead on arrival.
    if (!locatorsCoverExact(locators, host)) refuse("entry-changed");
    if (notAfter !== undefined && notAfter <= now) refuse("grant-invalid");
    return { fields, locators, leaseSeconds: lease, ...(notAfter !== undefined ? { notAfter } : {}) };
  } catch (e) {
    // Every refusal drops the copied values first.
    fields.length = 0;
    throw e;
  }
}

function refusingClient(): VaultClient {
  return {
    listEntries: async () => refuse("no-release"),
    release: async () => refuse("no-release"),
  };
}

export function vaultClient(env: VaultClientEnv, opts: VaultClientOptions): VaultClient | undefined {
  const vault = env.VAULT;
  if (vault === undefined || vault === null) return undefined;
  if (env.APPROVALS === undefined || env.APPROVALS === null) return refusingClient();
  const binding = vault as ConsumerApi;
  const now = (): number => {
    const t = opts.now === undefined ? Date.now() : opts.now();
    return typeof t === "number" && Number.isFinite(t) ? t : Number.POSITIVE_INFINITY;
  };

  return {
    async listEntries(host) {
      const caller = resolveCaller(opts.caller);
      const h = normaliseTargetHost(host);
      if (h === null || h !== host) refuse("host-invalid");
      await ensureHello(binding);
      const out: ConsumerEntry[] = [];
      let cursor: string | undefined;
      for (let page = 0; page < MAX_LIST_PAGES; page++) {
        const args = { caller: { ...caller }, host: h, ...(cursor !== undefined ? { cursor } : {}) };
        const raw = await rpc(() => binding.listEntries(args));
        const next = checked(() => {
          const r = record(raw);
          const entries = r.entries;
          if (!Array.isArray(entries) || entries.length > VAULT_LIMITS.entriesPerPage) bad();
          const c = r.cursor;
          if (c !== undefined && (typeof c !== "string" || c === "" || c.length > VAULT_LIMITS.cursor)) bad();
          // One malformed entry refuses the whole list (R7): a dropped entry
          // could turn two matching entries into one.
          for (const e of entries) out.push(entryOf(e) ?? bad());
          return c as string | undefined;
        });
        if (next === undefined) return out;
        cursor = next;
      }
      return bad();
    },

    async release(a) {
      const caller = resolveCaller(opts.caller);
      const args = checked(() => {
        const req = record(a);
        const { grantId, capability, target, ref, version } = req;
        if (!isApprovalId(grantId)) bad();
        if (typeof capability !== "string" || capability === "" || capability.length > LIMITS.capability) bad();
        const t = record(target);
        if (t.kind !== "host" || typeof t.value !== "string") bad();
        const host = normaliseTargetHost(t.value);
        if (host === null || host !== t.value) refuse("host-invalid");
        if (typeof ref !== "string" || !isReleaseRef(ref)) bad();
        if (version !== undefined && (typeof version !== "string" || !isReleaseVersion(version))) bad();
        return {
          caller,
          grantId: grantId as string,
          capability,
          target: { kind: "host" as const, value: host },
          ref,
          ...(version !== undefined ? { version: version as string } : {}),
        };
      });
      await ensureHello(binding);
      const raw = await rpc(() => binding.release(args));
      return checked(() => checkRelease(raw, args.target.value, now()));
    },
  };
}
