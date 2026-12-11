/**
 * `credentials.lookup` and `credentials.release` on the transport side
 * (plan §2.7, §2.8; M-adj G1, G2; C-adj G-C2..G-C4).
 *
 * lookup(host):
 *   host not normalised → 400 HOST_INVALID; no vault client → 403 NO_RELEASE;
 *   `listEntries` + `selectEntry` (exactly one `exact` locator for the host)
 *   → 200 `{ host, ref, version? }`, else 409 NO_SINGLE_ENTRY. The entry
 *   label is added only for the host's own inspector read (`meta.lookup`),
 *   so it reaches the approval Display and never the sandbox.
 *
 * release(host, body) on the granted send (`meta.grantId`):
 *   1. refusals before anything is fetched: host, grant id, binding, body;
 *   2. the browser is connected, must be armed (`channel.interceptionArmed`,
 *      set by `armInterception` at connect), and `Fetch.enable` is re-sent
 *      **before** the vault is asked for the value (G2): a failure answers
 *      INTERCEPT_UNAVAILABLE (or the browser's fixed start text) and nothing
 *      is fetched, held or set;
 *   2b. card D: every target the host cannot vouch for is closed and a
 *      fresh about:blank opened if no page is left (`vouchTargetsForRelease`);
 *      anything still unvouched after the settle windows → 409
 *      OFF_SITE_PAGES_OPEN, a CDP failure there → 502 INTERCEPT_UNAVAILABLE,
 *      both before the vault is asked; right after `hold` the list is
 *      checked again (`targetsStillVouched`; a hit purges, which closes the
 *      browser, → 409 OFF_SITE_PAGE_DURING_RELEASE). Releases run one at a
 *      time from step 2 on (CR3 fix 2);
 *   3. `vault.release`, then the locator re-check (S10), the field kinds
 *      (password, text, malformed values) — every refusal drops the values;
 *   4. if the connection ended while the vault answered → BROWSER_LOST,
 *      checked before `hold` so nothing is held; then `holder.hold`; any
 *      later throw purges the grant. Every refusal after the grant id is
 *      read and before anything is held calls `deps.revoke([grantId])`. The
 *      answer is `{ status: "injected", host, kinds, expiresAt? }`
 *      (`expiresAt` only when the grant has a `notAfter`). No cookie is set
 *      here or anywhere: cookie fields are never written to the browser's
 *      cookie jar; the injector adds them to the `Cookie` header of each
 *      allowed paused request (header-only cookies, owner decision
 *      2026-12-08).
 *
 * Every failure answers `{ error: { code, message } }` with a fixed text; no
 * vault, CDP or holder text is ever read into an answer or an audit line.
 */
import type { TransportContext, TransportMeta } from "@local/scaffold";
import {
  SECRET_TEXTS,
  SecretUnavailable,
  isReleaseRef,
  isReleaseVersion,
  locatorsCoverExact,
  normaliseTargetHost,
  selectEntry,
  type HeldField,
  type SecretHolder,
  type SecretUnavailableCode,
  type VaultClient,
  type VaultReleased,
} from "@local/scaffold/secrets";
import type { CdpChannel } from "../cdp/channel";
import { enableInterception, targetsStillVouched, vouchTargetsForRelease, type VouchResult } from "../injector";
import { COOKIE_NAME, COOKIE_VALUE, TOKEN } from "./syntax";
import { BROWSER_TEXTS, BrowserError, type BrowserTextKey } from "../texts";

/** The capability the request handler builds for this operation (`browser:` + operationId). */
export const RELEASE_CAPABILITY = "browser:credentials.release";

export interface CredentialServiceDeps {
  vault: VaultClient | undefined;
  holder: SecretHolder;
  /** Connects the browser if needed; rejects with a `BrowserError`. */
  channel: () => Promise<CdpChannel>;
  now: () => number;
  audit: TransportContext<unknown>["audit"];
  /** Fire and forget; revokes this grant at Papers Please. Called on every
   *  refusal after the grant id is read and before anything is held (a held
   *  grant is revoked by its purge instead). */
  revoke?: (grantIds: readonly string[]) => void;
}

export interface CredentialService {
  lookup(host: string, meta: TransportMeta): Promise<Response>;
  release(host: string, body: unknown, meta: TransportMeta): Promise<Response>;
  /** Every header name injected in this session, lower-cased (for redaction). */
  injectedHeaderNames(): ReadonlySet<string>;
}

type SecretTextKey = keyof typeof SECRET_TEXTS;
type ErrorKey = SecretTextKey | BrowserTextKey;

const SECRET_CODE: Readonly<Record<SecretUnavailableCode, [number, SecretTextKey]>> = Object.freeze({
  "no-release": [403, "NO_RELEASE"],
  unavailable: [503, "VAULT_UNAVAILABLE"],
  "no-single-entry": [409, "NO_SINGLE_ENTRY"],
  "entry-changed": [409, "ENTRY_CHANGED"],
  "grant-invalid": [403, "GRANT_INVALID"],
  "too-short": [422, "TOO_SHORT"],
  "host-invalid": [400, "HOST_INVALID"],
});

/** A header value: printable ASCII. */
const HEADER_VALUE = /^[\x20-\x7e]+$/;
/** Header names never injected: request routing and framing, the `Cookie`
 *  header (built only by the injector from cookie fields), and method
 *  overrides. */
const FRAMING_HEADERS: ReadonlySet<string> = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "upgrade",
  "te",
  "trailer",
  "keep-alive",
  "expect",
  // Cookie fields go in through the injector's Cookie merge only (one header,
  // no duplicates); method overrides would defeat GET/HEAD.
  "cookie",
  "x-http-method-override",
  "x-method-override",
  "x-http-method",
]);

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function textOf(key: ErrorKey): string {
  return Object.hasOwn(BROWSER_TEXTS, key)
    ? BROWSER_TEXTS[key as BrowserTextKey]
    : SECRET_TEXTS[key as SecretTextKey];
}

function errorResponse(status: number, code: ErrorKey, message: string = textOf(code)): Response {
  return jsonResponse(status, { error: { code, message } });
}

/** The text key a refusal answers with (also the audit outcome). */
function secretKey(e: unknown): SecretTextKey {
  return e instanceof SecretUnavailable && Object.hasOwn(SECRET_CODE, e.code) ? SECRET_CODE[e.code][1] : "VAULT_UNAVAILABLE";
}

/** A `SecretUnavailable` by its code; anything else is VAULT_UNAVAILABLE and
 *  its message is never read. */
function secretError(e: unknown): Response {
  if (e instanceof SecretUnavailable && Object.hasOwn(SECRET_CODE, e.code)) {
    const [status, key] = SECRET_CODE[e.code];
    return errorResponse(status, key);
  }
  return errorResponse(503, "VAULT_UNAVAILABLE");
}

function hostOk(host: unknown): host is string {
  return typeof host === "string" && normaliseTargetHost(host) === host;
}

function releaseBody(body: unknown): { ref: string; version?: string } | undefined {
  if (typeof body !== "object" || body === null || Array.isArray(body)) return undefined;
  const keys = Object.keys(body);
  if (keys.some((k) => k !== "ref" && k !== "version")) return undefined;
  const { ref, version } = body as { ref?: unknown; version?: unknown };
  if (typeof ref !== "string" || !isReleaseRef(ref)) return undefined;
  if (version !== undefined && (typeof version !== "string" || !isReleaseVersion(version))) return undefined;
  return { ref, ...(version !== undefined ? { version } : {}) };
}

/** The refusal for the released fields, or `undefined` when all may be held. */
function fieldRefusal(fields: VaultReleased["fields"]): BrowserTextKey | undefined {
  if (fields.some((f) => f.kind === "password")) return "PASSWORD_REFUSED";
  if (fields.some((f) => f.kind !== "cookie" && f.kind !== "header")) return "TEXT_REFUSED";
  const headerNames = new Set<string>();
  // Cookie names compare exactly (case-sensitive, as browsers do): `Session`
  // and `session` are two cookies, two `session` fields are malformed.
  const cookieNames = new Set<string>();
  for (const f of fields) {
    if (typeof f.name !== "string" || !TOKEN.test(f.name) || typeof f.value !== "string") return "ENTRY_MALFORMED";
    if (f.kind === "cookie") {
      if (!COOKIE_NAME.test(f.name) || cookieNames.has(f.name)) return "ENTRY_MALFORMED";
      cookieNames.add(f.name);
    }
    if (f.kind === "header") {
      const n = f.name.toLowerCase();
      if (headerNames.has(n)) return "ENTRY_MALFORMED";
      headerNames.add(n);
    }
    if (!(f.kind === "cookie" ? COOKIE_VALUE : HEADER_VALUE).test(f.value)) return "ENTRY_MALFORMED";
    if (f.kind === "header" && FRAMING_HEADERS.has(f.name.toLowerCase())) return "ENTRY_MALFORMED";
  }
  return undefined;
}

export function createCredentialService(deps: CredentialServiceDeps): CredentialService {
  const headerNames = new Set<string>();

  const audit = (host: string, outcome: string): void => {
    try {
      deps.audit({ event: "credentials-release", host, outcome, decision: outcome === "injected" ? "allow" : "deny" });
    } catch {
      // an audit failure changes no answer
    }
  };

  const revoke = (grantId: string): void => {
    try {
      deps.revoke?.([grantId]);
    } catch {
      // a revoke failure changes no answer
    }
  };

  /**
   * The release from the channel on (CR3 fix 2): run one at a time through
   * `serially`, so two releases never close each other's fresh pages or
   * purge each other mid-way. Each release already waits on its own
   * approval, so serialising costs nothing.
   */
  const releaseSerial = async (host: string, grantId: string, vault: VaultClient, req: { ref: string; version?: string }): Promise<Response> => {
    // G2: interception first; nothing is fetched unless it is running.
    let channel: CdpChannel;
    try {
      channel = await deps.channel();
    } catch (e) {
      const r =
        e instanceof BrowserError
          ? errorResponse(502, e.code, e.message)
          : errorResponse(502, "BROWSER_START_FAILED");
      audit(host, e instanceof BrowserError ? e.code : "BROWSER_START_FAILED");
      revoke(grantId);
      return r;
    }
    // Fix 2: only a connection armed at connect time (fresh page, every
    // older target closed) may receive a credential.
    if (channel.interceptionArmed !== true) {
      audit(host, "INTERCEPT_UNAVAILABLE");
      revoke(grantId);
      return errorResponse(502, "INTERCEPT_UNAVAILABLE");
    }
    try {
      await enableInterception(channel);
    } catch {
      audit(host, "INTERCEPT_UNAVAILABLE");
      revoke(grantId);
      return errorResponse(502, "INTERCEPT_UNAVAILABLE");
    }

    // Card D (DK-adj fix 1): close every target the host cannot vouch for
    // (off-site, blank, data, error pages), open a fresh about:blank if no
    // page is left, verify; the injector refuses new off-site pages from
    // `hold` on.
    const siteHosts = (): string[] => [...deps.holder.live().map((g) => g.host), host];
    let vouch: VouchResult = "cdp";
    try {
      vouch = await vouchTargetsForRelease(channel, siteHosts());
    } catch {
      // fail closed
    }
    // CR3 fix 5: a CDP failure is not "pages open".
    if (vouch === "cdp") {
      audit(host, "INTERCEPT_UNAVAILABLE");
      revoke(grantId);
      return errorResponse(502, "INTERCEPT_UNAVAILABLE");
    }
    if (vouch === "deadline") {
      audit(host, "OFF_SITE_PAGES_OPEN");
      revoke(grantId);
      return errorResponse(409, "OFF_SITE_PAGES_OPEN");
    }
    const trusted = vouch.ids;

    let released: VaultReleased;
    try {
      released = await vault.release({
        grantId,
        capability: RELEASE_CAPABILITY,
        target: { kind: "host", value: host },
        ref: req.ref,
        ...(req.version !== undefined ? { version: req.version } : {}),
      });
    } catch (e) {
      audit(host, secretKey(e));
      revoke(grantId);
      return secretError(e);
    }

    const fields = released.fields;
    let heldOk = false;
    try {
      // CR #4: the connection may have ended while the vault answered.
      // Checked here, before `hold`: nothing awaits between this check and
      // `hold`, so a lost connection never holds (and never purges).
      if (channel.interceptionArmed !== true) {
        audit(host, "BROWSER_LOST");
        revoke(grantId);
        return errorResponse(502, "BROWSER_LOST");
      }
      if (!locatorsCoverExact(released.locators, host)) {
        audit(host, "ENTRY_CHANGED");
        revoke(grantId);
        return errorResponse(409, "ENTRY_CHANGED");
      }
      const refusal = fieldRefusal(fields);
      if (refusal !== undefined) {
        audit(host, refusal);
        revoke(grantId);
        return errorResponse(422, refusal);
      }
      const held: HeldField[] = fields.map((f) => ({ name: f.name, value: f.value, kind: f.kind! }));
      try {
        deps.holder.hold(grantId, {
          host,
          fields: held,
          leaseSeconds: released.leaseSeconds,
          ...(released.notAfter !== undefined ? { notAfter: released.notAfter } : {}),
        });
      } finally {
        held.length = 0;
      }
      heldOk = true;
      // Card D: a foreign page may have opened while the vault answered;
      // from `hold` on the injector refuses new ones, so this second look
      // closes that window (one still loading may commit after it: residual).
      if (!(await targetsStillVouched(channel, siteHosts(), trusted))) {
        // CR3 fix 4: the purge closes the whole browser session; say so.
        deps.holder.purge(grantId, "revoked");
        audit(host, "OFF_SITE_PAGE_DURING_RELEASE");
        return errorResponse(409, "OFF_SITE_PAGE_DURING_RELEASE");
      }
      const kinds = (["cookie", "header"] as const).filter((k) => fields.some((f) => f.kind === k));
      for (const f of fields) if (f.kind === "header") headerNames.add(f.name.trim().toLowerCase());
      const live = deps.holder.live().find((g) => g.grantId === grantId);
      // Fix 12: only a real end (notAfter); the lease renews while valid.
      const notAfter = live?.notAfter ?? released.notAfter;
      const answer = {
        status: "injected",
        host,
        kinds,
        ...(notAfter !== undefined ? { expiresAt: new Date(notAfter).toISOString() } : {}),
      };
      // Audited only once the answer is built (a throw above is audited once, below).
      audit(host, "injected");
      return jsonResponse(200, answer);
    } catch (e) {
      if (heldOk) {
        // The purge revokes the held grant.
        try {
          deps.holder.purge(grantId, "revoked");
        } catch {
          // nothing more to drop
        }
      } else {
        revoke(grantId);
      }
      audit(host, secretKey(e));
      return secretError(e);
    } finally {
      // Every path drops this module's references to the values.
      fields.length = 0;
    }
  };

  let chain: Promise<unknown> = Promise.resolve();
  /** One at a time; a failure (throw or error answer) never blocks the next. */
  const serially = <T>(f: () => Promise<T>): Promise<T> => {
    const run = chain.then(f, f);
    chain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  };

  return {
    async lookup(host, meta) {
      if (!hostOk(host)) return errorResponse(400, "HOST_INVALID");
      if (deps.vault === undefined) return errorResponse(403, "NO_RELEASE");
      let entry;
      try {
        entry = selectEntry(await deps.vault.listEntries(host), host);
      } catch (e) {
        return secretError(e);
      }
      if (entry === undefined) return errorResponse(409, "NO_SINGLE_ENTRY");
      return jsonResponse(200, {
        host,
        ref: entry.ref,
        ...(entry.version !== undefined ? { version: entry.version } : {}),
        ...(meta.lookup === true ? { label: entry.label } : {}),
      });
    },

    async release(host, body, meta) {
      if (!hostOk(host)) return errorResponse(400, "HOST_INVALID");
      const grantId = meta.grantId;
      if (typeof grantId !== "string" || grantId === "") return errorResponse(403, "NO_RELEASE");
      const vault = deps.vault;
      if (vault === undefined) return errorResponse(403, "NO_RELEASE");
      const req = releaseBody(body);
      if (req === undefined) return errorResponse(400, "RELEASE_BODY_INVALID");
      return serially(() => releaseSerial(host, grantId, vault, req));
    },

    injectedHeaderNames: () => headerNames,
  };
}
