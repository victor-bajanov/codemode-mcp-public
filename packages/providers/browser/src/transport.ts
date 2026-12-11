/**
 * The browser provider's upstream transport (plan §2.3, §2.4, §2.7; card H).
 * One per session DO, created by the factory on first use.
 *
 * Routing is by `meta.operationId`, never by a decoded path segment:
 * `cdp.<Domain.method>` → the CDP proxy; `credentials.lookup` /
 * `credentials.release` → the credential service (card G); `events.poll`,
 * `browser.status`, `browser.close` → host ops. Any other operation, or a URL
 * outside `https://cdp.browser.invalid`, answers 404 with a fixed text.
 *
 * The connection credentials are the two headers the request handler built
 * (scaffold headers win over sandbox ones): `Authorization` (the broker's
 * bearer) and `x-browser-account-id` (`requestHeaders(props)`). Neither ever
 * goes into a CDP frame. When `BROWSER_ACCOUNT_ID` is set and differs from
 * the header, every operation refuses with `CF_PROPS_INVALID` before any
 * Browser Run call (grants issued before the operator pinned the account).
 *
 * Browser lifecycle (H-adj fix round 1): a browser is opened on first use
 * (`cdp/connection.ts`: a Browser Run session acquired with
 * `keep_alive=30000`, its id held in memory only and deleted on every end, a
 * 10 s heartbeat). Before it is handed out, interception is armed and the
 * Chrome version checked: a major other than the vendored protocol's leaves
 * it unarmed, so releases answer INTERCEPT_UNAVAILABLE (plain CDP works).
 * Idle means no sandbox activity: only `cdp.*`, `events.poll` and
 * `credentials.release` call `touch()`; page traffic, heartbeats and host
 * commands do not. The browser also closes 60 minutes after it opened. At
 * most 4 sandbox CDP commands are in flight; the rest wait (an abort while
 * waiting rejects with a fixed text). Event handlers of a connection that
 * was superseded (a shutdown during its setup) do nothing.
 *
 * Teardown (§2.4, F4, M-adj H2): a socket loss, a heartbeat failure, the
 * idle close, the age cap, `browser.close`, any credential purge and
 * `close("session-end")` all run one `shutdown(reason)`: every grant is
 * purged (nothing survives a connection change, nothing is replayed onto
 * the next browser), the browser is closed (`Browser.close`, the socket,
 * then the Browser Run session `DELETE`; a failed delete is audited as
 * `browser-orphaned`), the event buffer and target guard are cleared. No
 * new browser opens until the old close has settled. Grants purged mid-session are revoked at Papers
 * Please with `releaseGrants(ids)`; if that resolves false, the whole
 * session is revoked (`releaseGrants()`) and each failure is audited with
 * fixed keys. At session end the holder is disposed and `releaseGrants()`
 * runs once through `waitUntil`; `false` is audited as
 * `{ event: "grants-release-failed" }`. No id or value is ever audited.
 *
 * With no approval gate there is no vault client (`vault: undefined`), so
 * credential operations refuse with `NO_RELEASE`; plain CDP still works.
 */
import type { TransportContext, TransportMeta, UpstreamTransport } from "@local/scaffold";
import { SecretHolder, vaultClient, type PurgeReason, type VaultClientEnv } from "@local/scaffold/secrets";
import specJson from "./spec.json" with { type: "json" };
import type { CdpChannel } from "./cdp/channel";
import { openBrowserConnection, type BrowserConnection, type UpgradeFetch, type UpgradeResponse } from "./cdp/connection";
import { EventBuffer, routeEvent } from "./cdp/events";
import { createTargetGuard, proxyCommand } from "./cdp/proxy";
import { createCredentialService } from "./credentials/flow";
import { browserClosed, browserStatus, jsonAnswer, pollEvents } from "./host-ops";
import { armInterception, createInjector } from "./injector";
import { CF_TEXTS, type BrowserEnv } from "./oauth";
import { BROWSER_TEXTS, BrowserError, type BrowserTextKey } from "./texts";

export type BrowserTransportEnv = BrowserEnv & VaultClientEnv;

/** Sandbox CDP commands in flight at once (H-adj fix 6). */
export const MAX_SANDBOX_COMMANDS_IN_FLIGHT = 4;
/** Deadline on the connect-time `Browser.getVersion` (fix 7). */
export const VERSION_CHECK_TIMEOUT_MS = 10_000;

const PRODUCT_MAJOR = /^(?:Headless)?Chrome\/(\d+)\./;

/** The provider's `apiBaseUrl`: `.invalid` never resolves, so a lost
 *  transport seam fails closed. */
export const BROWSER_API_BASE_URL = "https://cdp.browser.invalid";

const PINNED_CHROME: string | undefined = (specJson as { info?: { "x-cdp-protocol"?: { chrome?: string } } }).info?.[
  "x-cdp-protocol"
]?.chrome;

export interface BrowserTransportOptions {
  fetch?: UpgradeFetch;
  now?: () => number;
  setTimer?: (fn: () => void, ms: number) => unknown;
  clearTimer?: (h: unknown) => void;
}

export interface BrowserSession {
  transport: UpstreamTransport;
  /** Exposed for tests: metadata via `live()`. */
  holder: SecretHolder;
  buffer: EventBuffer;
}

function fail(status: number, code: BrowserTextKey): Response {
  return jsonAnswer(status, { error: { code, message: BROWSER_TEXTS[code] } });
}

function parseBody(init: RequestInit): { ok: true; body: unknown } | { ok: false } {
  const b = init.body;
  if (b === undefined || b === null || b === "") return { ok: true, body: undefined };
  if (typeof b !== "string") return { ok: false };
  try {
    return { ok: true, body: JSON.parse(b) };
  } catch {
    return { ok: false };
  }
}

function bearerOf(h: Headers): string | undefined {
  const v = h.get("authorization");
  if (v === null || !v.startsWith("Bearer ")) return undefined;
  return v.slice("Bearer ".length);
}

/** The decoded `{host}` segment, or `""` (which the service refuses as
 *  HOST_INVALID) when it is missing or not decodable. */
function hostSegment(path: string, suffix: string): string {
  const m = /^\/credentials\/([^/]+)$/.exec(suffix === "" ? path : path.slice(0, -suffix.length));
  if (m === null) return "";
  try {
    return decodeURIComponent(m[1]!);
  } catch {
    return "";
  }
}

export function createBrowserSession(ctx: TransportContext<unknown>, opts: BrowserTransportOptions = {}): BrowserSession {
  const now = opts.now ?? Date.now;
  const setTimer = opts.setTimer ?? ((fn: () => void, ms: number) => setTimeout(fn, ms));
  const clearTimer = opts.clearTimer ?? ((h: unknown) => clearTimeout(h as ReturnType<typeof setTimeout>));
  const upgrade: UpgradeFetch = opts.fetch ?? ((url, init) => fetch(url, init) as unknown as Promise<UpgradeResponse>);
  const gate = ctx.gate;

  const audit = (fields: Record<string, string | number | boolean>): void => {
    try {
      ctx.audit(fields);
    } catch {
      // an audit failure changes nothing
    }
  };

  let conn: BrowserConnection | undefined;
  let connecting: Promise<BrowserConnection> | undefined;
  let generation = 0;
  let auth: { accountId: string; accessToken: string } | undefined;
  let ended = false;
  let endPromise: Promise<void> | undefined;
  let inShutdown = false;
  /** The previous browser's close, while it has not settled: no new browser
   *  opens meanwhile (H-I1). */
  let oldClosing: Promise<void> | undefined;

  const holder: SecretHolder = new SecretHolder({
    now,
    checkGrant: (id) => (gate !== undefined ? gate.checkGrant(id) : Promise.reject(new Error("no approval gate"))),
    onPurge: (id, reason) => {
      if (!inShutdown) void shutdown(reason, [id]);
    },
    setTimer,
    clearTimer,
  });
  const env: BrowserTransportEnv = typeof ctx.env === "object" && ctx.env !== null ? (ctx.env as BrowserTransportEnv) : {};
  const vault = gate !== undefined ? vaultClient(env, { caller: ctx.caller, now }) : undefined;
  const guard = createTargetGuard();

  // `svc` is referenced lazily by the buffer, after construction.
  let svc: ReturnType<typeof createCredentialService>;
  const buffer = new EventBuffer({
    sensitiveHeaders: () => svc.injectedHeaderNames(),
    scrubValues: () => holder.scrubValues(),
    setTimer,
    clearTimer,
  });

  const revoke = async (ids: readonly string[]): Promise<void> => {
    if (gate === undefined || ids.length === 0) return;
    if (await gate.releaseGrants(ids)) return;
    audit({ event: "grants-release-failed", scope: "grants", decision: "deny" });
    if (!(await gate.releaseGrants())) audit({ event: "grants-release-failed", scope: "session", decision: "deny" });
  };

  async function shutdown(reason: PurgeReason, purged: readonly string[] = []): Promise<void> {
    generation++;
    const c = conn;
    conn = undefined;
    connecting = undefined;
    // I-adj H-I1: synchronously, before anything is awaited, the old channel
    // is marked closed (its `send` rejects BROWSER_LOST and its events are
    // ignored) and the buffer is dropped; only then does the close run.
    const closing = c !== undefined ? c.close(reason).catch(() => {}) : undefined;
    if (closing !== undefined) {
      oldClosing = closing;
      void closing.then(() => {
        if (oldClosing === closing) oldClosing = undefined;
      });
    }
    buffer.clear();
    guard.clear();
    const ids = [...new Set([...purged, ...holder.live().map((g) => g.grantId)])];
    inShutdown = true;
    try {
      if (reason === "session-end") holder.dispose();
      else holder.purge("all", reason);
    } finally {
      inShutdown = false;
    }
    if (reason !== "session-end" && ids.length > 0 && gate !== undefined) {
      try {
        ctx.waitUntil(revoke(ids));
      } catch {
        // nothing more to do
      }
    }
    if (closing !== undefined) await closing;
  }

  /** Runs once per new browser, before any sandbox command or host op is
   *  forwarded on it (G-adj H-G1): the injector is subscribed first, then
   *  interception is armed (`Fetch.enable` on the root session, a fresh
   *  `about:blank` page, every other target closed). The result is recorded
   *  on the connection; a failed arming leaves the browser usable without
   *  credentials (every release answers INTERCEPT_UNAVAILABLE). */
  const setUp = async (c: BrowserConnection, gen: number): Promise<void> => {
    const injector = createInjector({ holder, channel: c, report: (code) => audit({ event: "injector", code, decision: "deny" }) });
    // Fix 10: a superseded connection's handlers do nothing, so its injector
    // never reads the shared holder and its events never reach the buffer.
    const current = (): boolean => gen === generation && !ended;
    c.onEvent((e) => {
      if (!current()) return;
      guard.observe(e);
      routeEvent(e, { onPaused: (ev) => void injector.onRequestPaused(ev), buffer });
    });
    const armed = await armInterception(c);
    // Fix 7: the version check fails closed for releases.
    let product: unknown;
    try {
      const v = await c.command("Browser.getVersion", {}, undefined, VERSION_CHECK_TIMEOUT_MS);
      product = typeof v === "object" && v !== null ? (v as { product?: unknown }).product : undefined;
    } catch {
      product = undefined;
    }
    const m = typeof product === "string" ? PRODUCT_MAJOR.exec(product) : null;
    const pinnedMajor = PINNED_CHROME?.split(".")[0];
    if (m === null || pinnedMajor === undefined || m[1] !== pinnedMajor) {
      c.markArmed(false);
      audit({ event: "browser-version-mismatch", level: "major", decision: "deny" });
      return;
    }
    c.markArmed(armed);
    if ((product as string).slice((product as string).indexOf("/") + 1) !== PINNED_CHROME) {
      audit({ event: "browser-version-mismatch", level: "minor", decision: "allow" });
    }
  };

  const connect = (): Promise<CdpChannel> => {
    if (ended || oldClosing !== undefined) return Promise.reject(new BrowserError("BROWSER_LOST"));
    if (conn !== undefined && conn.closed) {
      // Fix 1: a connection that ended without its shutdown having run.
      void shutdown("closed");
      return Promise.reject(new BrowserError("BROWSER_LOST"));
    }
    if (conn !== undefined && !conn.closed) return Promise.resolve(conn);
    if (connecting !== undefined) return connecting;
    const a = auth;
    if (a === undefined) return Promise.reject(new BrowserError("BROWSER_START_FAILED"));
    const gen = generation;
    const p = (async () => {
      const c = await openBrowserConnection(a, {
        fetch: upgrade,
        setTimer,
        clearTimer,
        onEnd: (reason) => {
          if (conn === c) void shutdown(reason);
        },
        waitUntil: (p) => {
          try {
            ctx.waitUntil(p);
          } catch {
            void p;
          }
        },
        auth: () => auth,
        onOrphan: () => audit({ event: "browser-orphaned", decision: "deny" }),
        onDropped: () => {
          if (gen === generation) buffer.countDropped();
        },
      });
      if (gen !== generation || ended) {
        await c.close("closed");
        throw new BrowserError("BROWSER_LOST");
      }
      await setUp(c, gen);
      if (gen !== generation || ended || c.closed) {
        await c.close("closed");
        throw new BrowserError("BROWSER_LOST");
      }
      conn = c;
      return c;
    })();
    connecting = p;
    p.then(
      () => {
        if (connecting === p) connecting = undefined;
      },
      () => {
        if (connecting === p) connecting = undefined;
      },
    );
    return p;
  };

  // CR #3: every refusal after the grant id is read revokes that one grant
  // (with the whole-session fallback in `revoke`); fire and forget.
  const revokeGrants = (ids: readonly string[]): void => {
    try {
      ctx.waitUntil(revoke(ids));
    } catch {
      // nothing more to do
    }
  };
  svc = createCredentialService({ vault, holder, channel: connect, now, audit, revoke: revokeGrants });

  // Fix 6: at most MAX_SANDBOX_COMMANDS_IN_FLIGHT sandbox commands at once.
  let inFlight = 0;
  const waiting: Array<() => void> = [];
  const takeSlot = (signal: AbortSignal | undefined): Promise<void> => {
    if (inFlight < MAX_SANDBOX_COMMANDS_IN_FLIGHT) {
      inFlight++;
      return Promise.resolve();
    }
    return new Promise<void>((resolve, reject) => {
      const onAbort = (): void => {
        const i = waiting.indexOf(wake);
        if (i >= 0) waiting.splice(i, 1);
        reject(new BrowserError("CDP_FAILED"));
      };
      const wake = (): void => {
        signal?.removeEventListener("abort", onAbort);
        inFlight++;
        resolve();
      };
      waiting.push(wake);
      signal?.addEventListener("abort", onAbort, { once: true });
    });
  };
  const freeSlot = (): void => {
    inFlight--;
    waiting.shift()?.();
  };
  /** Sandbox activity re-arms the idle close (fix 2); never connects. */
  const touch = (): void => {
    if (conn !== undefined && !conn.closed) conn.touch();
  };

  const connected = (): boolean => conn !== undefined && !conn.closed;

  const transport: UpstreamTransport = {
    async send(url: string, init: RequestInit, meta: TransportMeta): Promise<Response> {
      const signal = meta?.signal;
      if (signal?.aborted) throw new BrowserError("CDP_FAILED");
      let u: URL;
      try {
        u = new URL(url);
      } catch {
        return fail(404, "CDP_METHOD_NOT_FOUND");
      }
      if (u.origin !== BROWSER_API_BASE_URL) return fail(404, "CDP_METHOD_NOT_FOUND");

      const headers = new Headers(init?.headers);
      const accountId = headers.get("x-browser-account-id") ?? "";
      const pin = env.BROWSER_ACCOUNT_ID;
      if (typeof pin === "string" && pin !== "" && pin !== accountId) {
        return jsonAnswer(403, { error: { code: "CF_PROPS_INVALID", message: CF_TEXTS.CF_PROPS_INVALID } });
      }
      if (ended) return fail(502, "BROWSER_LOST");
      const token = bearerOf(headers);
      auth = token !== undefined ? { accountId, accessToken: token } : undefined;

      const op = meta?.operationId;
      if (typeof op === "string" && op.startsWith("cdp.")) {
        const parsed = parseBody(init);
        if (!parsed.ok) return fail(400, "CDP_INVALID_PARAMS");
        await takeSlot(signal);
        touch();
        try {
          return await proxyCommand(
            {
              channel: connect,
              sensitiveHeaders: () => svc.injectedHeaderNames(),
              scrubValues: () => holder.scrubValues(),
              guard,
            },
            op.slice("cdp.".length),
            parsed.body,
            signal,
          );
        } finally {
          freeSlot();
          touch();
        }
      }
      switch (op) {
        case "credentials.lookup":
          return svc.lookup(hostSegment(u.pathname, ""), meta);
        case "credentials.release": {
          if (!u.pathname.endsWith("/release")) return svc.release("", undefined, meta);
          const parsed = parseBody(init);
          touch();
          try {
            return await svc.release(hostSegment(u.pathname, "/release"), parsed.ok ? parsed.body : undefined, meta);
          } finally {
            touch();
          }
        }
        case "events.poll": {
          const parsed = parseBody(init);
          if (!parsed.ok) return fail(400, "CDP_INVALID_PARAMS");
          touch();
          try {
            return await pollEvents(buffer, parsed.body, connected(), signal);
          } finally {
            touch();
          }
        }
        case "browser.status":
          return browserStatus(connected(), holder.live());
        case "browser.close":
          await shutdown("closed");
          return browserClosed();
        default:
          return fail(404, "CDP_METHOD_NOT_FOUND");
      }
    },
    scrubValues: () => holder.scrubValues(),
    beginRun: () => holder.beginRun(),
    close(_reason: "session-end"): Promise<void> {
      if (endPromise !== undefined) return endPromise;
      ended = true;
      endPromise = (async () => {
        await shutdown("session-end");
        if (gate !== undefined) {
          try {
            ctx.waitUntil(
              gate.releaseGrants().then((ok) => {
                if (!ok) audit({ event: "grants-release-failed", decision: "deny" });
              }),
            );
          } catch {
            // nothing more to do
          }
        }
      })();
      return endPromise;
    },
  };

  return { transport, holder, buffer };
}

/** `ApiProvider.createTransport` for the browser provider. */
export function createBrowserTransport(
  ctx: TransportContext<unknown>,
  opts: BrowserTransportOptions = {},
): UpstreamTransport {
  return createBrowserSession(ctx, opts).transport;
}
