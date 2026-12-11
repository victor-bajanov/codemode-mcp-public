/**
 * The outbound CDP WebSocket to Cloudflare Browser Run (plan §2.4; card H,
 * H-adj fix round 1).
 *
 * - Acquire in two steps: `POST …/accounts/<id>/browser-run/devtools/browser?keep_alive=30000`
 *   answers a Browser Run session id (top level or under `result`, a
 *   lower-case UUID, from a body of at most 64 KiB); then the socket is the
 *   upgrade `GET …/devtools/browser/<sessionId>` with no query. Never
 *   `recording` (session recording stays off), `targets` (Live View URLs) or
 *   `lab`. Both steps carry the bearer and never follow a redirect, under
 *   one 30 s deadline. An answer that arrives after the deadline is cleaned
 *   up: its session is deleted and a late socket is accepted and closed.
 * - The session id is held in this object's memory only (no getter): never
 *   persisted, returned, audited, put in a frame or reused. On every end
 *   (close, socket loss or error, heartbeat failure, idle, max age) the
 *   session is deleted with `DELETE …/devtools/browser/<sessionId>` through
 *   `waitUntil`, with the latest bearer, a 10 s deadline and one retry after
 *   2 s; a failed delete calls `onOrphan`.
 * - The account id must be 32 lower-case hex characters and the access token
 *   an RFC 6750 bearer token (`isBearerToken`, card F); otherwise nothing is
 *   fetched. A failed acquire is `BROWSER_START_FAILED` with the numeric
 *   status only; no answer text is read into an error.
 * - Commands get increasing integer ids and a 30 s timeout. A CDP error
 *   becomes a fixed text by its code (F9, `cdpError`); Chrome's message is
 *   never read. An inbound frame over 16 MiB is never parsed: an answer
 *   (`{"id":N` prefix) rejects its command with `RESULT_TOO_LARGE`; anything
 *   else is dropped and counted (`onDropped`).
 * - Keep-alive: Browser Run's `keep_alive` is 30 s, fed by a root
 *   `Browser.getVersion` heartbeat every 10 s (10 s deadline; a failure is a
 *   loss). Neither the heartbeat nor any `send` counts as activity: only
 *   `touch()` (sandbox activity, from the transport) re-arms the 240 s idle
 *   close. The browser also closes 60 minutes after it opened.
 * - A socket close or error rejects every pending command with
 *   `BROWSER_LOST` and ends the connection (`browser-lost`). `close(reason)`
 *   marks it closed, ends it (`onEnd`, synchronously, before anything is
 *   awaited), then sends `Browser.close` on the root session (waiting at
 *   most 2 s), closes the socket with 1000 and deletes the session.
 *   `onEnd(reason)` is called exactly once. `interceptionArmed` is false
 *   before `onEnd` runs and never true again.
 * - Nothing here logs.
 */
import type { PurgeReason } from "@local/scaffold/secrets";
import { ACCOUNT_ID_PATTERN, isBearerToken } from "../oauth";
import { BrowserError, cdpError } from "../texts";
import type { CdpChannel, CdpEvent } from "./channel";
import { MAX_RESULT_BYTES, utf8Exceeds } from "./proxy";

/** Browser Run's idle timeout for the session, fed by the heartbeat. */
export const BROWSER_RUN_KEEP_ALIVE_MS = 30_000;
/** The host closes the browser after this long without sandbox activity. */
export const IDLE_CLOSE_MS = 240_000;
/** The host closes the browser this long after it opened. */
export const MAX_BROWSER_AGE_MS = 3_600_000;
/** Root `Browser.getVersion` heartbeat period and deadline. */
export const HEARTBEAT_MS = 10_000;
export const HEARTBEAT_TIMEOUT_MS = 10_000;
/** One command's deadline. */
export const COMMAND_TIMEOUT_MS = 30_000;
/** How long `close` waits for `Browser.close`. */
export const BROWSER_CLOSE_TIMEOUT_MS = 2_000;
/** Deadline on the acquire and upgrade together. */
export const CONNECT_TIMEOUT_MS = 30_000;
/** Largest acquire answer read. */
export const MAX_ACQUIRE_BODY_BYTES = 64 * 1024;
/** Session delete: deadline per attempt and the pause before the one retry. */
export const DELETE_TIMEOUT_MS = 10_000;
export const DELETE_RETRY_MS = 2_000;

const SESSION_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ANSWER_PREFIX = /^\{"id":(\d+)[,}]/;

/** The subset of a Workers `WebSocket` the connection uses. */
export interface WebSocketLike {
  accept(): void;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: string, handler: (ev: unknown) => void): void;
}

/** The subset of a Workers `Response` the connection reads. */
export interface UpgradeResponse {
  status: number;
  webSocket?: WebSocketLike | null;
  body?: ReadableStream | null;
}

export type UpgradeFetch = (url: string, init: RequestInit) => Promise<UpgradeResponse>;

export interface ConnectionAuth {
  accountId: string;
  accessToken: string;
}

export interface ConnectionDeps {
  fetch: UpgradeFetch;
  setTimer: (fn: () => void, ms: number) => unknown;
  clearTimer: (h: unknown) => void;
  /** Called exactly once when the connection ends, with why. */
  onEnd?: (reason: PurgeReason) => void;
  /** Keeps the session delete alive past the request. */
  waitUntil?: (p: Promise<unknown>) => void;
  /** The latest bearer (the delete uses it; the token may have rotated). */
  auth?: () => ConnectionAuth | undefined;
  /** The session could not be deleted. */
  onOrphan?: () => void;
  /** An inbound non-answer frame was over the cap and dropped. */
  onDropped?: () => void;
}

const API = "https://api.cloudflare.com/client/v4/accounts";

/** The acquire URL (the account id must already be checked). */
export function browserRunAcquireUrl(accountId: string): string {
  return `${API}/${accountId}/browser-run/devtools/browser?keep_alive=${BROWSER_RUN_KEEP_ALIVE_MS}`;
}

/** The per-session socket and delete URL, with no query. */
export function browserRunSessionUrl(accountId: string, sessionId: string): string {
  return `${API}/${accountId}/browser-run/devtools/browser/${sessionId}`;
}

function cancelBody(res: UpgradeResponse | undefined): void {
  try {
    void res?.body?.cancel().catch(() => {});
  } catch {
    // nothing to free
  }
}

function safe(fn: () => void): void {
  try {
    fn();
  } catch {
    // best effort
  }
}

/** Deletes a Browser Run session. Never rejects. */
async function deleteSession(accountId: string, sessionId: string, token: string, deps: ConnectionDeps): Promise<void> {
  const bearer = (): string => {
    const a = deps.auth?.();
    return a !== undefined && isBearerToken(a.accessToken) ? a.accessToken : token;
  };
  const once = async (): Promise<boolean> => {
    let timer: unknown;
    try {
      const timedOut = new Promise<undefined>((resolve) => {
        timer = deps.setTimer(() => resolve(undefined), DELETE_TIMEOUT_MS);
      });
      const res = await Promise.race([
        deps.fetch(browserRunSessionUrl(accountId, sessionId), {
          method: "DELETE",
          headers: { Authorization: `Bearer ${bearer()}` },
          redirect: "manual",
        }),
        timedOut,
      ]);
      if (res === undefined) return false;
      cancelBody(res);
      return (res.status >= 200 && res.status <= 299) || res.status === 404;
    } catch {
      return false;
    } finally {
      deps.clearTimer(timer);
    }
  };
  try {
    if (await once()) return;
    await new Promise<void>((resolve) => deps.setTimer(resolve, DELETE_RETRY_MS));
    if (await once()) return;
    deps.onOrphan?.();
  } catch {
    // never rejects
  }
}

function scheduleDelete(accountId: string, sessionId: string, token: string, deps: ConnectionDeps): void {
  const p = deleteSession(accountId, sessionId, token, deps);
  if (deps.waitUntil === undefined) {
    void p;
    return;
  }
  safe(() => deps.waitUntil!(p));
}

interface Pending {
  resolve: (v: unknown) => void;
  reject: (e: unknown) => void;
  timer: unknown;
}

export class BrowserConnection implements CdpChannel {
  readonly #ws: WebSocketLike;
  readonly #deps: ConnectionDeps;
  readonly #accountId: string;
  readonly #sessionId: string;
  readonly #token: string;
  readonly #pending = new Map<number, Pending>();
  readonly #handlers = new Set<(e: CdpEvent) => void>();
  #nextId = 1;
  #closed = false;
  #ended = false;
  #armed = false;
  #deleted = false;
  #idle: unknown;
  #maxAge: unknown;
  #heartbeat: unknown;
  #closing: Promise<void> | undefined;

  /** Use `openBrowserConnection`. */
  constructor(ws: WebSocketLike, deps: ConnectionDeps, session: { accountId: string; sessionId: string; token: string }) {
    this.#ws = ws;
    this.#deps = deps;
    this.#accountId = session.accountId;
    this.#sessionId = session.sessionId;
    this.#token = session.token;
    ws.addEventListener("message", (ev) => this.#onMessage(ev));
    ws.addEventListener("close", () => this.#lost());
    ws.addEventListener("error", () => this.#lost());
    this.#armIdle();
    this.#maxAge = deps.setTimer(() => {
      void this.close("closed");
    }, MAX_BROWSER_AGE_MS);
    this.#armHeartbeat();
  }

  get closed(): boolean {
    return this.#closed;
  }

  /** True only after `armInterception` succeeded on this connection; false
   *  before, and forever once the connection ends (set before `onEnd`). */
  get interceptionArmed(): boolean {
    return this.#armed;
  }

  /** Records the arming result; ignored once the connection has ended. */
  markArmed(armed: boolean): void {
    this.#armed = armed === true && !this.#closed;
  }

  /** Sandbox activity: re-arms the idle close. No-op once closed. */
  touch(): void {
    if (!this.#closed) this.#armIdle();
  }

  send(method: string, params?: object, sessionId?: string): Promise<unknown> {
    return this.command(method, params, sessionId, COMMAND_TIMEOUT_MS);
  }

  /** `send` with its own deadline (host commands). */
  command(method: string, params: object | undefined, sessionId: string | undefined, timeoutMs: number): Promise<unknown> {
    if (this.#closed) return Promise.reject(new BrowserError("BROWSER_LOST"));
    return this.#command(method, params ?? {}, sessionId, timeoutMs);
  }

  onEvent(handler: (e: CdpEvent) => void): () => void {
    this.#handlers.add(handler);
    return () => {
      this.#handlers.delete(handler);
    };
  }

  close(reason: PurgeReason): Promise<void> {
    if (this.#closing !== undefined) return this.#closing;
    if (this.#closed) return Promise.resolve();
    this.#closed = true;
    this.#armed = false;
    this.#clearTimers();
    this.#rejectAll();
    this.#closing = (async () => {
      try {
        await this.#command("Browser.close", {}, undefined, BROWSER_CLOSE_TIMEOUT_MS);
      } catch {
        // best effort: the socket close and the delete end the browser anyway
      }
      this.#rejectAll();
      safe(() => this.#ws.close(1000, "closed"));
      this.#delete();
    })();
    this.#end(reason);
    return this.#closing;
  }

  #command(method: string, params: object, sessionId: string | undefined, timeoutMs: number): Promise<unknown> {
    const id = this.#nextId++;
    const frame = JSON.stringify({ id, method, params, ...(sessionId !== undefined ? { sessionId } : {}) });
    return new Promise<unknown>((resolve, reject) => {
      const timer = this.#deps.setTimer(() => {
        if (this.#pending.delete(id)) reject(new BrowserError("CDP_FAILED"));
      }, timeoutMs);
      this.#pending.set(id, { resolve, reject, timer });
      try {
        this.#ws.send(frame);
      } catch {
        this.#settle(id)?.reject(new BrowserError("BROWSER_LOST"));
      }
    });
  }

  #settle(id: number): Pending | undefined {
    const p = this.#pending.get(id);
    if (p === undefined) return undefined;
    this.#pending.delete(id);
    this.#deps.clearTimer(p.timer);
    return p;
  }

  #onMessage(ev: unknown): void {
    const data = (ev as { data?: unknown } | null)?.data;
    if (typeof data !== "string" && !(data instanceof ArrayBuffer)) return;
    // String frames are measured in UTF-8 bytes (CR #6), binary frames by byteLength.
    const over = typeof data === "string" ? utf8Exceeds(data, MAX_RESULT_BYTES) : data.byteLength > MAX_RESULT_BYTES;
    if (over) {
      const head =
        typeof data === "string" ? data.slice(0, 32) : new TextDecoder().decode(new Uint8Array(data as ArrayBuffer, 0, 32));
      const m = ANSWER_PREFIX.exec(head);
      if (m !== null) {
        this.#settle(Number(m[1]))?.reject(new BrowserError("RESULT_TOO_LARGE"));
      } else if (!this.#closed) {
        safe(() => this.#deps.onDropped?.());
      }
      return;
    }
    let msg: unknown;
    try {
      msg = JSON.parse(typeof data === "string" ? data : new TextDecoder().decode(data as ArrayBuffer));
    } catch {
      return;
    }
    if (typeof msg !== "object" || msg === null || Array.isArray(msg)) return;
    const m = msg as { id?: unknown; result?: unknown; error?: unknown; method?: unknown; params?: unknown; sessionId?: unknown };
    if (typeof m.id === "number") {
      const p = this.#settle(m.id);
      if (p === undefined) return;
      if (m.error !== undefined) {
        const code = typeof m.error === "object" && m.error !== null ? (m.error as { code?: unknown }).code : undefined;
        p.reject(cdpError(code));
      } else {
        p.resolve(m.result);
      }
      return;
    }
    if (typeof m.method !== "string" || this.#closed) return;
    const e: CdpEvent = {
      method: m.method,
      params: m.params,
      ...(typeof m.sessionId === "string" ? { sessionId: m.sessionId } : {}),
    };
    for (const h of [...this.#handlers]) {
      try {
        h(e);
      } catch {
        // one handler's failure never stops the others
      }
    }
  }

  #rejectAll(): void {
    for (const id of [...this.#pending.keys()]) this.#settle(id)?.reject(new BrowserError("BROWSER_LOST"));
  }

  #lost(): void {
    if (this.#closing !== undefined || this.#ended) return;
    this.#closed = true;
    this.#armed = false;
    this.#clearTimers();
    this.#rejectAll();
    safe(() => this.#ws.close(1000, "lost"));
    this.#end("browser-lost");
    this.#delete();
  }

  #delete(): void {
    if (this.#deleted) return;
    this.#deleted = true;
    scheduleDelete(this.#accountId, this.#sessionId, this.#token, this.#deps);
  }

  #end(reason: PurgeReason): void {
    this.#armed = false;
    if (this.#ended) return;
    this.#ended = true;
    this.#handlers.clear();
    try {
      this.#deps.onEnd?.(reason);
    } catch {
      // the owner's failure changes nothing here
    }
  }

  #armIdle(): void {
    if (this.#idle !== undefined) this.#deps.clearTimer(this.#idle);
    this.#idle = this.#deps.setTimer(() => {
      void this.close("closed");
    }, IDLE_CLOSE_MS);
  }

  #armHeartbeat(): void {
    this.#heartbeat = this.#deps.setTimer(() => {
      if (this.#closed) return;
      this.#command("Browser.getVersion", {}, undefined, HEARTBEAT_TIMEOUT_MS).catch(() => this.#lost());
      this.#armHeartbeat();
    }, HEARTBEAT_MS);
  }

  #clearTimers(): void {
    for (const t of [this.#idle, this.#maxAge, this.#heartbeat]) if (t !== undefined) this.#deps.clearTimer(t);
    this.#idle = this.#maxAge = this.#heartbeat = undefined;
  }
}

/** Reads at most `max` bytes of a body; `undefined` when larger or unreadable. */
async function readCapped(body: ReadableStream | null | undefined, max: number): Promise<string | undefined> {
  if (body === null || body === undefined) return undefined;
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let n = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = value instanceof Uint8Array ? value : new Uint8Array(value as ArrayBuffer);
      n += chunk.byteLength;
      if (n > max) {
        void reader.cancel().catch(() => {});
        return undefined;
      }
      chunks.push(chunk);
    }
  } catch {
    return undefined;
  }
  const all = new Uint8Array(n);
  let o = 0;
  for (const c of chunks) {
    all.set(c, o);
    o += c.byteLength;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(all);
  } catch {
    return undefined;
  }
}

function sessionIdOf(text: string | undefined): string | undefined {
  if (text === undefined) return undefined;
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (typeof v !== "object" || v === null) return undefined;
  const top = (v as { sessionId?: unknown }).sessionId;
  const nested = (v as { result?: { sessionId?: unknown } | null }).result;
  const id = typeof top === "string" ? top : typeof nested === "object" && nested !== null ? nested.sessionId : undefined;
  return typeof id === "string" && SESSION_ID.test(id) ? id : undefined;
}

type Acquired = { status: number; id?: string };

/** Opens the browser (plan §2.4). Rejects only with a `BrowserError`. */
export async function openBrowserConnection(auth: ConnectionAuth, deps: ConnectionDeps): Promise<BrowserConnection> {
  const accountId: unknown = auth?.accountId;
  const token: unknown = auth?.accessToken;
  if (typeof accountId !== "string" || !ACCOUNT_ID_PATTERN.test(accountId) || !isBearerToken(token)) {
    throw new BrowserError("BROWSER_START_FAILED");
  }
  const TIMED_OUT = Symbol("timed out");
  let timer: unknown;
  const deadline = new Promise<typeof TIMED_OUT>((resolve) => {
    timer = deps.setTimer(() => resolve(TIMED_OUT), CONNECT_TIMEOUT_MS);
  });
  try {
    // Step 1: acquire a session.
    const acquiring: Promise<Acquired> = (async () => {
      const res = await deps.fetch(browserRunAcquireUrl(accountId), {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        redirect: "manual",
      });
      const status = typeof res?.status === "number" ? res.status : 0;
      if (status < 200 || status > 299) {
        cancelBody(res);
        return { status };
      }
      const id = sessionIdOf(await readCapped(res.body, MAX_ACQUIRE_BODY_BYTES));
      return id !== undefined ? { status, id } : { status };
    })();
    let acquired: Acquired | typeof TIMED_OUT;
    try {
      acquired = await Promise.race([acquiring, deadline]);
    } catch {
      throw new BrowserError("BROWSER_START_FAILED");
    }
    if (acquired === TIMED_OUT) {
      acquiring.then(
        (a) => {
          if (a.id !== undefined) scheduleDelete(accountId, a.id, token, deps);
        },
        () => {},
      );
      throw new BrowserError("BROWSER_START_FAILED");
    }
    if (acquired.id === undefined) {
      if (acquired.status < 200 || acquired.status > 299) {
        throw new BrowserError("BROWSER_START_FAILED", { status: acquired.status });
      }
      throw new BrowserError("BROWSER_START_FAILED");
    }
    const sessionId = acquired.id;

    // Step 2: the socket.
    const upgrading = deps.fetch(browserRunSessionUrl(accountId, sessionId), {
      method: "GET",
      headers: { Upgrade: "websocket", Authorization: `Bearer ${token}` },
      redirect: "manual",
    });
    let res: UpgradeResponse | typeof TIMED_OUT;
    try {
      res = await Promise.race([upgrading, deadline]);
    } catch {
      scheduleDelete(accountId, sessionId, token, deps);
      throw new BrowserError("BROWSER_START_FAILED");
    }
    if (res === TIMED_OUT) {
      upgrading.then(
        (late) => {
          const ws = late?.webSocket;
          if (ws !== undefined && ws !== null) {
            safe(() => ws.accept());
            safe(() => ws.close(1000, "late"));
          } else {
            cancelBody(late);
          }
        },
        () => {},
      );
      scheduleDelete(accountId, sessionId, token, deps);
      throw new BrowserError("BROWSER_START_FAILED");
    }
    const status = typeof res?.status === "number" ? res.status : undefined;
    const ws = res?.webSocket;
    if (status !== 101 || ws === undefined || ws === null) {
      cancelBody(res);
      scheduleDelete(accountId, sessionId, token, deps);
      throw new BrowserError("BROWSER_START_FAILED", status !== undefined ? { status } : {});
    }
    try {
      ws.accept();
    } catch {
      scheduleDelete(accountId, sessionId, token, deps);
      throw new BrowserError("BROWSER_START_FAILED");
    }
    return new BrowserConnection(ws, deps, { accountId, sessionId, token });
  } finally {
    deps.clearTimer(timer);
  }
}
