/**
 * CDP events for the sandbox (plan §2.6 "Event consumption"; M-adj H1).
 *
 * - `routeEvent`: `Fetch.requestPaused` goes to the injector, whatever its
 *   `sessionId`, and never to the buffer. Every other event goes to the
 *   buffer, which drops what must never be forwarded.
 * - `EventBuffer.ingest`: `isDroppedEvent` first (Fetch.*, Tracing.*,
 *   Cloudflare.*, interception, nested target messages, unknown events), and
 *   only then `redactEvent` (for every host, always; F1) and `scrubDeep`
 *   with the values live at that moment. So an `*ExtraInfo` event is
 *   redacted when it arrives, whether or not its `requestWillBeSent` came
 *   first. The ring holds at most 500 events and 2 MiB of serialised JSON;
 *   the oldest go first and are counted in `dropped`.
 * - `poll`: matching events, oldest first, up to `max`, each scrubbed again
 *   with the then-current values (a credential released after buffering is
 *   still caught). Unmatched events stay buffered. `dropped` is returned and
 *   reset. With `waitMs`, it waits for a first matching event.
 */
import { scrubDeep } from "@local/scaffold/secrets";
import { BrowserError } from "../texts";
import type { CdpEvent } from "./channel";
import { isDroppedEvent as defaultIsDropped, redactEvent as defaultRedact } from "./redact";

export const EVENT_BUFFER_MAX_EVENTS = 500;
export const EVENT_BUFFER_MAX_BYTES = 2 * 1024 * 1024;
export const POLL_DEFAULT_MAX = 50;
export const POLL_MAX = 200;
export const POLL_MAX_WAIT_MS = 10_000;
export const POLL_MAX_METHODS = 20;
const MAX_SESSION_ID = 64;
const METHOD_FILTER = /^[A-Za-z][A-Za-z0-9]*\.(?:\*|[A-Za-z][A-Za-z0-9]*)$/;

export interface PollQuery {
  max: number;
  waitMs: number;
  methods?: readonly string[];
  sessionId?: string;
}

export interface PolledEvent {
  method: string;
  sessionId?: string;
  params: unknown;
}

export interface PollResult {
  events: PolledEvent[];
  dropped: number;
}

export interface EventBufferDeps {
  /** Injected header names (lower-cased), for redaction. */
  sensitiveHeaders: () => ReadonlySet<string>;
  /** Live values ∪ values purged during open runs. */
  scrubValues: () => readonly string[];
  setTimer: (fn: () => void, ms: number) => unknown;
  clearTimer: (h: unknown) => void;
  /** Test seams; default to the `redact.ts` functions. */
  isDroppedEvent?: (method: string) => boolean;
  redactEvent?: (method: string, params: unknown, sensitiveHeaders: ReadonlySet<string>) => unknown;
}

interface Stored {
  method: string;
  sessionId?: string;
  params: unknown;
  bytes: number;
}

/** UTF-8 length of a string without allocating. */
function utf8Length(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      n += 4;
      i++;
    } else n += 3;
  }
  return n;
}

function isPlainObject(x: unknown): x is Record<string, unknown> {
  if (typeof x !== "object" || x === null || Array.isArray(x)) return false;
  const proto = Object.getPrototypeOf(x);
  return proto === Object.prototype || proto === null;
}

function isInt(x: unknown, min: number, max: number): x is number {
  return typeof x === "number" && Number.isInteger(x) && x >= min && x <= max;
}

/** The `events.poll` body, with defaults; `null` when it is not exactly the
 *  documented shape. */
export function parsePollBody(body: unknown): PollQuery | null {
  if (body === undefined || body === null) return { max: POLL_DEFAULT_MAX, waitMs: 0 };
  if (!isPlainObject(body)) return null;
  for (const k of Object.keys(body)) if (k !== "max" && k !== "waitMs" && k !== "methods" && k !== "sessionId") return null;
  const q: PollQuery = { max: POLL_DEFAULT_MAX, waitMs: 0 };
  if (body.max !== undefined) {
    if (!isInt(body.max, 1, POLL_MAX)) return null;
    q.max = body.max;
  }
  if (body.waitMs !== undefined) {
    if (!isInt(body.waitMs, 0, POLL_MAX_WAIT_MS)) return null;
    q.waitMs = body.waitMs;
  }
  if (body.methods !== undefined) {
    const m = body.methods;
    if (!Array.isArray(m) || m.length > POLL_MAX_METHODS) return null;
    if (!m.every((x) => typeof x === "string" && METHOD_FILTER.test(x))) return null;
    q.methods = [...(m as string[])];
  }
  if (body.sessionId !== undefined) {
    const s = body.sessionId;
    if (typeof s !== "string" || s.length === 0 || s.length > MAX_SESSION_ID) return null;
    q.sessionId = s;
  }
  return q;
}

function matches(q: PollQuery, e: Stored): boolean {
  if (q.sessionId !== undefined && e.sessionId !== q.sessionId) return false;
  if (q.methods === undefined) return true;
  for (const m of q.methods) {
    if (m.endsWith(".*") ? e.method.startsWith(m.slice(0, -1)) : e.method === m) return true;
  }
  return false;
}

export class EventBuffer {
  readonly #deps: EventBufferDeps;
  #items: Stored[] = [];
  #bytes = 0;
  #dropped = 0;
  readonly #waiters = new Set<() => void>();

  constructor(deps: EventBufferDeps) {
    this.#deps = deps;
  }

  get size(): number {
    return this.#items.length;
  }

  get bytes(): number {
    return this.#bytes;
  }

  ingest(e: CdpEvent): void {
    const method = e?.method;
    const isDropped = this.#deps.isDroppedEvent ?? defaultIsDropped;
    if (typeof method !== "string" || isDropped(method)) return;
    let stored: Stored;
    try {
      const redact = this.#deps.redactEvent ?? defaultRedact;
      const params = scrubDeep(redact(method, e.params, this.#deps.sensitiveHeaders()), this.#deps.scrubValues());
      const sessionId = typeof e.sessionId === "string" ? e.sessionId : undefined;
      const json = JSON.stringify({ method, ...(sessionId !== undefined ? { sessionId } : {}), params });
      stored = { method, ...(sessionId !== undefined ? { sessionId } : {}), params, bytes: utf8Length(json) };
    } catch {
      // A value that cannot be redacted or serialised is never buffered.
      this.#dropped++;
      return;
    }
    if (stored.bytes > EVENT_BUFFER_MAX_BYTES) {
      this.#dropped++;
      return;
    }
    this.#items.push(stored);
    this.#bytes += stored.bytes;
    while (this.#items.length > EVENT_BUFFER_MAX_EVENTS || this.#bytes > EVENT_BUFFER_MAX_BYTES) {
      const old = this.#items.shift()!;
      this.#bytes -= old.bytes;
      this.#dropped++;
    }
    for (const w of [...this.#waiters]) w();
  }

  /** One event dropped before it reached the buffer (an over-cap frame). */
  countDropped(): void {
    this.#dropped++;
  }

  clear(): void {
    this.#items = [];
    this.#bytes = 0;
    this.#dropped = 0;
    for (const w of [...this.#waiters]) w();
  }

  async poll(q: PollQuery, signal?: AbortSignal): Promise<PollResult> {
    if (q.waitMs > 0 && !this.#items.some((e) => matches(q, e)) && !signal?.aborted) {
      await new Promise<void>((resolve) => {
        let timer: unknown;
        const done = (): void => {
          this.#waiters.delete(wake);
          this.#deps.clearTimer(timer);
          signal?.removeEventListener("abort", done);
          resolve();
        };
        const wake = (): void => {
          if (this.#items.length === 0 || this.#items.some((e) => matches(q, e))) done();
        };
        this.#waiters.add(wake);
        timer = this.#deps.setTimer(done, q.waitMs);
        if (signal?.aborted) done();
        else signal?.addEventListener("abort", done, { once: true });
      });
    }
    // An aborted poll drains nothing (H-adj fix 9).
    if (signal?.aborted) throw new BrowserError("CDP_FAILED");
    const values = this.#deps.scrubValues();
    const out: PolledEvent[] = [];
    const keep: Stored[] = [];
    for (const e of this.#items) {
      if (out.length < q.max && matches(q, e)) {
        out.push({
          method: e.method,
          ...(e.sessionId !== undefined ? { sessionId: e.sessionId } : {}),
          params: scrubDeep(e.params, values),
        });
        this.#bytes -= e.bytes;
      } else {
        keep.push(e);
      }
    }
    this.#items = keep;
    const dropped = this.#dropped;
    this.#dropped = 0;
    return { events: out, dropped };
  }
}

/** Sends `Fetch.requestPaused` (any `sessionId`) to the injector only, and
 *  every other event to the buffer. */
export function routeEvent(e: CdpEvent, to: { onPaused: (e: CdpEvent) => void; buffer: EventBuffer }): void {
  if (e?.method === "Fetch.requestPaused") {
    try {
      to.onPaused(e);
    } catch {
      // the injector reports its own failures; nothing goes to the buffer
    }
    return;
  }
  to.buffer.ingest(e);
}
