/**
 * The CDP channel between the browser provider's parts (plan §2.8). Card G
 * defines it and consumes it (injector, credential flow); card H's
 * connection implements it over the Browser Run WebSocket.
 *
 * Contract for implementers:
 * - `send` answers the command's `result`, or rejects with a `BrowserError`
 *   (fixed text; never Chrome's message). `sessionId` absent means the root
 *   browser session.
 * - `onEvent` delivers every event as `{ method, params, sessionId? }` and
 *   returns an unsubscribe function. `Fetch.requestPaused` must go to the
 *   injector whatever its `sessionId`, never to the event buffer (M-adj H1).
 * - `close(reason)` closes the whole browser (`Browser.close` on the root
 *   session, then the socket) and is idempotent; afterwards every `send`
 *   rejects with `BROWSER_LOST`. Plan F4: any purge closes the browser.
 */
import type { PurgeReason } from "@local/scaffold/secrets";
import { BrowserError } from "../texts";

export interface CdpEvent {
  method: string;
  params: unknown;
  sessionId?: string;
}

export interface CdpChannel {
  /** True only after `armInterception` returned true on this connection;
   *  false before that and forever once the connection ends (set before any
   *  purge runs). A release is refused unless it is true. */
  readonly interceptionArmed: boolean;
  send(method: string, params?: object, sessionId?: string): Promise<unknown>;
  onEvent(handler: (e: CdpEvent) => void): () => void;
  close(reason: PurgeReason): Promise<void>;
}

/** One recorded `send`. `params` and `sessionId` are present only when given. */
export interface FakeCdpSend {
  method: string;
  params?: object;
  sessionId?: string;
}

/** A scripted answer for `FakeCdpChannel.reply`. */
export interface FakeCdpReply {
  /** Resolve with this. */
  result?: unknown;
  /** Reject with this (a non-`BrowserError` stands for a raw CDP failure). */
  error?: unknown;
  /** Never settle. */
  hang?: true;
  /** Apply to the next matching send only. */
  once?: true;
}

/**
 * Test support (plan §2.8): records every send in order, answers `{}` unless
 * scripted, and lets a test `emit` events to subscribers. Dummy values only.
 */
export class FakeCdpChannel implements CdpChannel {
  readonly sends: FakeCdpSend[] = [];
  readonly closes: PurgeReason[] = [];
  closed = false;
  /** Default true so tests that do not care about arming keep their meaning. */
  interceptionArmed = true;
  readonly #replies = new Map<string, FakeCdpReply[]>();
  readonly #handlers = new Set<(e: CdpEvent) => void>();

  /** Script the answer to `method`. A `once` reply is used for one send (the
   *  first queued `once` is used before any persistent reply); a persistent
   *  one stays until cleared with `undefined`. */
  reply(method: string, r: FakeCdpReply | undefined): this {
    if (r === undefined) this.#replies.delete(method);
    else this.#replies.set(method, [...(this.#replies.get(method) ?? []), r]);
    return this;
  }

  async send(method: string, params?: object, sessionId?: string): Promise<unknown> {
    this.sends.push({
      method,
      ...(params !== undefined ? { params: structuredClone(params) } : {}),
      ...(sessionId !== undefined ? { sessionId } : {}),
    });
    if (this.closed) throw new BrowserError("BROWSER_LOST");
    // The first `once` reply wins over a persistent one, wherever queued.
    const queue = this.#replies.get(method) ?? [];
    const onceAt = queue.findIndex((x) => x.once === true);
    const r = onceAt >= 0 ? queue.splice(onceAt, 1)[0] : queue[0];
    if (r?.hang) return new Promise<unknown>(() => {});
    if (r !== undefined && "error" in r) throw r.error;
    if (r !== undefined && "result" in r) return r.result;
    return {};
  }

  onEvent(handler: (e: CdpEvent) => void): () => void {
    this.#handlers.add(handler);
    return () => {
      this.#handlers.delete(handler);
    };
  }

  emit(e: CdpEvent): void {
    for (const h of [...this.#handlers]) h(e);
  }

  /** Records the reason; the first close sends `Browser.close` on the root
   *  session, as the real connection does, then refuses every later send. */
  async close(reason: PurgeReason): Promise<void> {
    this.closes.push(reason);
    this.interceptionArmed = false;
    if (this.closed) return;
    this.sends.push({ method: "Browser.close" });
    this.closed = true;
  }
}
