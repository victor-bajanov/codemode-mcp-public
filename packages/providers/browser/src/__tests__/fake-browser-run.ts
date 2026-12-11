/**
 * Test support for card H: a fake Workers WebSocket and a fake `fetch`
 * upgrade standing in for Browser Run's REST CDP endpoint. Dummy values only.
 */
import type { WebSocketLike, UpgradeFetch } from "../cdp/connection";

export interface CdpFrame {
  id: number;
  method: string;
  params?: Record<string, unknown>;
  sessionId?: string;
}

type Listener = (ev: unknown) => void;

/** A scripted answer; `undefined` from the responder means "answer `{}`". */
export type Responder = (f: CdpFrame) => { result?: unknown; error?: { code: number; message: string } } | "hang" | undefined;

export class FakeWebSocket implements WebSocketLike {
  accepted = false;
  /** Raw text of every frame sent to the browser. */
  readonly raw: string[] = [];
  readonly frames: CdpFrame[] = [];
  closedWith: { code?: number; reason?: string } | undefined;
  responder: Responder = () => undefined;
  readonly #listeners = new Map<string, Listener[]>();

  accept(): void {
    this.accepted = true;
  }

  addEventListener(type: string, h: Listener): void {
    this.#listeners.set(type, [...(this.#listeners.get(type) ?? []), h]);
  }

  send(data: string): void {
    if (this.closedWith !== undefined) throw new Error("socket closed");
    this.raw.push(data);
    const f = JSON.parse(data) as CdpFrame;
    this.frames.push(f);
    const r = this.responder(f);
    if (r === "hang") return;
    queueMicrotask(() => {
      if (this.closedWith !== undefined) return;
      this.deliver(r?.error !== undefined ? { id: f.id, error: r.error } : { id: f.id, result: r?.result ?? {} });
    });
  }

  close(code?: number, reason?: string): void {
    if (this.closedWith !== undefined) return;
    this.closedWith = { ...(code !== undefined ? { code } : {}), ...(reason !== undefined ? { reason } : {}) };
  }

  /** A message from the browser (an answer or an event). */
  deliver(msg: unknown): void {
    const data = typeof msg === "string" ? msg : JSON.stringify(msg);
    for (const h of this.#listeners.get("message") ?? []) h({ data });
  }

  /** The browser side drops the socket. */
  drop(): void {
    this.closedWith ??= { code: 1006 };
    for (const h of this.#listeners.get("close") ?? []) h({ code: 1006 });
  }

  error(): void {
    for (const h of this.#listeners.get("error") ?? []) h({});
  }

  methods(): string[] {
    return this.frames.map((f) => f.method);
  }
}

export interface FakeUpgrade {
  fetch: UpgradeFetch;
  /** Socket upgrades (`GET …/devtools/browser/<sessionId>`). */
  calls: Array<{ url: string; init: RequestInit }>;
  /** Session acquires (`POST …/devtools/browser?keep_alive=…`). */
  acquires: Array<{ url: string; init: RequestInit }>;
  /** Session deletes (`DELETE …/devtools/browser/<sessionId>`). */
  deletes: Array<{ url: string; init: RequestInit }>;
  sockets: FakeWebSocket[];
  /** Session ids handed out, in order. */
  sessionIds: string[];
  /** Status for the next upgrades (default 101). */
  status: number;
  /** Status for the next acquires (default 200). */
  acquireStatus: number;
  /** Body for the next acquires; default `{ success, result: { sessionId } }`. */
  acquireBody: ((id: string) => string) | undefined;
  /** When set, an acquire / upgrade waits for it before answering. */
  acquireGate: Promise<void> | undefined;
  upgradeGate: Promise<void> | undefined;
  /** Statuses for the next deletes, used in order (default 200). */
  deleteStatuses: number[];
  /** Applied to every socket the fake creates. */
  responder: Responder;
}

/** The n-th (1-based) dummy Browser Run session id. */
export function sessionIdOf(n: number): string {
  return `11111111-1111-4111-8111-${String(n).padStart(12, "0")}`;
}

function bodyOf(text: string): ReadableStream<Uint8Array> {
  return new Response(text).body as ReadableStream<Uint8Array>;
}

/** Browser Run's answers to the host's arming sequence (G-adj fix 2) and
 *  card D's release step: each root `Target.createTarget` makes a fresh
 *  `about:blank` page `FRESH-<n>`, and `getTargets` lists those not closed
 *  since. A test responder that answers these methods itself wins. */
export function armingResponder(ws: FakeWebSocket): Responder {
  return (f) => {
    if (f.method === "Target.createTarget" && f.sessionId === undefined) {
      const n = ws.frames.filter((x) => x.method === "Target.createTarget").length;
      return { result: { targetId: `FRESH-${n}` } };
    }
    if (f.method === "Browser.getVersion") {
      return { result: { product: "HeadlessChrome/152.0.7977.64", protocolVersion: "1.3" } };
    }
    if (f.method === "Target.getTargets") {
      // Every root-session page created so far (FRESH-<n>, about:blank),
      // minus those closed since (card D's release closes blank pages).
      const created = ws.frames.filter((x) => x.method === "Target.createTarget" && x.sessionId === undefined).length;
      const closed = new Set(
        ws.frames.filter((x) => x.method === "Target.closeTarget").map((x) => (x.params as { targetId?: unknown } | undefined)?.targetId),
      );
      const infos = Array.from({ length: created }, (_, i) => `FRESH-${i + 1}`)
        .filter((id) => !closed.has(id))
        .map((targetId) => ({ targetId, type: "page", url: "about:blank", attached: false }));
      return { result: { targetInfos: infos } };
    }
    return undefined;
  };
}

/** A fake Browser Run REST API: `POST` acquires a session (a new dummy id
 *  each time), `GET` on the session URL upgrades to a new `FakeWebSocket`,
 *  `DELETE` is recorded. */
export function fakeUpgrade(): FakeUpgrade {
  const state: FakeUpgrade = {
    calls: [],
    acquires: [],
    deletes: [],
    sockets: [],
    sessionIds: [],
    status: 101,
    acquireStatus: 200,
    acquireBody: undefined,
    acquireGate: undefined,
    upgradeGate: undefined,
    deleteStatuses: [],
    responder: () => undefined,
    fetch: async (url, init) => {
      const method = (init.method ?? "GET").toUpperCase();
      if (method === "POST") {
        state.acquires.push({ url, init });
        if (state.acquireGate !== undefined) await state.acquireGate;
        if (state.acquireStatus < 200 || state.acquireStatus > 299) {
          return { status: state.acquireStatus, webSocket: null, body: bodyOf(`{"errors":[{"message":"no ${TOKEN}"}]}`) };
        }
        const id = sessionIdOf(state.sessionIds.length + 1);
        state.sessionIds.push(id);
        const text = state.acquireBody !== undefined ? state.acquireBody(id) : JSON.stringify({ success: true, result: { sessionId: id } });
        return { status: state.acquireStatus, webSocket: null, body: bodyOf(text) };
      }
      if (method === "DELETE") {
        state.deletes.push({ url, init });
        const st = state.deleteStatuses.shift() ?? 200;
        return { status: st, webSocket: null, body: bodyOf("{}") };
      }
      state.calls.push({ url, init });
      if (state.upgradeGate !== undefined) await state.upgradeGate;
      if (state.status !== 101) {
        return { status: state.status, webSocket: null, body: null };
      }
      const ws = new FakeWebSocket();
      const arming = armingResponder(ws);
      ws.responder = (f) => state.responder(f) ?? arming(f);
      state.sockets.push(ws);
      return { status: 101, webSocket: ws, body: null };
    },
  };
  return state;
}

/** Lets queued microtasks (fake answers) run. */
export async function flush(n = 5): Promise<void> {
  for (let i = 0; i < n; i++) await Promise.resolve();
}

export const ACCOUNT = "0123456789abcdef0123456789abcdef";
export const TOKEN = "dummy-access-token-AAAAAAAAAAAA";
