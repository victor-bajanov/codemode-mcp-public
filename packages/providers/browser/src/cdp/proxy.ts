/**
 * `POST /cdp/<Domain.method>` on the transport side (plan §2.5, §2.8; E-adj
 * notes for card H).
 *
 * 1. `splitCommandBody(method, body)` separates the routing session id from
 *    the params (three commands route by `cdpSessionId`; their own
 *    `sessionId` param is kept). `null` → 400 `CDP_INVALID_PARAMS`.
 * 2. `isRefusedByTransport(method, params)` on the **split** params:
 *    never-elicitable names, refused domains (Fetch, Tracing, Extensions,
 *    Cloudflare), anything not on the generated surface, a proxied
 *    `createBrowserContext`, refused URL entry points (file:, chrome:,
 *    loopback, …) and drag events with files. These hold whatever the surface
 *    review says. Then the target guard: a session attached to a `devtools:`
 *    or `chrome:` target, or a `devtools` target, takes no command. A refusal
 *    is 403 `CDP_METHOD_NOT_FOUND` and connects nothing.
 * 3. The command is sent; a failure is 502 with the fixed text of its
 *    `BrowserError` code (F9), anything else `CDP_FAILED`. An abort of
 *    `signal` rejects with `CDP_FAILED` (H-D1).
 * 4. The result is redacted (`redactResult`, every host, always), scrubbed
 *    with the current values and answered 200 `{ result }`; over 16 MiB of
 *    JSON it is 502 `RESULT_TOO_LARGE`.
 *
 * Known limit (E-impl note, for review): chunked payloads (`IO.read`,
 * `HeapProfiler.addHeapSnapshotChunk`, `Page.screencastFrame`) can split a
 * value across chunks, which a string scrub cannot see. That needs a page
 * that echoes the value (R10, out of scope).
 */
import { scrubDeep } from "@local/scaffold/secrets";
import { BROWSER_TEXTS, BrowserError, type BrowserTextKey } from "../texts";
import type { CdpChannel, CdpEvent } from "./channel";
import { isRefusedByTransport, splitCommandBody } from "./policy";
import { redactResult } from "./redact";

/** The largest JSON answer, below the Workers WebSocket message cap. */
export const MAX_RESULT_BYTES = 16 * 1024 * 1024;

const PRIVILEGED_URL = /^\s*(?:devtools|chrome(?:-[a-z]+)?):/i;

export interface TargetGuard {
  /** Feed every event from the browser (before routing). */
  observe(e: CdpEvent): void;
  /** True when the command must not be sent on that session / to that target. */
  isRefused(method: string, params: Record<string, unknown>, sessionId: string | undefined): boolean;
  clear(): void;
}

/** Tracks targets that are DevTools frontends or privileged pages (E-adj,
 *  sec-e 2: defence in depth). Once flagged, a target stays flagged. */
export function createTargetGuard(): TargetGuard {
  const badTargets = new Set<string>();
  const sessionTarget = new Map<string, string>();
  const badSessions = new Set<string>();

  const isBad = (info: unknown): boolean => {
    if (typeof info !== "object" || info === null) return false;
    const { type, url } = info as { type?: unknown; url?: unknown };
    return type === "devtools" || (typeof url === "string" && PRIVILEGED_URL.test(url));
  };
  const targetIdOf = (info: unknown): string | undefined => {
    const id = typeof info === "object" && info !== null ? (info as { targetId?: unknown }).targetId : undefined;
    return typeof id === "string" ? id : undefined;
  };
  const flagTarget = (id: string): void => {
    badTargets.add(id);
    for (const [s, t] of sessionTarget) if (t === id) badSessions.add(s);
  };

  return {
    observe(e) {
      const p = (typeof e?.params === "object" && e.params !== null ? e.params : {}) as Record<string, unknown>;
      switch (e?.method) {
        case "Target.attachedToTarget": {
          const sid = typeof p.sessionId === "string" ? p.sessionId : undefined;
          const tid = targetIdOf(p.targetInfo);
          if (sid !== undefined && tid !== undefined) sessionTarget.set(sid, tid);
          if (tid !== undefined && isBad(p.targetInfo)) flagTarget(tid);
          if (sid !== undefined && (isBad(p.targetInfo) || (tid !== undefined && badTargets.has(tid)))) badSessions.add(sid);
          break;
        }
        case "Target.targetCreated":
        case "Target.targetInfoChanged": {
          const tid = targetIdOf(p.targetInfo);
          if (tid !== undefined && isBad(p.targetInfo)) flagTarget(tid);
          break;
        }
        case "Target.detachedFromTarget": {
          if (typeof p.sessionId === "string") {
            sessionTarget.delete(p.sessionId);
            badSessions.delete(p.sessionId);
          }
          break;
        }
        default:
          break;
      }
    },
    isRefused(method, params, sessionId) {
      if (sessionId !== undefined && badSessions.has(sessionId)) return true;
      if (method === "Target.attachToTarget" && typeof params.targetId === "string" && badTargets.has(params.targetId)) {
        return true;
      }
      return false;
    },
    clear() {
      badTargets.clear();
      sessionTarget.clear();
      badSessions.clear();
    },
  };
}

export interface ProxyDeps {
  /** Connects the browser if needed; rejects with a `BrowserError`. */
  channel: () => Promise<CdpChannel>;
  /** Injected header names (lower-cased), for redaction. */
  sensitiveHeaders: () => ReadonlySet<string>;
  scrubValues: () => readonly string[];
  guard?: TargetGuard;
}

function answer(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function fail(status: number, code: BrowserTextKey, message: string = BROWSER_TEXTS[code]): Response {
  return answer(status, { error: { code, message } });
}

function fromError(e: unknown, otherwise: BrowserTextKey): Response {
  if (e instanceof BrowserError) return fail(502, e.code, e.message);
  return fail(502, otherwise);
}

/** Bytes of a string as UTF-8, stopping once past `cap`. */
export function utf8Exceeds(s: string, cap: number): boolean {
  if (s.length > cap) return true;
  if (s.length * 3 <= cap) return false;
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      n += 4;
      i++;
    } else n += 3;
    if (n > cap) return true;
  }
  return false;
}

function abortable<T>(p: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (signal === undefined) return p;
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => reject(new BrowserError("CDP_FAILED"));
    if (signal.aborted) {
      p.catch(() => {});
      onAbort();
      return;
    }
    signal.addEventListener("abort", onAbort, { once: true });
    p.then(
      (v) => {
        signal.removeEventListener("abort", onAbort);
        resolve(v);
      },
      (e) => {
        signal.removeEventListener("abort", onAbort);
        reject(e);
      },
    );
  });
}

/** `Network.loadNetworkResource` loads with the browser's credentials unless
 *  `options.includeCredentials` is exactly `false` (H-adj fix 8): refused,
 *  since such a load may not pass through the injector's checks. */
function credentialedLoad(method: string, params: Record<string, unknown>): boolean {
  if (method !== "Network.loadNetworkResource") return false;
  const o = params.options;
  return typeof o !== "object" || o === null || (o as { includeCredentials?: unknown }).includeCredentials !== false;
}

/** One sandbox CDP command. Resolves an answer `Response`; rejects (with
 *  `CDP_FAILED`) only when `signal` aborts. */
export async function proxyCommand(deps: ProxyDeps, method: string, body: unknown, signal?: AbortSignal): Promise<Response> {
  if (signal?.aborted) throw new BrowserError("CDP_FAILED");
  const split = splitCommandBody(method, body);
  if (split === null) return fail(400, "CDP_INVALID_PARAMS");
  const { params, sessionId } = split;
  if (
    isRefusedByTransport(method, params) ||
    credentialedLoad(method, params) ||
    deps.guard?.isRefused(method, params, sessionId) === true
  ) {
    return fail(403, "CDP_METHOD_NOT_FOUND");
  }

  let channel: CdpChannel;
  try {
    channel = await abortable(deps.channel(), signal);
  } catch (e) {
    if (signal?.aborted) throw new BrowserError("CDP_FAILED");
    return fromError(e, "BROWSER_START_FAILED");
  }

  let result: unknown;
  try {
    result = await abortable(channel.send(method, params, sessionId), signal);
  } catch (e) {
    if (signal?.aborted) throw new BrowserError("CDP_FAILED");
    return fromError(e, "CDP_FAILED");
  }

  let text: string;
  try {
    const clean = scrubDeep(redactResult(method, result, deps.sensitiveHeaders()), deps.scrubValues());
    text = JSON.stringify({ result: clean });
  } catch {
    return fail(502, "CDP_FAILED");
  }
  if (utf8Exceeds(text, MAX_RESULT_BYTES)) return fail(502, "RESULT_TOO_LARGE");
  return new Response(text, { status: 200, headers: { "content-type": "application/json" } });
}
