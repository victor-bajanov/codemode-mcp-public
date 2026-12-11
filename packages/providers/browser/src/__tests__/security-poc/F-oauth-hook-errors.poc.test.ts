// Security POC (Card F, plan §2.9): the Cloudflare account-discovery hook must
// never carry upstream text, status text, the access token or the configured
// account id into the error it throws (the scaffold's /callback returns that
// message as the 502 body) or into a log line.
//
// Attack: an upstream (or anything in front of it) answers with a body, a
// status text and an error message that each carry a marker string, hoping the
// hook echoes them. The control holds when no thrown message, stack, cause or
// captured console output ever contains a marker or the token.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CF_TEXTS, browserCompleteAuthHook } from "../../oauth";

const MARKER = "MARKER-7f3c-upstream-text";
const TOKEN = "dummy-access-token-POC-9d1e";
const ACC_A = "0123456789abcdef0123456789abcdef";
const ACC_B = "fedcba9876543210fedcba9876543210";
const FIXED = new Set<string>(Object.values(CF_TEXTS));

type Case = [label: string, make: () => Response | Promise<Response>, env?: Record<string, unknown>];

const cases: Case[] = [
  ["500 with marker body and status text", () => new Response(MARKER, { status: 500, statusText: MARKER })],
  ["401 JSON errors carrying the marker", () =>
    new Response(JSON.stringify({ success: false, errors: [{ code: 1, message: MARKER }], messages: [MARKER] }), { status: 401 })],
  ["200 success:false with marker", () =>
    new Response(JSON.stringify({ success: false, errors: [{ message: MARKER }], result: null }), { status: 200 })],
  ["200 non-JSON marker body", () => new Response(`<html>${MARKER}</html>`, { status: 200, statusText: MARKER })],
  ["200 malformed id equal to the marker", () =>
    new Response(JSON.stringify({ success: true, result: [{ id: MARKER, name: MARKER }] }), { status: 200 })],
  ["200 several accounts named with the marker", () =>
    new Response(JSON.stringify({ success: true, result: [{ id: ACC_A, name: MARKER }, { id: ACC_B, name: MARKER }] }), { status: 200 })],
  ["200 zero accounts, marker elsewhere", () =>
    new Response(JSON.stringify({ success: true, result: [], messages: [MARKER] }), { status: 200 })],
  ["401 with a well-formed success body naming the marker", () =>
    new Response(JSON.stringify({ success: true, result: [{ id: ACC_A, name: MARKER }] }), { status: 401, statusText: MARKER })],
  ["redirect to a marker location", () => new Response(null, { status: 302, headers: { location: `https://${MARKER}.example/` } })],
  ["fetch throws with the marker and the token", () => {
    throw new TypeError(`${MARKER} Authorization: Bearer ${TOKEN}`);
  }],
  ["account not listed, marker in names", () =>
    new Response(JSON.stringify({ success: true, result: [{ id: ACC_A, name: MARKER }] }), { status: 200 }),
    { BROWSER_ACCOUNT_ID: ACC_B }],
  ["malformed configured id carrying the marker", () => new Response("{}", { status: 200 }),
    { BROWSER_ACCOUNT_ID: MARKER }],
];

describe("F-oauth-hook-errors: upstream text never reaches the thrown error or a log", () => {
  let logged: string[] = [];
  let spies: ReturnType<typeof vi.spyOn>[] = [];

  beforeEach(() => {
    logged = [];
    spies = (["log", "info", "warn", "error", "debug", "trace"] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation((...args: unknown[]) => {
        logged.push(args.map((a) => (a instanceof Error ? `${a.message} ${a.stack ?? ""}` : String(a))).join(" "));
      }),
    );
  });

  afterEach(() => {
    spies.forEach((s) => s.mockRestore());
    vi.unstubAllGlobals();
  });

  it.each(cases)("%s", async (_label, make, env = {}) => {
    vi.stubGlobal("fetch", vi.fn(async () => make()));
    let thrown: unknown;
    try {
      await browserCompleteAuthHook({
        tokens: { access_token: TOKEN, refresh_token: "dummy-refresh", expires_in: 3600 },
        userInfo: { sub: MARKER },
        env: env as never,
      });
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(Error);
    const e = thrown as Error & { cause?: unknown; code?: string };
    expect(FIXED.has(e.message)).toBe(true);
    const everything = [e.message, e.stack ?? "", String(e.cause ?? ""), JSON.stringify(e), ...logged].join("\n");
    expect(everything).not.toContain(MARKER);
    expect(everything).not.toContain(TOKEN);
    expect(everything).not.toContain("dummy-refresh");
    expect(e.cause).toBeUndefined();
    expect(logged).toEqual([]);
  });
});
