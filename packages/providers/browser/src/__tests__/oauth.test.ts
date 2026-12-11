// Card F: Cloudflare OAuth upstream for the browser provider (plan §2.9).
// Every upstream call is a stubbed `fetch`; no network.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ACCOUNT_ID_PATTERN,
  BrowserOAuthError,
  CF_TEXTS,
  CLOUDFLARE_ACCOUNTS_URL,
  CLOUDFLARE_USER_URL,
  browserAudit,
  browserCompleteAuthHook,
  browserOAuth,
  browserRequestHeaders,
  browserTokenRotation,
  isBearerToken,
  type BrowserEnv,
  type BrowserProps,
} from "../oauth";

const ACC_A = "0123456789abcdef0123456789abcdef";
const ACC_B = "fedcba9876543210fedcba9876543210";
const TOKEN = "dummy-access-token-not-a-secret";
const USER_ID = "00112233445566778899aabbccddeeff";

function user(id: unknown = USER_ID): Response {
  return json({ success: true, errors: [], result: { id, email: "someone@example.test" } });
}

function json(body: unknown, init: ResponseInit = {}): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "content-type": "application/json" },
    ...init,
  });
}

function accounts(...ids: unknown[]): Response {
  return json({ success: true, errors: [], result: ids.map((id) => ({ id, name: `name-${String(id)}` })) });
}

/** Stubs fetch. The user lookup (GET /client/v4/user) answers a well-formed
 *  user unless `userImpl` is given; every other request goes to `impl`. */
function stubFetch(
  impl: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>,
  userImpl: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response> = async () => user(),
) {
  const fn = vi.fn((input: RequestInfo | URL, init?: RequestInit) =>
    String(input) === CLOUDFLARE_USER_URL ? userImpl(input, init) : impl(input, init));
  vi.stubGlobal("fetch", fn);
  return fn;
}

function runHook(env: BrowserEnv = {}, accessToken: string = TOKEN) {
  return browserCompleteAuthHook({
    tokens: { access_token: accessToken, refresh_token: "dummy-refresh", expires_in: 3600 },
    userInfo: null,
    env,
  });
}

async function rejection(p: Promise<unknown>): Promise<BrowserOAuthError> {
  try {
    await p;
  } catch (err) {
    return err as BrowserOAuthError;
  }
  throw new Error("expected a rejection");
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("browserOAuth (pinned)", () => {
  it("pins the Cloudflare endpoints, scopes, secret names and PKCE", () => {
    expect(browserOAuth).toEqual({
      authorizeUrl: "https://dash.cloudflare.com/oauth2/auth",
      tokenUrl: "https://dash.cloudflare.com/oauth2/token",
      scopes: ["offline_access", "browser-rendering.write", "account-settings.read", "user-details.read"],
      clientIdSecretName: "CF_OAUTH_CLIENT_ID",
      clientSecretSecretName: "CF_OAUTH_CLIENT_SECRET",
      pkce: "s256",
    });
  });

  it("uses no CLOUDFLARE_* secret names (Wrangler reads those from the environment)", () => {
    expect(browserOAuth.clientIdSecretName.startsWith("CLOUDFLARE_")).toBe(false);
    expect(browserOAuth.clientSecretSecretName.startsWith("CLOUDFLARE_")).toBe(false);
  });

  it("declares rotating refresh tokens", () => {
    expect(browserTokenRotation).toBe("rotating");
  });

  it("pins the account-list URL and the account id pattern", () => {
    expect(CLOUDFLARE_ACCOUNTS_URL).toBe("https://api.cloudflare.com/client/v4/accounts?per_page=50");
    expect(ACCOUNT_ID_PATTERN.source).toBe("^[0-9a-f]{32}$");
  });
});

describe("CF_TEXTS", () => {
  it("carries the plan's CF_MANY_ACCOUNTS text verbatim", () => {
    expect(CF_TEXTS.CF_MANY_ACCOUNTS).toBe(
      "Your Cloudflare sign-in reaches several accounts; the operator must set BROWSER_ACCOUNT_ID on this deployment",
    );
  });

  it("has a non-empty fixed text for every key", () => {
    for (const key of [
      "CF_NO_ACCOUNT",
      "CF_MANY_ACCOUNTS",
      "CF_ACCOUNTS_FAILED",
      "CF_ACCOUNT_ID_INVALID",
      "CF_ACCOUNT_NOT_LISTED",
      "CF_PROPS_INVALID",
    ] as const) {
      expect(typeof CF_TEXTS[key]).toBe("string");
      expect(CF_TEXTS[key].length).toBeGreaterThan(10);
    }
  });
});

describe("browserCompleteAuthHook: account choice", () => {
  it("one account → { accountId }", async () => {
    stubFetch(async () => accounts(ACC_A));
    await expect(runHook()).resolves.toEqual({ accountId: ACC_A, userId: USER_ID });
  });

  it("returns only accountId and userId (no other props from the responses)", async () => {
    stubFetch(async () => accounts(ACC_A));
    const out = await runHook();
    expect(Object.keys(out).sort()).toEqual(["accountId", "userId"]);
  });

  it("zero accounts → CF_NO_ACCOUNT", async () => {
    stubFetch(async () => accounts());
    const err = await rejection(runHook());
    expect(err).toBeInstanceOf(BrowserOAuthError);
    expect(err.code).toBe("CF_NO_ACCOUNT");
    expect(err.message).toBe(CF_TEXTS.CF_NO_ACCOUNT);
  });

  it("two accounts, no BROWSER_ACCOUNT_ID → CF_MANY_ACCOUNTS", async () => {
    stubFetch(async () => accounts(ACC_A, ACC_B));
    const err = await rejection(runHook());
    expect(err.code).toBe("CF_MANY_ACCOUNTS");
    expect(err.message).toBe(CF_TEXTS.CF_MANY_ACCOUNTS);
  });

  it("the same account listed twice counts as one", async () => {
    stubFetch(async () => accounts(ACC_A, ACC_A));
    await expect(runHook()).resolves.toEqual({ accountId: ACC_A, userId: USER_ID });
  });

  it("two accounts with BROWSER_ACCOUNT_ID in the list → that one", async () => {
    stubFetch(async () => accounts(ACC_A, ACC_B));
    await expect(runHook({ BROWSER_ACCOUNT_ID: ACC_B })).resolves.toEqual({ accountId: ACC_B, userId: USER_ID });
  });

  it("one account with BROWSER_ACCOUNT_ID equal to it → that one", async () => {
    stubFetch(async () => accounts(ACC_A));
    await expect(runHook({ BROWSER_ACCOUNT_ID: ACC_A })).resolves.toEqual({ accountId: ACC_A, userId: USER_ID });
  });

  it("BROWSER_ACCOUNT_ID not in the list → CF_ACCOUNT_NOT_LISTED", async () => {
    stubFetch(async () => accounts(ACC_A));
    const err = await rejection(runHook({ BROWSER_ACCOUNT_ID: ACC_B }));
    expect(err.code).toBe("CF_ACCOUNT_NOT_LISTED");
    expect(err.message).toBe(CF_TEXTS.CF_ACCOUNT_NOT_LISTED);
  });

  it("BROWSER_ACCOUNT_ID set and zero accounts → CF_NO_ACCOUNT", async () => {
    stubFetch(async () => accounts());
    const err = await rejection(runHook({ BROWSER_ACCOUNT_ID: ACC_A }));
    expect(err.code).toBe("CF_NO_ACCOUNT");
  });

  it("an empty BROWSER_ACCOUNT_ID counts as unset", async () => {
    stubFetch(async () => accounts(ACC_A));
    await expect(runHook({ BROWSER_ACCOUNT_ID: "" })).resolves.toEqual({ accountId: ACC_A, userId: USER_ID });
  });

  it.each([
    ["upper-case", ACC_A.toUpperCase()],
    ["too short", ACC_A.slice(1)],
    ["too long", ACC_A + "0"],
    ["padded", ` ${ACC_A}`],
    ["trailing newline", `${ACC_A}\n`],
    ["path characters", "../../../0123456789abcdef01234567"],
    ["non-hex", "g123456789abcdef0123456789abcdef"],
    ["not a string", 12345 as unknown as string],
  ])("a malformed BROWSER_ACCOUNT_ID (%s) → CF_ACCOUNT_ID_INVALID, and no request is sent", async (_label, value) => {
    const fetchFn = stubFetch(async () => accounts(ACC_A));
    const err = await rejection(runHook({ BROWSER_ACCOUNT_ID: value }));
    expect(err.code).toBe("CF_ACCOUNT_ID_INVALID");
    expect(err.message).toBe(CF_TEXTS.CF_ACCOUNT_ID_INVALID);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it.each([
    ["upper-case", ACC_A.toUpperCase()],
    ["short", "abc"],
    ["path traversal", "../0123456789abcdef0123456789abcd"],
    ["number", 123],
    ["null", null],
    ["missing", undefined],
  ])("a malformed account id in the list (%s) → CF_ACCOUNTS_FAILED", async (_label, bad) => {
    stubFetch(async () => accounts(ACC_A, bad));
    const err = await rejection(runHook());
    expect(err.code).toBe("CF_ACCOUNTS_FAILED");
    expect(err.message).toBe(CF_TEXTS.CF_ACCOUNTS_FAILED);
  });

  it("a malformed sole account id → CF_ACCOUNTS_FAILED, not accepted", async () => {
    stubFetch(async () => accounts("not-an-id"));
    const err = await rejection(runHook());
    expect(err.code).toBe("CF_ACCOUNTS_FAILED");
  });

  it("a non-object entry in result → CF_ACCOUNTS_FAILED", async () => {
    stubFetch(async () => json({ success: true, result: [ACC_A] }));
    const err = await rejection(runHook());
    expect(err.code).toBe("CF_ACCOUNTS_FAILED");
  });
});

describe("browserCompleteAuthHook: upstream failures fail closed", () => {
  it.each([
    ["success:false", () => json({ success: false, errors: [{ code: 10000, message: "Authentication error" }], result: null })],
    ["success missing", () => json({ result: [{ id: ACC_A }] })],
    ["success truthy but not true", () => json({ success: "true", result: [{ id: ACC_A }] })],
    ["result not an array", () => json({ success: true, result: { id: ACC_A } })],
    ["result missing", () => json({ success: true })],
    ["body is an array", () => json([{ id: ACC_A }])],
    ["body is null", () => json(null)],
    ["401", () => json({ success: false }, { status: 401 })],
    ["403", () => new Response("forbidden", { status: 403 })],
    ["500", () => new Response("boom", { status: 500 })],
    ["302 redirect", () => new Response(null, { status: 302, headers: { location: "https://evil.example/" } })],
    ["non-JSON", () => new Response("<html>not json</html>", { status: 200 })],
    ["empty body", () => new Response("", { status: 200 })],
  ])("%s → CF_ACCOUNTS_FAILED", async (_label, make) => {
    stubFetch(async () => make());
    const err = await rejection(runHook());
    expect(err).toBeInstanceOf(BrowserOAuthError);
    expect(err.code).toBe("CF_ACCOUNTS_FAILED");
    expect(err.message).toBe(CF_TEXTS.CF_ACCOUNTS_FAILED);
  });

  it("a network error → CF_ACCOUNTS_FAILED, without the underlying error as cause", async () => {
    stubFetch(async () => {
      throw new TypeError("network down: secret-ish detail");
    });
    const err = await rejection(runHook());
    expect(err.code).toBe("CF_ACCOUNTS_FAILED");
    expect(err.message).toBe(CF_TEXTS.CF_ACCOUNTS_FAILED);
    expect((err as Error & { cause?: unknown }).cause).toBeUndefined();
  });

  it("an oversized body → CF_ACCOUNTS_FAILED", async () => {
    const big = JSON.stringify({ success: true, result: [{ id: ACC_A, pad: "x".repeat(2 * 1024 * 1024) }] });
    stubFetch(async () => new Response(big, { status: 200 }));
    const err = await rejection(runHook());
    expect(err.code).toBe("CF_ACCOUNTS_FAILED");
  });

  it("a hung request times out after 10 s → CF_ACCOUNTS_FAILED, and the request is aborted", async () => {
    vi.useFakeTimers();
    let seenSignal: AbortSignal | undefined;
    stubFetch((_input, init) => {
      seenSignal = init?.signal ?? undefined;
      return new Promise<Response>(() => {});
    });
    const p = rejection(runHook());
    await vi.advanceTimersByTimeAsync(9_999);
    expect(seenSignal?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    const err = await p;
    expect(err.code).toBe("CF_ACCOUNTS_FAILED");
    expect(seenSignal?.aborted).toBe(true);
  });

  it("a body that never ends times out after 10 s → CF_ACCOUNTS_FAILED", async () => {
    vi.useFakeTimers();
    stubFetch(async () =>
      new Response(new ReadableStream({ start() {} }), { status: 200 }),
    );
    const p = rejection(runHook());
    await vi.advanceTimersByTimeAsync(10_000);
    const err = await p;
    expect(err.code).toBe("CF_ACCOUNTS_FAILED");
  });

  it("a missing or unusable access token → CF_ACCOUNTS_FAILED, and no request is sent", async () => {
    for (const bad of ["", "has\r\nnewline", "has space", 42 as unknown as string]) {
      const fetchFn = stubFetch(async () => accounts(ACC_A));
      const err = await rejection(runHook({}, bad));
      expect(err.code).toBe("CF_ACCOUNTS_FAILED");
      expect(fetchFn).not.toHaveBeenCalled();
      vi.unstubAllGlobals();
    }
  });
});

describe("browserCompleteAuthHook: the request", () => {
  it("is a GET to the exact URL with the bearer, no redirects followed, and no other credential", async () => {
    const fetchFn = stubFetch(async () => accounts(ACC_A));
    await runHook();
    expect(fetchFn).toHaveBeenCalledTimes(2);
    const [input, init] = fetchFn.mock.calls[0]!;
    expect(String(input)).toBe("https://api.cloudflare.com/client/v4/accounts?per_page=50");
    expect(init?.method ?? "GET").toBe("GET");
    expect(init?.redirect).toBe("manual");
    expect(init?.body).toBeUndefined();
    expect((init as Record<string, unknown> | undefined)?.credentials).toBeUndefined();
    const headers = new Headers(init?.headers);
    expect(headers.get("authorization")).toBe(`Bearer ${TOKEN}`);
    const names = [...headers.keys()].sort();
    expect(names.filter((n) => n !== "accept")).toEqual(["authorization"]);
    for (const n of ["x-auth-key", "x-auth-email", "cookie", "cf-access-token"]) {
      expect(headers.has(n)).toBe(false);
    }
    expect(init?.signal).toBeInstanceOf(AbortSignal);
  });

  it("does not send the refresh token anywhere", async () => {
    const fetchFn = stubFetch(async () => accounts(ACC_A));
    await runHook();
    const serialised = JSON.stringify(fetchFn.mock.calls.map(([i, init]) => [String(i), [...new Headers(init?.headers).entries()]]));
    expect(serialised).not.toContain("dummy-refresh");
  });
});

describe("browserRequestHeaders", () => {
  const props = (accountId: unknown): BrowserProps =>
    ({ userId: "u", accountId, refreshToken: "dummy-refresh" }) as BrowserProps;

  it("maps accountId to x-browser-account-id", () => {
    expect(browserRequestHeaders(props(ACC_A))).toEqual({ "x-browser-account-id": ACC_A });
  });

  it.each([["malformed", "zz"], ["missing", undefined], ["upper-case", ACC_A.toUpperCase()]])(
    "refuses a %s accountId with the fixed CF_PROPS_INVALID text",
    (_label, bad) => {
      let thrown: unknown;
      try {
        browserRequestHeaders(props(bad));
      } catch (err) {
        thrown = err;
      }
      expect(thrown).toBeInstanceOf(BrowserOAuthError);
      expect((thrown as BrowserOAuthError).code).toBe("CF_PROPS_INVALID");
      expect((thrown as Error).message).toBe(CF_TEXTS.CF_PROPS_INVALID);
    },
  );
});

describe("browserAudit", () => {
  it("principal is userId (the Cloudflare user id)", () => {
    expect(browserAudit.principalIdAccessor({ userId: "sub-1", accountId: ACC_A, refreshToken: "r" })).toBe("sub-1");
    expect(browserAudit.principalIdAccessor({ accountId: ACC_A, refreshToken: "r" })).toBeUndefined();
  });

  it("context is { accountId } and never carries the refresh token", () => {
    const ctx = browserAudit.contextAccessor({ userId: "sub-1", accountId: ACC_A, refreshToken: "dummy-refresh" });
    expect(ctx).toEqual({ accountId: ACC_A });
  });

  it("context is undefined when accountId is not a string", () => {
    expect(browserAudit.contextAccessor({ userId: "s", refreshToken: "r" } as unknown as BrowserProps)).toBeUndefined();
  });
});

describe("no logging", () => {
  let spies: ReturnType<typeof vi.spyOn>[] = [];
  beforeEach(() => {
    spies = (["log", "info", "warn", "error", "debug"] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation(() => {}),
    );
  });
  afterEach(() => spies.forEach((s) => s.mockRestore()));

  it("logs nothing on success or on any failure", async () => {
    stubFetch(async () => accounts(ACC_A));
    await runHook();
    stubFetch(async () => new Response("nope", { status: 500 }));
    await rejection(runHook());
    stubFetch(async () => {
      throw new Error("net");
    });
    await rejection(runHook());
    for (const s of spies) expect(s).not.toHaveBeenCalled();
  });
});

// ---- Fix round 1 (reports/F-adj-f.md) ----

const ONE_ACCOUNT = { success: true, result: [{ id: ACC_A }] };

describe("fix 1: the account list must answer exactly 200", () => {
  it.each([
    ["206", () => json(ONE_ACCOUNT, { status: 206 })],
    ["299", () => json(ONE_ACCOUNT, { status: 299 })],
    ["302 with location", () => json(ONE_ACCOUNT, { status: 302, headers: { location: "https://evil.example/" } })],
    ["401", () => json(ONE_ACCOUNT, { status: 401 })],
    ["403", () => json(ONE_ACCOUNT, { status: 403 })],
    ["500", () => json(ONE_ACCOUNT, { status: 500 })],
  ])("%s with a well-formed body → CF_ACCOUNTS_FAILED", async (_label, make) => {
    stubFetch(async () => make());
    const err = await rejection(runHook());
    expect(err.code).toBe("CF_ACCOUNTS_FAILED");
    expect(err.message).toBe(CF_TEXTS.CF_ACCOUNTS_FAILED);
  });
});

describe("fix 2: an unpinned choice is refused when page 1 is not the whole list", () => {
  const withInfo = (result: unknown[], result_info: unknown) => json({ success: true, result, result_info });

  it("total_count above the rows → CF_MANY_ACCOUNTS", async () => {
    stubFetch(async () =>
      withInfo([{ id: ACC_A }], { page: 1, per_page: 50, count: 1, total_count: 3, total_pages: 1 }));
    expect((await rejection(runHook())).code).toBe("CF_MANY_ACCOUNTS");
  });

  it("total_pages above 1 → CF_MANY_ACCOUNTS", async () => {
    stubFetch(async () => withInfo([{ id: ACC_A }], { total_pages: 2 }));
    expect((await rejection(runHook())).code).toBe("CF_MANY_ACCOUNTS");
  });

  it("duplicate rows matching total_count are not more rows", async () => {
    stubFetch(async () => withInfo([{ id: ACC_A }, { id: ACC_A }], { total_count: 2, total_pages: 1 }));
    await expect(runHook()).resolves.toEqual({ accountId: ACC_A, userId: USER_ID });
  });

  it.each([
    ["absent", undefined],
    ["null", null],
    ["string/null fields", { total_count: "3", total_pages: null }],
  ])("result_info %s with one account → that account", async (_label, info) => {
    stubFetch(async () =>
      json(info === undefined ? { success: true, result: [{ id: ACC_A }] } : { success: true, result: [{ id: ACC_A }], result_info: info }));
    await expect(runHook()).resolves.toEqual({ accountId: ACC_A, userId: USER_ID });
  });

  it("pinned and listed on page 1 of several → that account", async () => {
    stubFetch(async () => withInfo([{ id: ACC_A }, { id: ACC_B }], { total_pages: 2 }));
    await expect(runHook({ BROWSER_ACCOUNT_ID: ACC_A })).resolves.toEqual({ accountId: ACC_A, userId: USER_ID });
  });

  it("pinned but not on page 1 → CF_ACCOUNT_NOT_LISTED (fail closed)", async () => {
    const ACC_C = "c".repeat(32);
    stubFetch(async () => withInfo([{ id: ACC_A }], { total_pages: 2 }));
    expect((await rejection(runHook({ BROWSER_ACCOUNT_ID: ACC_C }))).code).toBe("CF_ACCOUNT_NOT_LISTED");
  });
});

describe("fix 3: contextAccessor returns only a well-formed id", () => {
  it.each([["upper case", "A".repeat(32)], ["newline", `${ACC_A}\n`], ["json break", `${ACC_A}","x":"y`], ["empty", ""]])(
    "%s → undefined",
    (_label, accountId) => {
      expect(browserAudit.contextAccessor({ userId: "s", accountId, refreshToken: "r" })).toBeUndefined();
    },
  );
  it("valid id → { accountId }", () => {
    expect(browserAudit.contextAccessor({ userId: "s", accountId: ACC_A, refreshToken: "r" })).toEqual({ accountId: ACC_A });
  });
});

describe("fix 4: isBearerToken", () => {
  it.each([["ory-style", "ory_at_abc.DEF-1~+/=="], ["4096 chars", "a".repeat(4096)]])("accepts %s", (_l, v) => {
    expect(isBearerToken(v)).toBe(true);
  });
  it.each([
    ["4097 chars", "a".repeat(4097)],
    ["empty", ""],
    ["space", "a b"],
    ["tab", "a\tb"],
    ["NUL", "a\0b"],
    ["non-ASCII", "aé"],
    ["leading =", "=abc"],
    ["scheme prefix", "Bearer x"],
    ["CRLF", "a\r\nb"],
    ["undefined", undefined],
    ["number", 123],
  ])("rejects %s", (_l, v) => {
    expect(isBearerToken(v)).toBe(false);
  });
  it("the hook refuses a 4097-character token without fetching", async () => {
    const fetchFn = stubFetch(async () => accounts(ACC_A));
    const err = await rejection(runHook({}, "a".repeat(4097)));
    expect(err.code).toBe("CF_ACCOUNTS_FAILED");
    expect(fetchFn).not.toHaveBeenCalled();
  });
});

describe("fix 5: strict UTF-8", () => {
  it("a body with an invalid UTF-8 byte → CF_ACCOUNTS_FAILED", async () => {
    const enc = new TextEncoder();
    const head = enc.encode(`{"success":true,"result":[{"id":"${ACC_A}","name":"`);
    const tail = enc.encode(`"}]}`);
    const bytes = new Uint8Array(head.length + 1 + tail.length);
    bytes.set(head, 0);
    bytes[head.length] = 0xff;
    bytes.set(tail, head.length + 1);
    stubFetch(async () => new Response(bytes, { status: 200 }));
    expect((await rejection(runHook())).code).toBe("CF_ACCOUNTS_FAILED");
  });
});

describe("fix 7: the timeout timer is cleared on success", () => {
  it("leaves no pending timer", async () => {
    vi.useFakeTimers();
    stubFetch(async () => accounts(ACC_A));
    await expect(runHook()).resolves.toEqual({ accountId: ACC_A, userId: USER_ID });
    expect(vi.getTimerCount()).toBe(0);
  });
});

// ---- 2026-12-09: the principal is the Cloudflare user id (GET /client/v4/user) ----
// Cloudflare's self-managed OAuth clients may not request `openid` (live:
// "The OAuth 2.0 Client is not allowed to request scope 'openid'"), so there is
// no userinfo `sub`. The hook reads the user id with the same bearer.

describe("the user lookup", () => {
  it("pins the user URL", () => {
    expect(CLOUDFLARE_USER_URL).toBe("https://api.cloudflare.com/client/v4/user");
  });

  it("asks for no openid scope and sets no userinfo URL", () => {
    expect(browserOAuth.scopes).not.toContain("openid");
    expect(browserOAuth.userInfoUrl).toBeUndefined();
  });

  it("is a GET to the exact URL with the bearer, no redirects followed, after the account list", async () => {
    const fetchFn = stubFetch(async () => accounts(ACC_A));
    await runHook();
    const [input, init] = fetchFn.mock.calls[1]!;
    expect(String(input)).toBe(CLOUDFLARE_USER_URL);
    expect(init?.method ?? "GET").toBe("GET");
    expect(init?.redirect).toBe("manual");
    expect(init?.body).toBeUndefined();
    const headers = new Headers(init?.headers);
    expect(headers.get("authorization")).toBe(`Bearer ${TOKEN}`);
    expect([...headers.keys()].filter((n) => n !== "accept")).toEqual(["authorization"]);
    expect(init?.signal).toBeInstanceOf(AbortSignal);
  });

  it("is not sent when the account choice fails", async () => {
    const userFn = vi.fn(async () => user());
    stubFetch(async () => accounts(), userFn);
    expect((await rejection(runHook())).code).toBe("CF_NO_ACCOUNT");
    expect(userFn).not.toHaveBeenCalled();
  });

  it.each([
    ["success:false", () => json({ success: false, result: { id: USER_ID } })],
    ["result missing", () => json({ success: true })],
    ["result an array", () => json({ success: true, result: [{ id: USER_ID }] })],
    ["id missing", () => json({ success: true, result: { email: "x@example.test" } })],
    ["id not a string", () => user(42)],
    ["id empty", () => user("")],
    ["id not 32 lower-case hex", () => user("USER-1")],
    ["id upper-case hex", () => user(USER_ID.toUpperCase())],
    ["401", () => json({ success: true, result: { id: USER_ID } }, { status: 401 })],
    ["302 redirect", () => new Response(null, { status: 302, headers: { location: "https://evil.example/" } })],
    ["non-JSON", () => new Response("<html>", { status: 200 })],
  ])("%s → CF_USER_FAILED", async (_label, make) => {
    stubFetch(async () => accounts(ACC_A), async () => make());
    const err = await rejection(runHook());
    expect(err).toBeInstanceOf(BrowserOAuthError);
    expect(err.code).toBe("CF_USER_FAILED");
    expect(err.message).toBe(CF_TEXTS.CF_USER_FAILED);
  });

  it("a network error → CF_USER_FAILED, without a cause", async () => {
    stubFetch(async () => accounts(ACC_A), async () => {
      throw new TypeError("network down: detail");
    });
    const err = await rejection(runHook());
    expect(err.code).toBe("CF_USER_FAILED");
    expect((err as Error & { cause?: unknown }).cause).toBeUndefined();
  });

  it("a hung user request times out after 10 s → CF_USER_FAILED, and is aborted", async () => {
    vi.useFakeTimers();
    let seen: AbortSignal | undefined;
    stubFetch(async () => accounts(ACC_A), (_i, init) => {
      seen = init?.signal ?? undefined;
      return new Promise<Response>(() => {});
    });
    const p = rejection(runHook());
    await vi.advanceTimersByTimeAsync(10_000);
    const err = await p;
    expect(err.code).toBe("CF_USER_FAILED");
    expect(seen?.aborted).toBe(true);
  });

  it("a userinfo sub passed in is ignored: the user id comes from the lookup", async () => {
    stubFetch(async () => accounts(ACC_A));
    const out = await browserCompleteAuthHook({
      tokens: { access_token: TOKEN, refresh_token: "dummy-refresh", expires_in: 3600 },
      userInfo: { sub: "someone-else" },
      env: {},
    });
    expect(out.userId).toBe(USER_ID);
  });
});
