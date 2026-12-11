// Cloudflare OAuth upstream for the browser provider (plan §2.9, Card F).
//
// The scaffold's OAuth handler does the authorization-code flow (state, PKCE
// S256, client_secret_post, refresh-token requirement). This module supplies
// only the provider-specific pieces:
//
// - `browserOAuth`: the pinned endpoints, scopes and secret names;
// - `browserCompleteAuthHook`: picks the Cloudflare account the browser runs
//   in, from GET /accounts with the fresh access token, then reads the
//   principal, the Cloudflare user id, from GET /user. Self-managed OAuth
//   clients may not request `openid` (live, 2026-12-09), so there is no
//   userinfo `sub`;
// - `browserRequestHeaders` and `browserAudit`: props accessors.
//
// Token handling: the access token is used only as the bearer of the
// account-list and user requests. Nothing here logs; every throw is a `BrowserOAuthError`
// whose message is a fixed text from `CF_TEXTS` and which carries no `cause`,
// so no upstream body, status text, network error text or token reaches the
// /callback 502 body or a log line from this module. The account id is not
// secret: `browserAudit.contextAccessor` writes it to audit lines (plan §2.9).
// Any unexpected condition fails closed with CF_ACCOUNTS_FAILED.
//
// Account choice is an operator decision (flag F5): one reachable account is
// used automatically; with several, the operator sets BROWSER_ACCOUNT_ID.
// There is no interactive picker. Revoke is not called (no scaffold provider
// revokes; tracked in docs/todo.md).

import type { ApiProvider, CompleteAuthHookArgs, TokenRotation } from "@local/scaffold";

export interface BrowserProps extends Record<string, unknown> {
  userId?: string;
  accountId: string;
  refreshToken: string;
  email?: string;
  name?: string;
}

/** The env vars this module reads. `BROWSER_ACCOUNT_ID` is set by the operator
 *  (`--var`) only when the sign-in reaches several accounts; it is never
 *  committed (account ids are a leak-guard pattern). */
export interface BrowserEnv {
  BROWSER_ACCOUNT_ID?: string;
}

/** A Cloudflare account id: 32 lower-case hex characters. */
export const ACCOUNT_ID_PATTERN = /^[0-9a-f]{32}$/;

export const CLOUDFLARE_ACCOUNTS_URL = "https://api.cloudflare.com/client/v4/accounts?per_page=50";
export const CLOUDFLARE_USER_URL = "https://api.cloudflare.com/client/v4/user";

/** A Cloudflare user id, the principal: 32 lower-case hex characters. */
const USER_ID_PATTERN = /^[0-9a-f]{32}$/;

/** Fixed texts for this module (plan §2.13: CF_NO_ACCOUNT, CF_MANY_ACCOUNTS,
 *  CF_ACCOUNTS_FAILED; the last three keys are this card's additions for the
 *  BROWSER_ACCOUNT_ID refusals and invalid props). */
export const CF_TEXTS = {
  CF_NO_ACCOUNT:
    "Your Cloudflare sign-in reaches no account; sign in as a member of the account that runs Browser Run",
  CF_MANY_ACCOUNTS:
    "Your Cloudflare sign-in reaches several accounts; the operator must set BROWSER_ACCOUNT_ID on this deployment",
  CF_ACCOUNTS_FAILED: "Could not list your Cloudflare accounts; try signing in again",
  CF_ACCOUNT_ID_INVALID:
    "BROWSER_ACCOUNT_ID on this deployment is not a valid Cloudflare account id (32 lower-case hex characters)",
  CF_ACCOUNT_NOT_LISTED:
    "Your Cloudflare sign-in does not reach the account set in BROWSER_ACCOUNT_ID on this deployment",
  CF_PROPS_INVALID: "This connection has no valid Cloudflare account; sign in again",
  CF_USER_FAILED: "Could not read your Cloudflare user id; try signing in again",
} as const;

export type CfTextKey = keyof typeof CF_TEXTS;

/** The only error this module throws. Message is always `CF_TEXTS[code]`; it
 *  never has a `cause`. */
export class BrowserOAuthError extends Error {
  readonly code: CfTextKey;
  constructor(code: CfTextKey) {
    super(CF_TEXTS[code]);
    this.name = "BrowserOAuthError";
    this.code = code;
  }
}

export const browserOAuth: ApiProvider<BrowserProps>["oauth"] = {
  authorizeUrl: "https://dash.cloudflare.com/oauth2/auth",
  tokenUrl: "https://dash.cloudflare.com/oauth2/token",
  // offline_access: the scaffold requires a refresh token (a server scope, not
  // on the client's list). account-settings.read: account discovery
  // (GET /accounts). user-details.read: the principal (GET /user). No openid:
  // Cloudflare refuses it for self-managed clients (live, 2026-12-09).
  scopes: ["offline_access", "browser-rendering.write", "account-settings.read", "user-details.read"],
  // Not CLOUDFLARE_*: Wrangler reads those from the environment.
  clientIdSecretName: "CF_OAUTH_CLIENT_ID",
  clientSecretSecretName: "CF_OAUTH_CLIENT_SECRET",
  pkce: "s256",
};

/** Cloudflare's token server is expected to rotate refresh tokens (to be
 *  verified live, runbook R3). */
export const browserTokenRotation: TokenRotation = "rotating";

const ACCOUNTS_TIMEOUT_MS = 10_000;
const MAX_BODY_BYTES = 1024 * 1024;
/** RFC 6750 b64token: the only shape a bearer may take on the wire. */
const BEARER_TOKEN = /^[A-Za-z0-9\-._~+/]+=*$/;
const MAX_BEARER_LENGTH = 4096;

/** True for a string that may be sent as `Authorization: Bearer <v>`. */
export function isBearerToken(v: unknown): v is string {
  return typeof v === "string" && v.length <= MAX_BEARER_LENGTH && BEARER_TOKEN.test(v);
}

export const browserCompleteAuthHook: NonNullable<ApiProvider<BrowserProps>["completeAuthHook"]> =
  async ({ tokens, env }: CompleteAuthHookArgs<unknown>): Promise<Partial<BrowserProps>> => {
    // Validate the operator's choice before any token leaves the Worker.
    const configured = readConfiguredAccount(env);

    const accessToken: unknown = tokens?.access_token;
    if (!isBearerToken(accessToken)) {
      throw new BrowserOAuthError("CF_ACCOUNTS_FAILED");
    }

    const { ids, more } = await listAccountIds(accessToken);

    if (ids.length === 0) throw new BrowserOAuthError("CF_NO_ACCOUNT");
    let accountId: string;
    if (configured !== undefined) {
      if (!ids.includes(configured)) throw new BrowserOAuthError("CF_ACCOUNT_NOT_LISTED");
      accountId = configured;
    } else {
      // Only page 1 is read: if it is not the whole list, the sign-in reaches
      // more accounts than we can see, so an automatic choice is refused.
      if (ids.length > 1 || more) throw new BrowserOAuthError("CF_MANY_ACCOUNTS");
      accountId = ids[0]!;
    }
    // The principal. Any userinfo passed in is ignored; the scaffold keeps a
    // hook's userId when the upstream gave no `sub` (no userInfoUrl here).
    const userId = await readUserId(accessToken);
    return { accountId, userId };
  };

function readConfiguredAccount(env: unknown): string | undefined {
  const raw: unknown = typeof env === "object" && env !== null
    ? (env as Record<string, unknown>).BROWSER_ACCOUNT_ID
    : undefined;
  if (raw === undefined || raw === "") return undefined;
  if (typeof raw !== "string" || !ACCOUNT_ID_PATTERN.test(raw)) {
    throw new BrowserOAuthError("CF_ACCOUNT_ID_INVALID");
  }
  return raw;
}

/** GET /accounts with the bearer under a 10 s budget covering the request and
 *  the body. Returns the distinct account ids; throws CF_ACCOUNTS_FAILED on
 *  anything other than a well-formed success answer. */
async function listAccountIds(accessToken: string): Promise<AccountList> {
  return parseAccountIds(await getJson(CLOUDFLARE_ACCOUNTS_URL, accessToken, "CF_ACCOUNTS_FAILED"));
}

/** GET /user with the bearer under the same budget: the user id, 32 lower-case
 *  hex. Throws CF_USER_FAILED on anything other than a well-formed answer. */
async function readUserId(accessToken: string): Promise<string> {
  const body = await getJson(CLOUDFLARE_USER_URL, accessToken, "CF_USER_FAILED");
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new BrowserOAuthError("CF_USER_FAILED");
  }
  const { success, result } = body as { success?: unknown; result?: unknown };
  if (success !== true || typeof result !== "object" || result === null || Array.isArray(result)) {
    throw new BrowserOAuthError("CF_USER_FAILED");
  }
  const id: unknown = (result as { id?: unknown }).id;
  if (typeof id !== "string" || !USER_ID_PATTERN.test(id)) {
    throw new BrowserOAuthError("CF_USER_FAILED");
  }
  return id;
}

/** GET `url` with the bearer under a 10 s budget covering the request and the
 *  body; the parsed JSON. Any failure throws `code`, with no cause. */
async function getJson(url: string, accessToken: string, code: CfTextKey): Promise<unknown> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new BrowserOAuthError(code));
    }, ACCOUNTS_TIMEOUT_MS);
  });

  try {
    return await Promise.race([fetchJson(url, accessToken, controller.signal), timeout]);
  } catch {
    // Network errors, aborts, oversize or non-JSON bodies: never forward
    // their text, and attach no cause.
    throw new BrowserOAuthError(code);
  } finally {
    clearTimeout(timer);
    // Release a still-pending request or body read.
    controller.abort();
  }
}

async function fetchJson(url: string, accessToken: string, signal: AbortSignal): Promise<unknown> {
  const res = await fetch(url, {
    method: "GET",
    headers: { Authorization: `Bearer ${accessToken}`, Accept: "application/json" },
    // A followed redirect would replay the bearer to wherever it points.
    redirect: "manual",
    signal,
  });
  if (res.status !== 200) {
    void res.body?.cancel().catch(() => {});
    throw new Error("status");
  }
  const text = await readCapped(res, MAX_BODY_BYTES);
  return JSON.parse(text) as unknown;
}

async function readCapped(res: Response, cap: number): Promise<string> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > cap) {
      void reader.cancel().catch(() => {});
      throw new Error("too large");
    }
    chunks.push(value);
  }
  const all = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    all.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(all);
}

/** Distinct account ids on page 1, and whether `result_info` says the list
 *  has more rows than page 1 holds. */
interface AccountList {
  ids: string[];
  more: boolean;
}

function parseAccountIds(body: unknown): AccountList {
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new BrowserOAuthError("CF_ACCOUNTS_FAILED");
  }
  const { success, result } = body as { success?: unknown; result?: unknown };
  if (success !== true || !Array.isArray(result)) {
    throw new BrowserOAuthError("CF_ACCOUNTS_FAILED");
  }
  const ids = new Set<string>();
  for (const entry of result) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw new BrowserOAuthError("CF_ACCOUNTS_FAILED");
    }
    const id: unknown = (entry as { id?: unknown }).id;
    if (typeof id !== "string" || !ACCOUNT_ID_PATTERN.test(id)) {
      throw new BrowserOAuthError("CF_ACCOUNTS_FAILED");
    }
    ids.add(id);
  }
  let more = false;
  const info: unknown = (body as { result_info?: unknown }).result_info;
  if (typeof info === "object" && info !== null && !Array.isArray(info)) {
    const { total_pages, total_count } = info as { total_pages?: unknown; total_count?: unknown };
    more =
      (typeof total_pages === "number" && total_pages > 1) ||
      (typeof total_count === "number" && total_count > result.length);
  }
  return { ids: [...ids], more };
}

/** The account header the transport reads (plan §2.4). Refuses props whose
 *  accountId is not a well-formed id, so a bad value never reaches a URL. */
export const browserRequestHeaders = (props: BrowserProps): Record<string, string> => {
  const accountId: unknown = props?.accountId;
  if (typeof accountId !== "string" || !ACCOUNT_ID_PATTERN.test(accountId)) {
    throw new BrowserOAuthError("CF_PROPS_INVALID");
  }
  return { "x-browser-account-id": accountId };
};

export const browserAudit = {
  principalIdAccessor: (props: BrowserProps): string | undefined =>
    typeof props.userId === "string" ? props.userId : undefined,
  contextAccessor: (props: BrowserProps): Record<string, string> | undefined =>
    typeof props.accountId === "string" && ACCOUNT_ID_PATTERN.test(props.accountId)
      ? { accountId: props.accountId }
      : undefined,
} satisfies NonNullable<ApiProvider<BrowserProps>["audit"]>;
