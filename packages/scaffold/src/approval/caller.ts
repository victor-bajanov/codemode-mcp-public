/**
 * The `Caller` fields the scaffold derives (plan Behaviour 9, contract
 * `Caller`): `sessionRef` and `clientLabel`. `principal` is
 * `principalOf(provider, props)` (src/principal.ts), bound in `init()`.
 */
import { LIMITS } from "@papers-please/contract";
import { sha256Hex } from "./digest";
import { cleanText, cutUtf16 } from "./display";

export const SESSION_REF_DOMAIN = "papers-please-approval-session";

/** First 8 bytes, lower-case hex, of SHA-256(UTF-8 "papers-please-approval-session"
 *  ‖ UTF-8 MCP session id), plain concatenation. The raw session id never
 *  leaves the provider. Throws on a missing (non-string or empty) id. */
export async function sessionRefOf(sessionId: string): Promise<string> {
  // No session id yet must not collapse every such session onto one ref:
  // the caller is then null and the gate denies (no-principal).
  if (typeof sessionId !== "string" || sessionId === "") throw new Error("sessionRef: no session id");
  const hex = await sha256Hex(new TextEncoder().encode(SESSION_REF_DOMAIN + sessionId));
  return hex.slice(0, LIMITS.sessionRefHex);
}

/** The MCP client name as registered (`server.getClientVersion()?.name`),
 *  cleaned, trimmed and cut to `LIMITS.clientLabel` UTF-16 units; absent
 *  when missing, not a string, or blank. Shown as a quoted claim. */
export function clientLabelOf(name: unknown): string | undefined {
  if (typeof name !== "string") return undefined;
  const label = cutUtf16(cleanText(name).trim(), LIMITS.clientLabel);
  return label === "" ? undefined : label;
}
