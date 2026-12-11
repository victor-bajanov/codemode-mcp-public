// Behaviour 9: sessionRef and clientLabel.

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { LIMITS } from "@papers-please/contract";
import { cleanDialogText } from "../../elicit";
import { clientLabelOf, sessionRefOf, SESSION_REF_DOMAIN } from "../caller";

const fixture = JSON.parse(
  readFileSync(fileURLToPath(new URL("./fixtures/digest-vectors.json", import.meta.url)), "utf8"),
) as { sessionRef: Array<{ sessionId: string; sessionRef: string }> };

describe("sessionRefOf", () => {
  it("uses the contract's domain string", () => {
    expect(SESSION_REF_DOMAIN).toBe("papers-please-approval-session");
  });
  for (const v of fixture.sessionRef) {
    it(`matches the pinned vector for ${JSON.stringify(v.sessionId)}`, async () => {
      expect(await sessionRefOf(v.sessionId)).toBe(v.sessionRef);
    });
  }
  it("is 16 lower-case hex and differs per session", async () => {
    const a = await sessionRefOf("a");
    expect(a).toMatch(new RegExp(`^[0-9a-f]{${LIMITS.sessionRefHex}}$`));
    expect(await sessionRefOf("b")).not.toBe(a);
  });
  it("never contains the raw session id", async () => {
    expect(await sessionRefOf("0123456789abcdef")).not.toContain("0123456789abcdef");
  });
});

describe("clientLabelOf", () => {
  it("cleans and keeps an ordinary name", () => {
    expect(clientLabelOf("claude-ai")).toBe("claude-ai");
    expect(clientLabelOf("Claude‮\nCode")).toBe("Claude Code");
  });
  it("is absent for a missing, non-string or blank name", () => {
    expect(clientLabelOf(undefined)).toBeUndefined();
    expect(clientLabelOf(42)).toBeUndefined();
    expect(clientLabelOf({ name: "x" })).toBeUndefined();
    expect(clientLabelOf("  ​ ")).toBeUndefined();
  });
  it("is at most 64 UTF-16 units, clean, without lone surrogates", () => {
    const l = clientLabelOf("😀".repeat(100) + "\ud800")!;
    expect(l.length).toBeLessThanOrEqual(LIMITS.clientLabel);
    expect(/\p{Cs}/u.test(l)).toBe(false);
    expect(cleanDialogText(l)).toBe(l);
  });
});

describe("sessionRefOf refuses a missing session id (F6)", () => {
  it.each([[""], [undefined], [null], [42]])("%j throws", async (id) => {
    await expect(sessionRefOf(id as never)).rejects.toThrow();
  });
});
