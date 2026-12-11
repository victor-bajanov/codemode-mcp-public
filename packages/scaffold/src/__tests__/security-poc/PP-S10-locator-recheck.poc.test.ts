// PP-S10 — The locators returned with a value are re-checked
// (browser provider plan §2.2 Suite S, Card C helpers; Card G drops the value
// in the flow; integration design §5.1, §9.2 S10).
//
// Attacker: a race or a confused vault entry. Between `listEntries` (a hint)
//   and `release` (the decision), the owner edits the entry's locators, or
//   the vault answers with locators for another site, or with a broad
//   `subdomains` locator, or with a look-alike host. A consumer that trusted
//   the list, or matched loosely, would inject the credential into a host the
//   entry no longer names.
// Precondition: the vault client's `release` result and the helpers
//   `locatorsCoverExact`, `selectEntry`, `normaliseTargetHost`.
// Payloads: returned locators that are empty, for another host, `subdomains`
//   of the host's parent, `subdomains` of the host itself, a suffix
//   look-alike (`app.example.com.evil.test`), a prefix look-alike
//   (`evil-app.example.com`), path, port, userinfo and scheme smuggling, and
//   malformed objects.
// Control: only an `exact` locator equal to the normalised granted host
//   covers it; the client re-checks the locators returned with the value
//   (never the listed ones) and refuses with `ENTRY_CHANGED`, returning no
//   value, when they do not cover the host; the flow re-checks again.
//
// Pre-fix reasoning: a re-check with the contract's `locatorMatches` accepts
// the `subdomains` rows (D15 says only exact counts). A check written
// `host.endsWith(locator)` accepts `evil-app.example.com`; one on the raw
// string accepts `app.example.com/x` or `APP.example.com.` variants
// inconsistently. A client that returned the listed entry's locators instead
// of the released ones would hide the change.
//
// Dummy values only. No network.
import { describe, it, expect } from "vitest";
import { locatorsCoverExact, selectEntry, normaliseTargetHost } from "../../secrets/select";
import { vaultClient } from "../../secrets/vault-client";
import { SecretUnavailable } from "../../secrets/errors";
import { createStubConsumerApi } from "../../secrets/testing/stub-consumer-api";

const HOST = "app.example.com";

describe("PP-S10: locator re-check", () => {
  it("REFUTED: a value whose returned locators no longer cover the granted host is dropped, not used", async () => {
    const notCovering: unknown[] = [
      [],
      [{ host: "other.example.com", match: "exact" }],
      [{ host: "example.com", match: "subdomains" }],
      [{ host: HOST, match: "subdomains" }],
      [{ host: "app.example.com.evil.test", match: "exact" }],
      [{ host: "evil-app.example.com", match: "exact" }],
      [{ host: "app.example.com/x", match: "exact" }],
      [{ host: "app.example.com:443", match: "exact" }],
      [{ host: "user@app.example.com", match: "exact" }],
      [{ host: "https://app.example.com", match: "exact" }],
      [{ host: HOST, match: "EXACT" }],
      [{ host: HOST }],
      [null],
      "app.example.com",
    ];
    for (const locators of notCovering) expect(locatorsCoverExact(locators as never, HOST)).toBe(false);
    expect(locatorsCoverExact([{ host: "APP.Example.com.", match: "exact" }], HOST)).toBe(true);

    // The client checks what came with the value, not the listed locators,
    // and refuses (no value returned) when it does not cover the host.
    const vault = createStubConsumerApi({
      entries: [{ ref: "e1", label: "L", locators: [{ host: HOST, match: "exact" }] }],
      secrets: { e1: { fields: [{ name: "sid", value: "s10-dummy-value-0010" }], locators: [{ host: "example.com", match: "subdomains" }] } },
    }).allowGrant("g1");
    const c = vaultClient({ VAULT: vault, APPROVALS: {} }, { caller: { principal: "p", sessionRef: "0123456789abcdef" } })!;
    const e = await c.release({ grantId: "g1", capability: "x:y", target: { kind: "host", value: HOST }, ref: "e1" }).then(
      () => undefined,
      (x: unknown) => x,
    );
    expect(e).toBeInstanceOf(SecretUnavailable);
    expect((e as SecretUnavailable).code).toBe("entry-changed");
    expect(String((e as Error).stack)).not.toContain("s10-dummy-value-0010");
  });

  it("REFUTED: a subdomains locator or a second matching entry selects an entry", () => {
    const exact = { ref: "a", label: "a", locators: [{ host: HOST, match: "exact" as const }] };
    expect(selectEntry([{ ref: "s", label: "s", locators: [{ host: "example.com", match: "subdomains" }] }], HOST)).toBeUndefined();
    expect(selectEntry([exact, { ...exact, ref: "b" }], HOST)).toBeUndefined();
    expect(selectEntry([exact], HOST)).toBe(exact);
    for (const h of ["app.example.com.evil.test", "evil.test/app.example.com", "app.example.com@evil.test", "app.example.com:8443"]) {
      expect(selectEntry([exact], h)).toBeUndefined();
      expect(normaliseTargetHost(h) === HOST).toBe(false);
    }
  });
});
