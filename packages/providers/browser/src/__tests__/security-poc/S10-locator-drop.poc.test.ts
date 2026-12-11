// S10 (browser) — A released value whose locators no longer name the host
// exactly is dropped, never held or injected (browser provider plan §2.2
// Suite S, §2.7 step 3, Card G; integration design §5.1 D15, §9.2 S10).
//
// Attacker: whoever can edit the vault entry between the lookup and the
//   release (or a vault answer that drifts): the entry's locators are moved
//   to another host, or widened to a `subdomains` locator, so a value meant
//   for one host would be injected for another.
// Precondition: an approved release for `app.example.com`. The vault client
//   is bypassed (a fake `VaultClient` answers directly) so this tests the
//   browser provider's own re-check, not the client's (PP-S10 covers that).
// Payloads: released locators naming another host, a `subdomains` locator
//   for the parent, an empty list, and an `exact` locator for a look-alike.
// Control: `locatorsCoverExact(result.locators, host)` after the release;
//   failing it answers ENTRY_CHANGED, holds nothing, and clears the fields.
//
// Pre-fix reasoning: a flow that trusted the release answer would hold the
//   value, and the next paused request to the host would carry it.
//
// Dummy values only. No network.
import { describe, expect, it } from "vitest";
import { SECRET_TEXTS, SecretHolder, type Locator, type VaultClient, type VaultReleased } from "@local/scaffold/secrets";
import { FakeCdpChannel } from "../../cdp/channel";
import { withTargets } from "../fake-targets";
import { createCredentialService } from "../../credentials/flow";
import { createInjector } from "../../injector";

const HOST = "app.example.com";
const VALUE = "s10-dummy-header-value-0010";

describe("S10 (browser)", () => {
  it.each<[string, Locator[]]>([
    ["another host", [{ host: "other.example.com", match: "exact" }]],
    ["a subdomains locator for the parent", [{ host: "example.com", match: "subdomains" }]],
    ["no locators", []],
    ["a look-alike host", [{ host: "app.example.com.evil.test", match: "exact" }]],
  ])("REFUTED: a value released with locators for %s is held or injected", async (_n, locators) => {
    const answer: VaultReleased = { fields: [{ name: "X-Api-Key", value: VALUE, kind: "header" }], locators, leaseSeconds: 15 };
    const vault: VaultClient = { listEntries: async () => [], release: async () => answer };
    const channel = new FakeCdpChannel();
    // Card D: the release closes blank pages and opens a fresh one; a stateful target model.
    withTargets(channel, [{ targetId: "FRESH", type: "page", url: "about:blank" }]);
    const holder = new SecretHolder({
      now: () => 1_800_000_000_000,
      checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
      onPurge: () => {},
      setTimer: () => ({}),
      clearTimer: () => {},
    });
    const svc = createCredentialService({ vault, holder, channel: async () => channel, now: () => 1_800_000_000_000, audit: () => {} });
    const res = await svc.release(HOST, { ref: "entry-1" }, { operationId: "credentials.release", lookup: false, grantId: "grant-1" });
    const text = await res.text();
    expect(res.status).toBe(409);
    expect(JSON.parse(text)).toEqual({ error: { code: "ENTRY_CHANGED", message: SECRET_TEXTS.ENTRY_CHANGED } });
    expect(text).not.toContain(VALUE);
    expect(holder.live()).toEqual([]);
    expect(answer.fields).toEqual([]);

    const injector = createInjector({ holder, channel });
    await injector.onRequestPaused({
      method: "Fetch.requestPaused",
      params: { requestId: "r", request: { url: `https://${HOST}/`, method: "GET", headers: {} }, resourceType: "Document" },
    });
    expect(JSON.stringify(channel.sends)).not.toContain(VALUE);
  });
});
