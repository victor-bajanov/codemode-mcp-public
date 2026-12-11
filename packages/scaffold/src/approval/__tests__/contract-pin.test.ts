// Pin for the vendored Papers Please contract.
//
// `@papers-please/contract` resolves to vendor/victor-bajanov-contract-0.5.0.tgz
// (see vendor/README.md). The contract is frozen: if the tarball is swapped or
// the constants the gate and the secrets package rely on move, this fails
// until vendor/README.md and this pin are updated together.

import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import * as contract from "@papers-please/contract";
import { APPROVAL_CONTRACT, LIMITS } from "@papers-please/contract";

const TARBALL = fileURLToPath(
  new URL(
    "../../../../../vendor/victor-bajanov-contract-0.5.0.tgz",
    import.meta.url,
  ),
);
const TARBALL_SHA256 =
  "a71253417d1238faaeb1972c2aec706d411b61e6c31371661f1a5c283b325021";

describe("vendored @papers-please/contract pin", () => {
  it("is contract version 1", () => {
    expect(APPROVAL_CONTRACT).toBe(1);
  });

  it("keeps the limits the gate relies on", () => {
    expect(LIMITS.action).toBe(160);
    expect(LIMITS.sessionRefHex).toBe(16);
  });

  it("is vault contract version 2 with the release feature", () => {
    // Read through the namespace so this fails as an assertion (not a
    // type or import error) while an older tarball is still linked.
    const c = contract as Record<string, unknown>;
    expect(c.VAULT_CONTRACT).toBe(2);
    expect(c.RELEASE_FEATURE).toBe("release");
  });

  it("the scaffold depends on the pinned tarball", () => {
    const pkg = JSON.parse(
      readFileSync(
        fileURLToPath(new URL("../../../package.json", import.meta.url)),
        "utf8",
      ),
    ) as { dependencies: Record<string, string> };
    expect(pkg.dependencies["@papers-please/contract"]).toBe(
      "file:../../vendor/victor-bajanov-contract-0.5.0.tgz",
    );
  });

  it("vendored tarball matches the pinned sha256", () => {
    const digest = createHash("sha256")
      .update(readFileSync(TARBALL))
      .digest("hex");
    expect(digest).toBe(TARBALL_SHA256);
  });
});
