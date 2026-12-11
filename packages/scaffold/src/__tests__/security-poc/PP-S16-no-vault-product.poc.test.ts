// PP-S16 — The scaffold names no vault product and holds no vault credential
// (browser provider plan §2.2 Suite S, Card C; integration design §5.2, §9.2 S16).
//
// Attacker: a design drift, not a person. If the scaffold (or the browser
//   provider) learned to talk to a vault product directly (a 1Password
//   Connect URL, an `op://` reference, a vault token slot), the vault's
//   credentials and per-user isolation would move into every consumer
//   deployment, and Papers Please's release check could be bypassed.
// Precondition: the source trees `packages/scaffold/src` and, once it
//   exists, `packages/providers/browser/src`.
// Payload: the product names and credential shapes of the spec's list.
// Control: a static scan over every source and test file (this file
//   excepted, since it holds the pattern) finds none of them.
//
// Pre-fix reasoning: an `OP_CONNECT_TOKEN` env field, an `op://vault/item`
// reference or an import of a 1Password adapter in either tree fails the
// scan. The pattern is shown to bite on samples of each.
import { describe, it, expect } from "vitest";
import { readdirSync, readFileSync, statSync, existsSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const SELF = fileURLToPath(import.meta.url);
const ROOTS = [
  fileURLToPath(new URL("../../", import.meta.url)),
  fileURLToPath(new URL("../../../../providers/browser/src/", import.meta.url)),
];
const PRODUCT = /1password|onepassword|op:\/\/|connect\.internal|bitwarden|vault token|op_connect|connect[_-]?token/i;

function files(dir: string): string[] {
  if (!existsSync(dir)) return [];
  const out: string[] = [];
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) {
      if (n !== "node_modules") out.push(...files(p));
    } else if (/\.(ts|js|mjs|json)$/.test(n) && p !== SELF) out.push(p);
  }
  return out;
}

describe("PP-S16: no vault product", () => {
  it("REFUTED: nothing in packages/scaffold names a vault product or holds a vault credential", () => {
    const all = ROOTS.flatMap(files);
    expect(all.length).toBeGreaterThan(50);
    const offenders = all.filter((f) => PRODUCT.test(readFileSync(f, "utf8")));
    expect(offenders).toEqual([]);
  });

  it("the pattern bites", () => {
    for (const s of ["1Password Connect", "OnePassword", "op://vault/item/field", "http://connect.internal:8080", "Bitwarden", "the Vault Token slot", "OP_CONNECT_TOKEN", "OP_CONNECT_HOST", "connectToken"]) {
      expect(PRODUCT.test(s)).toBe(true);
    }
  });
});
