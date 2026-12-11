// Card P/R: src/psl/rules.generated.ts is generated from the vendored
// effective_tld_names.dat (Chromium's copy) by scripts/build-psl.mjs. Regenerate in memory and
// compare with the committed module, so a hand edit, or a re-vendor without a
// rebuild, fails here.

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { PSL_RULES, PSL_CHROME_TAG } from "../psl/rules.generated";

const PKG = fileURLToPath(new URL("../../", import.meta.url));
const DAT_PATH = `${PKG}src/psl/effective_tld_names.dat`;
const GENERATED_PATH = `${PKG}src/psl/rules.generated.ts`;

interface BuildPslModule {
  parseRules(dat: string): string[];
  renderModule(dat: string): string;
  PSL_PIN: { chromeTag: string };
}

async function loadGenerator(): Promise<BuildPslModule> {
  const url = pathToFileURL(`${PKG}scripts/build-psl.mjs`).href;
  return (await import(/* @vite-ignore */ url)) as BuildPslModule;
}

describe("scripts/build-psl.mjs", () => {
  it("reproduces the committed rules.generated.ts byte for byte", async () => {
    const gen = await loadGenerator();
    const dat = readFileSync(DAT_PATH, "utf8");
    expect(gen.renderModule(dat)).toBe(readFileSync(GENERATED_PATH, "utf8"));
  });

  it("is deterministic", async () => {
    const gen = await loadGenerator();
    const dat = readFileSync(DAT_PATH, "utf8");
    expect(gen.renderModule(dat)).toBe(gen.renderModule(dat));
  });

  it("takes both sections, skips comments and blank lines, first token only", async () => {
    const gen = await loadGenerator();
    const dat = [
      "// header",
      "// ===BEGIN ICANN DOMAINS===",
      "com",
      "  ",
      "co.uk   trailing comment text",
      "*.ck",
      "!www.ck",
      "// ===END ICANN DOMAINS===",
      "// ===BEGIN PRIVATE DOMAINS===",
      "github.io",
      "公司.cn",
      "*.食狮.cn",
      "!Www.食狮.cn",
      "// ===END PRIVATE DOMAINS===",
      "",
    ].join("\n");
    expect(gen.parseRules(dat)).toEqual([
      "com",
      "co.uk",
      "*.ck",
      "!www.ck",
      "github.io",
      "xn--55qx5d.cn",
      "*.xn--85x722f.cn",
      "!www.xn--85x722f.cn",
    ]);
  });

  it("rejects a wildcard that is not the whole leftmost label", async () => {
    const gen = await loadGenerator();
    expect(() => gen.parseRules("a.*.com\n")).toThrow();
    expect(() => gen.parseRules("f*o.com\n")).toThrow();
  });

  it("rejects a rule that does not convert to an A-label host", async () => {
    const gen = await loadGenerator();
    expect(() => gen.parseRules("a..com\n")).toThrow();
    expect(() => gen.parseRules("a/b.com\n")).toThrow();
  });

  it("rejects IPv4-shaped rules", async () => {
    const gen = await loadGenerator();
    expect(() => gen.parseRules("1.2\n")).toThrow();
    expect(() => gen.parseRules("0x10\n")).toThrow();
    expect(() => gen.parseRules("*.1.2\n")).toThrow();
    expect(() => gen.parseRules("foo.123\n")).toThrow();
  });

  it("rejects any rule at or below an exception rule's body", async () => {
    const gen = await loadGenerator();
    expect(() => gen.parseRules("jp\n*.kobe.jp\n!city.kobe.jp\nx.city.kobe.jp\n")).toThrow();
    expect(() => gen.parseRules("ck\n!www.ck\n*.www.ck\n")).toThrow();
    expect(() => gen.parseRules("ck\n!www.ck\nwww.ck\n")).toThrow();
    expect(gen.parseRules("ck\n*.ck\n!www.ck\n")).toEqual(["ck", "*.ck", "!www.ck"]);
  });

  it("rejects a list without both section markers", async () => {
    const gen = await loadGenerator();
    expect(() => gen.renderModule("com\n")).toThrow();
  });

  const MINIMAL = [
    "// Chromium note: this is based on Mozilla's file:",
    "// ===BEGIN ICANN DOMAINS===",
    "com",
    "// ===END ICANN DOMAINS===",
    "// ===BEGIN PRIVATE DOMAINS===",
    "github.io",
    "// ===END PRIVATE DOMAINS===",
    "",
  ].join("\n");

  it("renders a minimal Chromium list with the pinned tag", async () => {
    const gen = await loadGenerator();
    const out = gen.renderModule(MINIMAL);
    expect(out).toContain(`export const PSL_CHROME_TAG = "${gen.PSL_PIN.chromeTag}";`);
    expect(out).toContain("export const PSL_RULES = `com\ngithub.io`;");
  });

  it("accepts a last marker with no trailing newline (as Chromium's file ends)", async () => {
    const gen = await loadGenerator();
    expect(() => gen.renderModule(MINIMAL.replace(/\n$/, ""))).not.toThrow();
  });

  it("rejects a marker that is only part of a line", async () => {
    const gen = await loadGenerator();
    expect(() =>
      gen.renderModule(MINIMAL.replace("// ===END PRIVATE DOMAINS===", "// ===END PRIVATE DOMAINS=== x")),
    ).toThrow();
  });

  it("rejects a list without the Chromium note (the publicsuffix.org copy)", async () => {
    const gen = await loadGenerator();
    expect(() => gen.renderModule(MINIMAL.replace(/^\/\/ Chromium note.*\n/, ""))).toThrow();
  });
});

describe("rules.generated.ts", () => {
  const rules = PSL_RULES.split("\n");

  it("carries the generator's pinned Chrome tag", async () => {
    const gen = await loadGenerator();
    expect(PSL_CHROME_TAG).toBe(gen.PSL_PIN.chromeTag);
  });

  it("has ICANN and private rules", () => {
    expect(rules).toContain("com.au");
    expect(rules).toContain("github.io");
    expect(rules).toContain("blogspot.com");
    expect(rules.length).toBeGreaterThan(9000);
  });

  it("every rule is a fixed point of new URL host normalisation", () => {
    for (const rule of rules) {
      const bare = rule.replace(/^!/, "").replace(/^\*\./, "");
      expect(new URL(`http://${bare}/`).hostname, rule).toBe(bare);
    }
  });
});
