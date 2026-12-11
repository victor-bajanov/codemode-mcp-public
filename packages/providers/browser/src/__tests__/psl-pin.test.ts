// Pin for the vendored Public Suffix List (card P, owner decision 2; card R,
// owner answer to E-CR2: Chromium's copy at the pinned Chrome tag).
//
// src/psl/effective_tld_names.dat is Chromium's
// net/base/registry_controlled_domains/effective_tld_names.dat at the Chrome
// tag the CDP surface is pinned to, and src/psl/test_psl.txt is the
// publicsuffix/list test vectors, both upstream bytes (see src/psl/README.md).
// If either is swapped or edited, or the Chrome pin in src/spec.json moves
// without a re-vendor, this fails until the README and this pin are updated
// together (re-vendor procedure in the README).

import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { PSL_CHROME_TAG } from "../psl/rules.generated";

const DIR = fileURLToPath(new URL("../psl/", import.meta.url));
const SPEC_PATH = fileURLToPath(new URL("../spec.json", import.meta.url));

const CHROME_TAG = "152.0.7977.64";
const DAT_FILE = "effective_tld_names.dat";
const DAT_SHA256 = "4155611645690529d1bbea0cfe653b0c45f63b028e0ba039de29a97edc3204ca";
const DAT_SOURCE = `https://chromium.googlesource.com/chromium/src/+/refs/tags/${CHROME_TAG}/net/base/registry_controlled_domains/effective_tld_names.dat`;
const DAT_LAST_CHANGE = "a4dd319856010ee18c19b5e42b0caced7922dba3";
const CHROMIUM_NOTE = "// Chromium note: this is based on Mozilla's file:";
const TESTS_SHA256 = "8f50ad958916d6a8f79fba2363501475571acce752757f9126fe9d2f17dd920d";
const TESTS_SOURCE =
  "https://raw.githubusercontent.com/publicsuffix/list/8b4c3bc36e0f449abc4e7fb60cd3302535f6bdca/tests/test_psl.txt";

const sha256 = (file: string) =>
  createHash("sha256").update(readFileSync(`${DIR}${file}`)).digest("hex");
const readme = () => readFileSync(`${DIR}README.md`, "utf8");
const row = (label: string) =>
  readme()
    .split("\n")
    .find((l) => l.startsWith(`| ${label} |`));

describe("vendored Public Suffix List pin", () => {
  it("effective_tld_names.dat matches the pinned sha256", () => {
    expect(sha256(DAT_FILE)).toBe(DAT_SHA256);
  });

  it("is Chromium's copy, not publicsuffix.org's", () => {
    const dat = readFileSync(`${DIR}${DAT_FILE}`, "utf8");
    expect(dat.split("\n")).toContain(CHROMIUM_NOTE);
  });

  it("test_psl.txt matches the pinned sha256", () => {
    expect(sha256("test_psl.txt")).toBe(TESTS_SHA256);
  });

  it("the generated module records the pinned Chrome tag", () => {
    expect(PSL_CHROME_TAG).toBe(CHROME_TAG);
  });

  it("the Chrome pin of the CDP surface (src/spec.json) equals the PSL source tag", () => {
    const spec = JSON.parse(readFileSync(SPEC_PATH, "utf8")) as {
      info: { "x-cdp-protocol": { chrome: string } };
    };
    expect(spec.info["x-cdp-protocol"].chrome).toBe(PSL_CHROME_TAG);
  });

  it("the README records the source URLs, tag, last change and sha256 values", () => {
    expect(row("List source")).toContain(DAT_SOURCE);
    expect(row("Chrome tag")).toContain(CHROME_TAG);
    expect(row("List last change")).toContain(DAT_LAST_CHANGE);
    expect(row("List sha256")).toContain(DAT_SHA256);
    expect(row("Tests source")).toContain(TESTS_SOURCE);
    expect(row("Tests sha256")).toContain(TESTS_SHA256);
  });
});
