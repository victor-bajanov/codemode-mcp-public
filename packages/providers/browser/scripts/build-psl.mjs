#!/usr/bin/env node
// Generate src/psl/rules.generated.ts from the vendored Public Suffix List:
// Chromium's own copy, net/base/registry_controlled_domains/
// effective_tld_names.dat at the Chrome tag in PSL_PIN, which must equal the
// Chrome pin of the CDP surface (src/spec.json; the psl-pin test checks it).
// Pin and provenance in src/psl/README.md.
//
// Both sections (ICANN and PRIVATE) are taken, matching Chromium's cookie and
// same-site behaviour. Per https://github.com/publicsuffix/list/wiki/Format a
// rule is the first whitespace-delimited token of a non-comment, non-blank
// line. Each rule is converted to the form `new URL` gives a host: lower-case
// A-labels (`domainToASCII`, the WHATWG URL host algorithm), keeping a leading
// `!` (exception) or a leading `*.` (wildcard). A wildcard anywhere other
// than the whole leftmost label, or a rule that does not convert to a plain
// `[a-z0-9_-]` dotted host, stops the build.
//
// Run with `pnpm --filter @local/providers-browser build:psl`. The
// psl-generator test regenerates the module in memory and compares it with
// the committed file, so never edit rules.generated.ts by hand.

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { domainToASCII, fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const PSL_DIR = resolve(__dirname, "..", "src", "psl");

const HOST = /^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*$/;
// WHATWG URL "ends in a number" (same shape as NUMERIC_LAST in src/psl/index.ts):
// such a host is parsed as IPv4 and never reaches the PSL lookup.
const NUMERIC_LAST = /^(?:[0-9]+|0x[0-9a-f]*)$/;

// The vendored file carries no version line of its own; the Chrome tag it was
// fetched at is recorded here and rendered into the generated module.
export const PSL_PIN = Object.freeze({
  chromeTag: "152.0.7977.64",
  file: "effective_tld_names.dat",
});

// Chromium adds this line under the MPL header of its copy; its absence means
// the publicsuffix.org copy (or something else) was vendored by mistake.
const CHROMIUM_NOTE = "// Chromium note: this is based on Mozilla's file:";

function convertRule(token) {
  let prefix = "";
  let rest = token;
  if (rest.startsWith("!")) {
    prefix = "!";
    rest = rest.slice(1);
  } else if (rest.startsWith("*.")) {
    prefix = "*.";
    rest = rest.slice(2);
  }
  if (rest.includes("*") || rest.includes("!")) {
    throw new Error(`build-psl: unsupported rule shape: ${JSON.stringify(token)}`);
  }
  // domainToASCII parses its input as a URL host and can drop text after a
  // `/`, `?`, `#` and similar (it maps "a/b.com" to "a"), so only letters,
  // digits, `_`, `-`, `.` and non-ASCII may go in.
  if (/[^A-Za-z0-9_.\-\u0080-\u{10FFFF}]/u.test(rest)) {
    throw new Error(`build-psl: unexpected character in rule: ${JSON.stringify(token)}`);
  }
  const ascii = domainToASCII(rest);
  if (!HOST.test(ascii)) {
    throw new Error(`build-psl: rule does not convert to an A-label host: ${JSON.stringify(token)}`);
  }
  const labels = ascii.split(".");
  if (labels.length !== rest.split(".").length) {
    throw new Error(`build-psl: rule changed label count on conversion: ${JSON.stringify(token)}`);
  }
  if (NUMERIC_LAST.test(labels[labels.length - 1])) {
    throw new Error(`build-psl: IPv4-shaped rule: ${JSON.stringify(token)}`);
  }
  return prefix + ascii;
}

export function parseRules(dat) {
  const rules = [];
  for (const raw of dat.split("\n")) {
    const line = raw.trim();
    if (line === "" || line.startsWith("//")) continue;
    const token = line.split(/\s+/, 1)[0];
    rules.push(convertRule(token));
  }
  assertNothingUnderExceptions(rules);
  return rules;
}

// The wiki says an exception rule wins outright; Chromium's lookup takes the
// longest matching entry. They agree only while no other rule sits at or below
// an exception's body, so a list where one does stops the build here instead
// of silently diverging from the browser.
function assertNothingUnderExceptions(rules) {
  const bodyOf = (r) => (r.startsWith("!") ? r.slice(1) : r.startsWith("*.") ? r.slice(2) : r);
  const exceptions = rules.filter((r) => r.startsWith("!")).map(bodyOf);
  if (exceptions.length === 0) return;
  for (const rule of rules) {
    if (rule.startsWith("!")) continue;
    const body = bodyOf(rule);
    for (const e of exceptions) {
      if (body === e || body.endsWith(`.${e}`)) {
        throw new Error(`build-psl: rule ${JSON.stringify(rule)} sits at or below exception !${e}`);
      }
    }
  }
}

export function renderModule(dat) {
  // Whole-line matches: Chromium's file has no newline after its last marker.
  const lines = new Set(dat.split("\n"));
  for (const marker of [
    "// ===BEGIN ICANN DOMAINS===",
    "// ===END ICANN DOMAINS===",
    "// ===BEGIN PRIVATE DOMAINS===",
    "// ===END PRIVATE DOMAINS===",
  ]) {
    if (!lines.has(marker)) throw new Error(`build-psl: list has no ${marker} marker`);
  }
  if (!lines.has(CHROMIUM_NOTE)) {
    throw new Error("build-psl: list is not Chromium's copy (no Chromium note line)");
  }
  const rules = parseRules(dat);
  // Every rule matched HOST plus an optional `!` or `*.` prefix, so none can
  // contain a backtick, backslash or `${` and the template literal is safe.
  return [
    `// GENERATED by scripts/build-psl.mjs from src/psl/${PSL_PIN.file}.`,
    "// Do not edit; see src/psl/README.md to re-vendor.",
    "// Rules in list order, one per line: `!` exception, `*.` wildcard, A-labels.",
    "",
    `export const PSL_CHROME_TAG = ${JSON.stringify(PSL_PIN.chromeTag)};`,
    "",
    `export const PSL_RULES = \`${rules.join("\n")}\`;`,
    "",
  ].join("\n");
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const dat = readFileSync(resolve(PSL_DIR, PSL_PIN.file), "utf8");
  const out = renderModule(dat);
  writeFileSync(resolve(PSL_DIR, "rules.generated.ts"), out);
  console.log(`rules.generated.ts: ${parseRules(dat).length} rules, ${Buffer.byteLength(out)} bytes`);
}
