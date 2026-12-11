// Public Suffix List lookups for the browser provider (plan §9, owner
// decision 2). Every place the provider computes a registrable domain, a
// cookie scope or same-site uses this module.
//
// Data: Chromium's copy of the list (effective_tld_names.dat) at the Chrome
// tag the CDP surface is pinned to, ICANN and PRIVATE sections, as Chromium
// uses for cookie domains and same-site; compiled by scripts/build-psl.mjs
// into rules.generated.ts. Provenance and pin: README.md beside this file.
//
// Algorithm (https://github.com/publicsuffix/list/wiki/Format): the matching
// rule with the most labels is the prevailing rule; an exception rule (`!`)
// wins over everything and its public suffix is the rule minus its leftmost
// label; a wildcard label (`*`) matches any one label; when nothing matches,
// the default rule `*` makes the last label the public suffix (Chromium
// parity: its cookie and SchemefulSite lookups use INCLUDE_UNKNOWN_REGISTRIES,
// so an unlisted TLD gets the default rule there too). A wildcard rule's
// parent (`X` for `*.X`) is itself a public suffix: Chromium/Firefox
// behaviour, a deliberate departure from the wiki's literal algorithm
// (publicsuffix/list#694). The registrable domain is the public suffix plus
// one label to its left, and does not exist for a host that is itself a
// public suffix.
//
// Input contract: a host as `new URL(...).hostname` gives it: lower-case,
// A-labels (IDNA via the URL host parser). These functions do NOT normalise.
// One trailing dot is accepted and kept on both results, as Chromium's
// GetRegistryImpl does (`example.com.` -> `com.` / `example.com.`).
// `undefined` from both functions for: the empty string, non-strings, upper
// case, Unicode, a leading dot, `.` alone, a host ending in `..`, an empty
// label, a port, any label character outside `[a-z0-9_-]` (some `new URL`
// hostnames, e.g. `a$b.com`, land here), and IP literals (IPv4 dotted, a
// numeric or `0x` last label as the URL parser would read it as IPv4, and
// anything with `:` or `[`).
//
// How callers read the results (no other API):
//   publicSuffix(h) !== undefined && registrableDomain(h) === undefined
//     h is a public suffix: host-only scope is correct.
//   publicSuffix(h) === undefined
//     h is an IP literal or an unsupported host. For an unsupported host the
//     caller fails closed for its use: refuse or limit the grant for the
//     cookie over-block list, treat it as cross-site for same-site. Never
//     treat it as host-only.
// The upstream test vectors pass through the same `new URL` normalisation in
// psl.test.ts.

import { PSL_RULES } from "./rules.generated";

interface RuleSets {
  exact: Set<string>;
  // Wildcard rules `*.X`, stored as X.
  wildcard: Set<string>;
  // Exception rules `!X`, stored as X.
  exception: Set<string>;
}

let sets: RuleSets | undefined;

function ruleSets(): RuleSets {
  if (sets) return sets;
  const built: RuleSets = { exact: new Set(), wildcard: new Set(), exception: new Set() };
  for (const rule of PSL_RULES.split("\n")) {
    if (rule.startsWith("!")) built.exception.add(rule.slice(1));
    else if (rule.startsWith("*.")) built.wildcard.add(rule.slice(2));
    else built.exact.add(rule);
  }
  sets = built;
  return sets;
}

const LABEL = /^[a-z0-9_-]+$/;
// WHATWG URL "ends in a number": a last label the host parser reads as IPv4.
const NUMERIC_LAST = /^(?:[0-9]+|0x[0-9a-f]*)$/;

interface Parsed {
  labels: string[];
  // "." when the host had one trailing dot (re-appended to both results).
  dot: string;
}

function parse(host: unknown): Parsed | undefined {
  if (typeof host !== "string" || host === "") return undefined;
  let dot = "";
  let bare = host;
  if (bare.endsWith(".")) {
    dot = ".";
    bare = bare.slice(0, -1);
  }
  // "." alone and a host ending in ".." leave an empty last label below.
  const labels = bare.split(".");
  for (const label of labels) {
    if (!LABEL.test(label)) return undefined;
  }
  if (NUMERIC_LAST.test(labels[labels.length - 1]!)) return undefined;
  return { labels, dot };
}

// Number of labels in the public suffix of `labels`.
function suffixLength(labels: string[]): number {
  const { exact, wildcard, exception } = ruleSets();
  const n = labels.length;
  // Exception rules win outright; the longest is checked first.
  for (let i = 0; i < n; i++) {
    if (exception.has(labels.slice(i).join("."))) return n - i - 1;
  }
  // Otherwise the longest matching rule: at start index i, an exact rule
  // covering labels[i..] or a wildcard `*.` + labels[i+1..] both have n - i
  // labels.
  // A wildcard rule's own parent (X for `*.X`) is a public suffix too.
  for (let i = 0; i < n; i++) {
    const s = labels.slice(i).join(".");
    if (exact.has(s) || wildcard.has(s)) return n - i;
    if (i + 1 < n && wildcard.has(labels.slice(i + 1).join("."))) return n - i;
  }
  // Default rule `*`.
  return 1;
}

/** The public suffix of a normalised host, or undefined (see module comment). */
export function publicSuffix(host: string): string | undefined {
  const parsed = parse(host);
  if (!parsed) return undefined;
  const { labels, dot } = parsed;
  const len = suffixLength(labels);
  return labels.slice(labels.length - len).join(".") + dot;
}

/**
 * The registrable domain (public suffix plus one label) of a normalised host,
 * or undefined when the host is itself a public suffix or is not a
 * normalised domain host (see module comment).
 */
export function registrableDomain(host: string): string | undefined {
  const parsed = parse(host);
  if (!parsed) return undefined;
  const { labels, dot } = parsed;
  const len = suffixLength(labels);
  if (labels.length <= len) return undefined;
  return labels.slice(labels.length - len - 1).join(".") + dot;
}
