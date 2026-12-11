#!/usr/bin/env node
// Compare a saved Browser Run `/json/protocol` with the vendored surface
// (runbook R4): lists CDP commands and events added or removed.
//
//   node packages/providers/browser/scripts/protocol-diff.mjs <saved protocol.json>
//
// Commands are compared with the /cdp/ paths of src/spec.json: a live command
// marked deprecated is not reported as added (deprecated commands stay off the
// surface), and a surface command present live but deprecated is not reported
// as removed. Events are compared with the pinned protocol's event list in
// src/cdp/redaction.generated.json. Added commands never reach the surface
// until the spec is regenerated.
//
// It also rebuilds the redaction table from the live protocol and lists every
// event and command whose redaction paths differ from the committed table (a
// header- or cookie-typed field added to a known event shows up here). If the
// live protocol breaks the generator, a fixed line says so; the generator's
// own message is never printed.
//
// Exit status: 0 after printing the report, 2 on unreadable input.

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { buildRedactionTable } from "./build-spec.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));

export const REDACTION_GENERATOR_ERROR = "the live protocol breaks the redaction table generator";

function names(domains, key, { skipDeprecated }) {
  const out = new Set();
  for (const d of domains) {
    if (typeof d !== "object" || d === null || typeof d.domain !== "string") {
      throw new Error("not a protocol description: a domain has no name");
    }
    for (const item of d[key] ?? []) {
      if (skipDeprecated && item.deprecated) continue;
      out.add(`${d.domain}.${item.name}`);
    }
  }
  return out;
}

function sorted(set) {
  return [...set].sort();
}

/** `live` is a `/json/protocol` document; `pinned` holds command and event names. */
export function diffProtocol(live, pinned) {
  if (typeof live !== "object" || live === null || !Array.isArray(live.domains)) {
    throw new Error("not a protocol description: no domains array");
  }
  const liveAll = names(live.domains, "commands", { skipDeprecated: false });
  const liveCurrent = names(live.domains, "commands", { skipDeprecated: true });
  const liveEvents = names(live.domains, "events", { skipDeprecated: false });
  const pinnedCommands = new Set(pinned.commands);
  const pinnedEvents = new Set(pinned.events);
  return {
    commands: {
      added: sorted([...liveCurrent].filter((n) => !pinnedCommands.has(n))),
      removed: sorted([...pinnedCommands].filter((n) => !liveAll.has(n))),
    },
    events: {
      added: sorted([...liveEvents].filter((n) => !pinnedEvents.has(n))),
      removed: sorted([...pinnedEvents].filter((n) => !liveEvents.has(n))),
    },
  };
}

/** The vendored surface: spec.json's /cdp/ commands and the pinned event list. */
export function pinnedSurface(spec, redaction) {
  return {
    commands: Object.keys(spec.paths)
      .filter((p) => p.startsWith("/cdp/"))
      .map((p) => p.slice("/cdp/".length)),
    events: [...redaction.knownEvents],
  };
}

function pathsKey(entries) {
  return JSON.stringify((entries ?? []).map((e) => `${e.path.join(".")}:${e.kind}`).sort());
}

function changedKeys(live, committed) {
  const names = new Set([...Object.keys(live ?? {}), ...Object.keys(committed ?? {})]);
  return [...names].filter((n) => pathsKey(live?.[n]) !== pathsKey(committed?.[n])).sort();
}

/** Rebuild the redaction table from `liveDomains` and list the events and
 *  commands whose paths differ from `committed`. */
export function diffRedaction(liveDomains, committed) {
  let live;
  try {
    live = buildRedactionTable(liveDomains);
  } catch {
    return { events: { changed: [] }, commands: { changed: [] }, error: REDACTION_GENERATOR_ERROR };
  }
  return {
    events: { changed: changedKeys(live.events, committed.events) },
    commands: { changed: changedKeys(live.commands, committed.commands) },
  };
}

export function formatDiff(diff, redaction) {
  const lines = [];
  const section = (title, list, sign) => {
    if (list.length === 0) return;
    lines.push(`${title} (${list.length}):`);
    for (const n of list) lines.push(`  ${sign} ${n}`);
  };
  section("Commands added live", diff.commands.added, "+");
  section("Commands removed live", diff.commands.removed, "-");
  section("Events added live", diff.events.added, "+");
  section("Events removed live", diff.events.removed, "-");
  if (redaction) {
    section(
      "Redaction paths changed live",
      [...redaction.events.changed.map((n) => `event ${n}`), ...redaction.commands.changed.map((n) => `command ${n}`)],
      "~",
    );
    if (redaction.error) lines.push(`Redaction table: ${REDACTION_GENERATOR_ERROR}.`);
  }
  if (lines.length === 0) lines.push("No differences between the live protocol and the vendored surface.");
  return `${lines.join("\n")}\n`;
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const file = process.argv[2];
  if (!file) {
    process.stderr.write("usage: protocol-diff.mjs <saved /json/protocol file>\n");
    process.exit(2);
  }
  let live;
  try {
    live = JSON.parse(readFileSync(file, "utf8"));
  } catch {
    process.stderr.write("protocol-diff: cannot read the file as JSON\n");
    process.exit(2);
  }
  const spec = JSON.parse(readFileSync(resolve(__dirname, "..", "src", "spec.json"), "utf8"));
  const redaction = JSON.parse(readFileSync(resolve(__dirname, "..", "src", "cdp", "redaction.generated.json"), "utf8"));
  let diff;
  try {
    diff = diffProtocol(live, pinnedSurface(spec, redaction));
  } catch (e) {
    process.stderr.write(`protocol-diff: ${e.message}\n`);
    process.exit(2);
  }
  process.stdout.write(formatDiff(diff, diffRedaction(live.domains, redaction)));
}
