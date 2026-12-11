// Card E (plan §2.5, runbook R4): scripts/protocol-diff.mjs compares a saved
// Browser Run `/json/protocol` with the vendored surface and lists commands and
// events added or removed.

import { describe, it, expect, beforeAll } from "vitest";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const PKG = fileURLToPath(new URL("../../", import.meta.url));
const SCRIPT = `${PKG}scripts/protocol-diff.mjs`;

interface Diff {
  commands: { added: string[]; removed: string[] };
  events: { added: string[]; removed: string[] };
}
interface Pinned { commands: string[]; events: string[] }
interface ProtocolDiffModule {
  diffProtocol(live: unknown, pinned: Pinned): Diff;
  pinnedSurface(spec: unknown, redaction: unknown): Pinned;
  formatDiff(diff: Diff, redaction?: RedactionDiff): string;
  diffRedaction(liveDomains: unknown[], committed: unknown): RedactionDiff;
}
interface RedactionDiff {
  events: { changed: string[] };
  commands: { changed: string[] };
  error?: string;
}

let mod: ProtocolDiffModule;
beforeAll(async () => {
  mod = (await import(/* @vite-ignore */ pathToFileURL(SCRIPT).href)) as ProtocolDiffModule;
});

const pinned: Pinned = {
  commands: ["Page.navigate", "Page.reload", "Network.enable", "Network.getAllCookies"],
  events: ["Page.loadEventFired", "Network.requestWillBeSent"],
};

const live = {
  version: { major: "1", minor: "3" },
  domains: [
    {
      domain: "Page",
      commands: [{ name: "navigate" }, { name: "printToPDF" }],
      events: [{ name: "loadEventFired" }, { name: "frameNavigated" }],
    },
    {
      domain: "Network",
      commands: [{ name: "enable" }, { name: "getAllCookies", deprecated: true }, { name: "oldThing", deprecated: true }],
      events: [],
    },
    { domain: "Cloudflare", commands: [{ name: "getLiveView" }], events: [{ name: "liveViewReady" }] },
  ],
};

describe("protocol diff", () => {
  it("lists added and removed commands and events between two fixtures", () => {
    expect(mod.diffProtocol(live, pinned)).toEqual({
      commands: { added: ["Cloudflare.getLiveView", "Page.printToPDF"], removed: ["Page.reload"] },
      events: { added: ["Cloudflare.liveViewReady", "Page.frameNavigated"], removed: ["Network.requestWillBeSent"] },
    });
  });

  it("does not report a deprecated live command as added, nor a deprecated one on the surface as removed", () => {
    const d = mod.diffProtocol(live, pinned);
    expect(d.commands.added).not.toContain("Network.oldThing");
    expect(d.commands.removed).not.toContain("Network.getAllCookies");
  });

  it("reports nothing for identical surfaces", () => {
    const same = {
      domains: [
        { domain: "Page", commands: [{ name: "navigate" }, { name: "reload" }], events: [{ name: "loadEventFired" }] },
        { domain: "Network", commands: [{ name: "enable" }, { name: "getAllCookies" }], events: [{ name: "requestWillBeSent" }] },
      ],
    };
    expect(mod.diffProtocol(same, pinned)).toEqual({
      commands: { added: [], removed: [] },
      events: { added: [], removed: [] },
    });
  });

  it("rejects input that is not a protocol description", () => {
    expect(() => mod.diffProtocol({}, pinned)).toThrow();
    expect(() => mod.diffProtocol(null, pinned)).toThrow();
    expect(() => mod.diffProtocol({ domains: [{ commands: [] }] }, pinned)).toThrow();
  });

  it("reads the pinned surface from spec.json /cdp/ paths and the redaction table's event list", () => {
    const spec = {
      paths: {
        "/cdp/Page.navigate": { post: { operationId: "cdp.Page.navigate" } },
        "/events/poll": { post: { operationId: "events.poll" } },
      },
    };
    expect(mod.pinnedSurface(spec, { knownEvents: ["Page.loadEventFired"] })).toEqual({
      commands: ["Page.navigate"],
      events: ["Page.loadEventFired"],
    });
  });

  it("the CLI diffs a saved file against the committed surface and prints the differences", () => {
    const dir = mkdtempSync(join(tmpdir(), "protocol-diff-"));
    const file = join(dir, "protocol.json");
    writeFileSync(
      file,
      JSON.stringify({ domains: [{ domain: "Page", commands: [{ name: "navigate" }, { name: "zzNew" }], events: [] }] }),
    );
    const out = execFileSync(process.execPath, [SCRIPT, file], { encoding: "utf8" });
    expect(out).toContain("+ Page.zzNew");
    expect(out).toContain("- Runtime.evaluate");
    expect(out).toContain("- Page.loadEventFired");
  });

  it("formats an empty diff as no differences", () => {
    const text = mod.formatDiff({ commands: { added: [], removed: [] }, events: { added: [], removed: [] } });
    expect(text).toContain("No differences");
  });
});

// Fix round 1 (reports/E-adj-e.md fix 5): the diff also compares the redaction
// paths the generator derives from the live protocol with the committed table.
describe("redaction path diff", () => {
  interface Prop { name: string; $ref?: string; type?: string }
  interface Dom { domain: string; types?: Array<{ id: string }>; events?: Array<{ name: string; parameters?: Prop[] }> }
  const dir = `${PKG}node_modules/devtools-protocol/json/`;
  const pinnedDomains = (): Dom[] =>
    ["browser_protocol.json", "js_protocol.json"].flatMap(
      (f) => (JSON.parse(readFileSync(dir + f, "utf8")) as { domains: Dom[] }).domains,
    );
  const committed = JSON.parse(readFileSync(`${PKG}src/cdp/redaction.generated.json`, "utf8")) as unknown;
  const EMPTY_NAMES: Diff = { commands: { added: [], removed: [] }, events: { added: [], removed: [] } };

  it("reports an event that gains a header-typed property", () => {
    const domains = pinnedDomains();
    const lf = domains.find((d) => d.domain === "Network")!.events!.find((e) => e.name === "loadingFinished")!;
    lf.parameters = [...(lf.parameters ?? []), { name: "extraHeaders", $ref: "Headers" }];
    const r = mod.diffRedaction(domains, committed);
    expect(r.events.changed).toEqual(["Network.loadingFinished"]);
    expect(r.commands.changed).toEqual([]);
    expect(r.error).toBeUndefined();
    const text = mod.formatDiff(EMPTY_NAMES, r);
    expect(text).toContain("Redaction paths changed live (1):");
    expect(text).toContain("Network.loadingFinished");
    expect(text).not.toContain("No differences");
  });

  it("reports nothing for the pinned protocol", () => {
    const r = mod.diffRedaction(pinnedDomains(), committed);
    expect(r).toEqual({ events: { changed: [] }, commands: { changed: [] } });
    expect(mod.formatDiff(EMPTY_NAMES, r)).toContain("No differences");
  });

  it("reports the fixed error text when a listed type is gone, never the generator's message", () => {
    const domains = pinnedDomains();
    const net = domains.find((d) => d.domain === "Network")!;
    net.types = net.types!.filter((t) => t.id !== "WebSocketRequest");
    const r = mod.diffRedaction(domains, committed);
    expect(r.error).toBe("the live protocol breaks the redaction table generator");
    const text = mod.formatDiff(EMPTY_NAMES, r);
    expect(text).toContain("the live protocol breaks the redaction table generator");
    expect(text).not.toContain("WebSocketRequest");
    expect(text).not.toContain("No differences");
  });

  it("the CLI against the pinned protocol prints no differences", () => {
    const tmp = mkdtempSync(join(tmpdir(), "protocol-diff-"));
    const file = join(tmp, "protocol.json");
    writeFileSync(file, JSON.stringify({ version: { major: "1", minor: "3" }, domains: pinnedDomains() }));
    const out = execFileSync(process.execPath, [SCRIPT, file], { encoding: "utf8" });
    expect(out).toContain("No differences");
  });
});
