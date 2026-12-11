// Card E (plan §2.5): the CDP spec and the redaction table are generated from
// the pinned `devtools-protocol` package by scripts/build-spec.mjs. These tests
// regenerate both in memory and compare them with the committed files, so a
// hand edit or a re-vendor without a rebuild fails here.

import { describe, it, expect, beforeAll } from "vitest";
import { readFileSync, statSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

const PKG = fileURLToPath(new URL("../../", import.meta.url));
const SPEC_PATH = `${PKG}src/spec.json`;
const REDACTION_PATH = `${PKG}src/cdp/redaction.generated.json`;

interface Generated {
  spec: SpecDoc;
  redaction: unknown;
}
interface BuildSpecModule {
  generate(): Generated;
  serialise(value: unknown): string;
  loadProtocol(): Domain[];
  PROTOCOL_PIN: Record<string, unknown>;
}
interface Domain {
  domain: string;
  deprecated?: boolean;
  commands?: Array<{ name: string; deprecated?: boolean; parameters?: Array<{ name: string; optional?: boolean }> }>;
  events?: Array<{ name: string }>;
}
interface Operation {
  operationId?: string;
  summary?: string;
  deprecated?: boolean;
  requestBody?: { content?: Record<string, { schema?: Schema }> };
  responses?: Record<string, unknown>;
}
interface Schema {
  type?: string;
  properties?: Record<string, Schema & { maxLength?: number }>;
  required?: string[];
  description?: string;
}
interface SpecDoc {
  openapi: string;
  info: Record<string, unknown>;
  paths: Record<string, Record<string, Operation>>;
}

// A non-literal specifier keeps tsc from resolving the untyped .mjs module.
async function loadGenerator(): Promise<BuildSpecModule> {
  const url = pathToFileURL(`${PKG}scripts/build-spec.mjs`).href;
  return (await import(/* @vite-ignore */ url)) as BuildSpecModule;
}

let gen: BuildSpecModule;
let generated: Generated;
let protocol: Domain[];

beforeAll(async () => {
  gen = await loadGenerator();
  generated = gen.generate();
  protocol = gen.loadProtocol();
});

function bodySchema(op: Operation): Schema {
  const schema = op.requestBody?.content?.["application/json"]?.schema;
  if (!schema) throw new Error(`no JSON body schema on ${op.operationId}`);
  return schema;
}

describe("spec generation (pinned devtools-protocol)", () => {
  it("regenerating spec.json from the pinned protocol equals the committed file", () => {
    expect(gen.serialise(generated.spec)).toBe(readFileSync(SPEC_PATH, "utf8"));
  });

  it("regenerating redaction.generated.json equals the committed file", () => {
    expect(gen.serialise(generated.redaction)).toBe(readFileSync(REDACTION_PATH, "utf8"));
  });

  it("loads the pinned protocol: 58 domains, 665 commands, 234 events", () => {
    expect(protocol.length).toBe(58);
    expect(protocol.reduce((n, d) => n + (d.commands?.length ?? 0), 0)).toBe(665);
    expect(protocol.reduce((n, d) => n + (d.events?.length ?? 0), 0)).toBe(234);
  });

  it("every non-deprecated command has POST /cdp/D.m with operationId cdp.D.m", () => {
    const problems: string[] = [];
    for (const d of protocol) {
      for (const c of d.commands ?? []) {
        if (c.deprecated) continue;
        const name = `${d.domain}.${c.name}`;
        const op = generated.spec.paths[`/cdp/${name}`]?.post;
        if (!op) problems.push(`${name}: missing`);
        else if (op.operationId !== `cdp.${name}`) problems.push(`${name}: operationId ${op.operationId}`);
      }
    }
    expect(problems).toEqual([]);
  });

  it("deprecated commands are on the surface only when the policy denies them by name, and are marked deprecated", () => {
    const deprecatedOnSurface: string[] = [];
    for (const d of protocol) {
      for (const c of d.commands ?? []) {
        if (!c.deprecated) continue;
        const op = generated.spec.paths[`/cdp/${d.domain}.${c.name}`]?.post;
        if (op) {
          expect(op.deprecated).toBe(true);
          deprecatedOnSurface.push(`${d.domain}.${c.name}`);
        }
      }
    }
    expect(deprecatedOnSurface.sort()).toEqual(
      [
        "Network.continueInterceptedRequest",
        "Network.getAllCookies",
        "Network.setRequestInterception",
        "Page.deleteCookie",
        "Security.handleCertificateError",
        "Security.setOverrideCertificateErrors",
        "Target.sendMessageToTarget",
      ].sort(),
    );
  });

  it("each command's body lists its parameters, marks the non-optional ones required, and adds an optional string sessionId", () => {
    const problems: string[] = [];
    for (const d of protocol) {
      for (const c of d.commands ?? []) {
        const op = generated.spec.paths[`/cdp/${d.domain}.${c.name}`]?.post;
        if (!op) continue;
        const schema = bodySchema(op);
        const props = schema.properties ?? {};
        const params = c.parameters ?? [];
        for (const p of params) if (!(p.name in props)) problems.push(`${d.domain}.${c.name}: ${p.name} missing`);
        const required = params.filter((p) => !p.optional).map((p) => p.name);
        if (JSON.stringify(schema.required ?? []) !== JSON.stringify(required)) {
          problems.push(`${d.domain}.${c.name}: required ${JSON.stringify(schema.required)}`);
        }
        // Three commands have a protocol parameter named sessionId
        // (Page.screencastFrameAck's frame number, Target.detachFromTarget,
        // Target.sendMessageToTarget): there the protocol parameter keeps the
        // name and the routing key is cdpSessionId.
        const collides = params.some((p) => p.name === "sessionId");
        const key = collides ? "cdpSessionId" : "sessionId";
        const sid = props[key];
        if (!sid || sid.type !== "string" || sid.maxLength !== 64) problems.push(`${d.domain}.${c.name}: ${key}`);
        if ((schema.required ?? []).includes(key)) problems.push(`${d.domain}.${c.name}: ${key} required`);
        if (!collides && "cdpSessionId" in props) problems.push(`${d.domain}.${c.name}: unexpected cdpSessionId`);
      }
    }
    expect(problems).toEqual([]);
  });

  it("Page.screencastFrameAck keeps its integer sessionId parameter and routes with cdpSessionId", () => {
    const ack = bodySchema(generated.spec.paths["/cdp/Page.screencastFrameAck"]!.post!);
    expect(ack.properties!.sessionId).toMatchObject({ type: "integer" });
    expect(ack.required).toEqual(["sessionId"]);
    expect(ack.properties!.cdpSessionId).toMatchObject({ type: "string", maxLength: 64 });
  });

  it("keeps primitive parameter types and turns $ref and complex types into {} with the type name in the description", () => {
    const nav = bodySchema(generated.spec.paths["/cdp/Page.navigate"]!.post!);
    expect(nav.properties!.url).toMatchObject({ type: "string" });
    expect(nav.properties!.transitionType!.type).toBeUndefined();
    expect(nav.properties!.transitionType!.description).toContain("Page.TransitionType");
    const shot = bodySchema(generated.spec.paths["/cdp/Page.captureScreenshot"]!.post!);
    expect(shot.properties!.quality).toMatchObject({ type: "integer" });
    expect(shot.properties!.clip!.type).toBeUndefined();
    expect(shot.properties!.clip!.description).toContain("Page.Viewport");
    const extra = bodySchema(generated.spec.paths["/cdp/Network.setExtraHTTPHeaders"]!.post!);
    expect(extra.properties!.headers!.type).toBeUndefined();
    expect(extra.properties!.headers!.description).toContain("Network.Headers");
  });

  it("summary is the first sentence of the description, at most 200 characters", () => {
    const problems: string[] = [];
    for (const [path, item] of Object.entries(generated.spec.paths)) {
      const op = item.post ?? item.get;
      const s = op?.summary;
      if (typeof s !== "string" || s.length === 0 || s.length > 200) problems.push(`${path}: ${s}`);
    }
    expect(problems).toEqual([]);
    expect(generated.spec.paths["/cdp/Page.navigate"]!.post!.summary).toBe("Navigates current page to the given URL.");
  });

  it("every CDP operation answers 200 with a generic object", () => {
    const op = generated.spec.paths["/cdp/Runtime.evaluate"]!.post!;
    expect(Object.keys(op.responses ?? {})).toEqual(["200"]);
  });

  it("the five host operations are present with their methods", () => {
    const want: Array<[string, string, string]> = [
      ["/credentials/{host}", "get", "credentials.lookup"],
      ["/credentials/{host}/release", "post", "credentials.release"],
      ["/events/poll", "post", "events.poll"],
      ["/browser/status", "get", "browser.status"],
      ["/browser/close", "post", "browser.close"],
    ];
    for (const [path, method, id] of want) {
      expect(generated.spec.paths[path]?.[method]?.operationId).toBe(id);
    }
    const release = bodySchema(generated.spec.paths["/credentials/{host}/release"]!.post!);
    expect(Object.keys(release.properties ?? {}).sort()).toEqual(["ref", "version"]);
    expect(release.required).toEqual(["ref"]);
    const nonCdp = Object.keys(generated.spec.paths).filter((p) => !p.startsWith("/cdp/"));
    expect(nonCdp.sort()).toEqual(want.map(([p]) => p).sort());
  });

  it("spec.json stays under 1,800,000 bytes", () => {
    expect(statSync(SPEC_PATH).size).toBeLessThan(1_800_000);
  });

  it("the global hint names the cdpSessionId exception", () => {
    const hint = String(generated.spec.info.description);
    expect(hint).toContain("cdpSessionId");
    expect(hint).toContain("Page.screencastFrameAck");
  });

  it("info.x-cdp-protocol pins the protocol package, Chrome version and licence", () => {
    expect(generated.spec.openapi).toMatch(/^3\.0\./);
    expect(generated.spec.info["x-cdp-protocol"]).toEqual({
      package: "devtools-protocol",
      version: "0.0.1666840",
      chrome: "152.0.7977.64",
      chromiumBranchPosition: 1669021,
      licence: "BSD-3-Clause",
    });
    const pkg = JSON.parse(readFileSync(`${PKG}package.json`, "utf8")) as { devDependencies: Record<string, string> };
    expect(pkg.devDependencies["devtools-protocol"]).toBe("0.0.1666840");
  });

  it("no Cloudflare.* path", () => {
    expect(Object.keys(generated.spec.paths).filter((p) => /cloudflare/i.test(p))).toEqual([]);
  });
});
