// No-binding parity (Papers Please phase 2, Card 1; integration design §3.3,
// tests C4, C10, C11). With no `APPROVALS` binding the scaffold must behave
// byte for byte as it did before the approval gate existed. The goldens under
// __golden__/parity/ were recorded from the tree before any gate code landed
// (`UPDATE_GOLDEN=1`) and are never re-recorded: a change that alters them
// alters the no-binding behaviour. `UPDATE_GOLDEN=1` writes the goldens and
// then FAILS every test that wrote one, so a re-record can never pass
// silently: unset it and review the golden diff.
//
// The agent's real init() builds the MCP server and a real MCP client talks
// to it over an in-memory transport (harness from run-guard-execute.test.ts);
// the codemode sandbox string is evaluated in Node. Only `fetch`, the token
// broker and the client's answer to the dialog are fakes.

import { describe, it, expect, vi, afterEach } from "vitest";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { FakeD1 } from "../staging/__tests__/__fixtures__/fake-d1";
import { FakeR2 } from "../staging/__tests__/__fixtures__/fake-r2";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { DynamicWorkerExecutor } from "@cloudflare/codemode";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { createProviderMcpAgent } from "../mcp-agent-factory";
import type { ApiProvider } from "../api-provider";

const GOLDEN_DIR = fileURLToPath(new URL("./__golden__/parity/", import.meta.url));
const REPO_ROOT = fileURLToPath(new URL("../../../../", import.meta.url));

/** Compares `actual` with the golden file byte for byte. With
 *  `UPDATE_GOLDEN=1` it (re)writes the golden and then fails the test: the
 *  one-off recording ran before any approval-gate code landed, and a
 *  re-record must never turn a parity break green unseen. */
function expectGolden(name: string, actual: string): void {
  const file = join(GOLDEN_DIR, name);
  if (process.env.UPDATE_GOLDEN === "1") {
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, actual, "utf8");
    // Soft: every golden of the test is written, and the test still fails.
    expect.soft(false, `golden ${name} re-recorded; unset UPDATE_GOLDEN and review the diff`).toBe(true);
    return;
  }
  expect(existsSync(file), `golden ${name} is missing`).toBe(true);
  const golden = readFileSync(file);
  expect(actual).toBe(golden.toString("utf8"));
  expect(Buffer.from(actual, "utf8").equals(golden)).toBe(true);
}

const SPEC = {
  openapi: "3.0.0",
  info: { title: "Parity", version: "1" },
  paths: {
    "/things/{thingId}/delete": {
      post: {
        operationId: "deleteThing",
        summary: "Delete a thing",
        description: "Permanently deletes one thing.",
        parameters: [{ name: "thingId", in: "path", required: true, schema: { type: "string" } }],
        requestBody: {
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: {
                  reason: { type: "string", description: "Why it is deleted" },
                  notify: { type: "boolean" },
                },
              },
            },
          },
        },
        responses: {},
      },
    },
    "/things": { get: { operationId: "listThings", summary: "List things", responses: {} } },
  },
};

const provider = {
  name: "parity",
  displayName: "Parity",
  oauth: {} as never,
  apiBaseUrl: "https://parity.example",
  spec: SPEC,
  surfaceReview: {
    deleteThing: { decision: "elicit", category: "standard_write" },
    listThings: { decision: "allow", category: "standard_read" },
  },
} as unknown as ApiProvider;

const broker = { idFromName: (n: string) => n, get: () => ({ async getOrRefreshAccessToken() { return "AT"; } }) };

/** Evaluates the codemode-generated sandbox string in Node. A throw comes
 *  back as `{ error }`, the shape DynamicWorkerExecutor returns. */
function stubExecutorWithNodeEval() {
  vi.spyOn(DynamicWorkerExecutor.prototype, "execute").mockImplementation(async function (
    code: string,
    providersOrFns: unknown,
  ) {
    const providers = Array.isArray(providersOrFns)
      ? (providersOrFns as Array<{ name: string; fns: Record<string, (...a: unknown[]) => Promise<unknown>> }>)
      : [];
    const fn = new Function(...providers.map((p) => p.name), `"use strict"; return (${code})();`) as (
      ...a: unknown[]
    ) => Promise<unknown>;
    try {
      return { result: await fn(...providers.map((p) => p.fns)) };
    } catch (e) {
      return { result: undefined, error: e instanceof Error ? e.message : String(e) };
    }
  } as never);
}

/** Upstream stand-in: records every request; none should reach it here. */
function stubUpstream(): string[] {
  const sent: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: unknown, init?: RequestInit) => {
      sent.push(`${init?.method ?? "GET"} ${new URL(String(url)).pathname}`);
      return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
    }),
  );
  return sent;
}

/** Collects the AUDIT lines written to console.log, `ts` removed. */
function captureAudit(): Array<Record<string, unknown>> {
  const lines: Array<Record<string, unknown>> = [];
  vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => {
    const s = a.map(String).join(" ");
    if (!s.startsWith("AUDIT ")) return;
    const { ts: _ts, ...rest } = JSON.parse(s.slice("AUDIT ".length)) as Record<string, unknown>;
    lines.push(rest);
  });
  return lines;
}

/** The agent's real init() with NO `APPROVALS` in env, and a real MCP client
 *  that does (`elicitation: {}`) or does not declare elicitation. The client
 *  declines every dialog and records its params. */
async function connect(opts: { elicitation: boolean; staging?: boolean }) {
  const AgentClass = createProviderMcpAgent(provider);
  // biome-ignore lint/suspicious/noExplicitAny: Object.create skips the DurableObject constructor
  const agent = Object.create(AgentClass.prototype) as any;
  agent.env = {
    LOADER: {},
    DEPLOYMENT_NAME: "parity-deployment",
    TOKEN_BROKER: broker,
    // The staging-bound shape Gmail and Xero deploy with.
    ...(opts.staging
      ? {
          STAGING_D1: new FakeD1() as unknown as D1Database,
          STAGING_R2: new FakeR2() as unknown as R2Bucket,
          STAGING_UPLOAD_ORIGIN: "https://upload.parity.example",
        }
      : {}),
  };
  agent.props = { userId: "u1", refreshToken: "RT" };
  const store = new Map<string, unknown>();
  const pending: Array<Promise<unknown>> = [];
  agent.ctx = {
    waitUntil: (p: Promise<unknown>) => void pending.push(p),
    storage: { get: async (k: string) => store.get(k), put: async (k: string, v: unknown) => void store.set(k, v) },
  };
  await agent.init();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await agent.server.connect(serverTransport);
  const client = new Client(
    { name: "parity-client", version: "1.0" },
    { capabilities: opts.elicitation ? { elicitation: {} } : {} },
  );
  const dialogs: Array<{ message: string; requestedSchema: unknown; params: unknown }> = [];
  if (opts.elicitation) {
    client.setRequestHandler(ElicitRequestSchema, async (req) => {
      const p = req.params as { message: string; requestedSchema?: unknown };
      dialogs.push({ message: p.message, requestedSchema: p.requestedSchema, params: req.params });
      return { action: "decline" };
    });
  }
  await client.connect(clientTransport);
  return {
    client,
    dialogs,
    flushAudit: async () => {
      await Promise.all(pending);
    },
    close: async () => {
      await client.close();
      await agent.server.close();
    },
  };
}

const GATED_CALL = `async () => {
  return await codemode.request({ method: "POST", path: "/things/t-1/delete", body: { reason: "cleanup", notify: true } });
}`;

const C4 = "REFUTED: with no binding, behaviour is byte-identical to today's (existing elicit tests unchanged)";
const C10 =
  "REFUTED: with no binding, a client without elicitation gets the same unsupported denial, envelope and audit line as today, and a form-capable client gets the same dialog bytes; tools/list, the docs enum, the compact description and ACCESS: lines are unchanged";
const C11 =
  "REFUTED: the scaffold and every app build, typecheck and pass their tests with no Papers Please Worker deployed and no Papers Please server package installed";

describe("C4/C10 no-binding parity (scaffold)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it(`${C10} [tools/list and the docs enum]`, async () => {
    const { client, close } = await connect({ elicitation: true });
    const { tools } = await client.listTools();
    const names = tools.map((t) => t.name);
    expect(names).not.toContain("await_approval");
    const docs = tools.find((t) => t.name === "docs") as unknown as { inputSchema: { properties: { section: { enum: string[] } } } };
    expect(docs.inputSchema.properties.section.enum).not.toContain("approvals");
    expectGolden("tools-list.json", `${JSON.stringify(tools, null, 2)}\n`);
    await close();
  });

  it(`${C10} [client without elicitation: unsupported denial, envelope and audit line]`, async () => {
    stubExecutorWithNodeEval();
    const audit = captureAudit();
    const sent = stubUpstream();
    const { client, flushAudit, close } = await connect({ elicitation: false });
    const res = await client.callTool({ name: "execute", arguments: { code: GATED_CALL } });
    await flushAudit();
    expect(sent).toEqual([]);
    expectGolden("unsupported.json", `${JSON.stringify({ toolResult: res, audit }, null, 2)}\n`);
    await close();
  });

  it(`${C10} [form-capable client: the same elicitation/create message and requestedSchema]`, async () => {
    stubExecutorWithNodeEval();
    captureAudit();
    const sent = stubUpstream();
    const { client, dialogs, close } = await connect({ elicitation: true });
    await client.callTool({ name: "execute", arguments: { code: GATED_CALL } });
    expect(sent).toEqual([]);
    expect(dialogs).toHaveLength(1);
    const d = dialogs[0]!;
    expectGolden(
      "form-dialog.txt",
      `${d.message}\n\n--- requestedSchema ---\n${JSON.stringify(d.requestedSchema)}\n`,
    );
    await close();
  });

  it(`${C10} [form-capable client: full elicitation/create params, tool result and audit lines]`, async () => {
    stubExecutorWithNodeEval();
    const audit = captureAudit();
    const sent = stubUpstream();
    const { client, dialogs, flushAudit, close } = await connect({ elicitation: true });
    const res = await client.callTool({ name: "execute", arguments: { code: GATED_CALL } });
    await flushAudit();
    expect(sent).toEqual([]);
    expect(dialogs).toHaveLength(1);
    expectGolden(
      "form-path.json",
      `${JSON.stringify({ elicitParams: dialogs[0]!.params, toolResult: res, audit }, null, 2)}\n`,
    );
    await close();
  });

  it(`${C10} [tools/list with the staging binding, as Gmail and Xero deploy]`, async () => {
    const { client, close } = await connect({ elicitation: true, staging: true });
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name)).toContain("register_file_handle");
    expect(tools.map((t) => t.name)).not.toContain("await_approval");
    expectGolden("tools-list-staging.json", `${JSON.stringify(tools, null, 2)}\n`);
    await close();
  });

  it(`${C10} [the annotated spec served to search, whole]`, async () => {
    stubExecutorWithNodeEval();
    const { client, close } = await connect({ elicitation: true });
    const res = (await client.callTool({
      name: "search",
      arguments: { code: "async () => await codemode.spec()" },
    })) as { isError?: boolean; content: Array<{ text?: string }> };
    expect(res.isError).not.toBe(true);
    expectGolden("search-spec.json", `${JSON.stringify(res, null, 2)}\n`);
    await close();
  });

  for (const staging of [false, true]) {
    const suffix = staging ? "-staging" : "";
    it(`${C10} [docs tool, every section, and the codemode://docs resource${staging ? ", staging bound" : ""}]`, async () => {
      const { client, close } = await connect({ elicitation: true, staging });
      const full = (await client.callTool({ name: "docs", arguments: {} })) as { content: Array<{ text?: string }> };
      const fullText = full.content.map((c) => c.text ?? "").join("");
      const { tools } = await client.listTools();
      const docsTool = tools.find((t) => t.name === "docs") as unknown as {
        inputSchema: { properties: { section: { enum: string[] } } };
      };
      const sections: Record<string, unknown> = {};
      for (const section of docsTool.inputSchema.properties.section.enum) {
        sections[section] = await client.callTool({ name: "docs", arguments: { section } });
      }
      const resource = await client.readResource({ uri: "codemode://docs" });
      expect(resource.contents).toHaveLength(1);
      expect((resource.contents[0] as { text?: string }).text).toBe(fullText);
      expectGolden(`docs-tool${suffix}.md`, fullText);
      expectGolden(`docs-sections${suffix}.json`, `${JSON.stringify({ sections, resource }, null, 2)}\n`);
      await close();
    });
  }

  it(C4, async () => {
    // The existing elicit suites (elicit-run, approval-dialog, run-guard-*,
    // the provider dialog tests) run unchanged in `pnpm test`; this pins the
    // one end-to-end property they share: with no binding, a form-capable
    // client is asked once in-band and a decline sends nothing upstream.
    stubExecutorWithNodeEval();
    captureAudit();
    const sent = stubUpstream();
    const { client, dialogs, close } = await connect({ elicitation: true });
    const res = (await client.callTool({ name: "execute", arguments: { code: GATED_CALL } })) as {
      content: Array<{ text?: string }>;
    };
    expect(dialogs).toHaveLength(1);
    expect(sent).toEqual([]);
    expect(res.content.map((c) => c.text ?? "").join("")).not.toContain("approval_pending");
    await close();
  });
});

// ── C11, static part ───────────────────────────────────────────────────────
// No Papers Please module other than the contract is named anywhere under
// packages/ or apps/; the contract's inner package name is never imported;
// only the scaffold's own sources name the contract (apps and providers reach
// it through @local/scaffold); only packages/scaffold depends on it, in every
// package.json and in pnpm-lock.yaml's importers. Both the state before Card 0
// (no dependency at all) and after it (the scaffold's one vendored
// dependency) pass. The dynamic part of C11 is the gate itself: `pnpm test`
// and `pnpm typecheck` pass with no Papers Please Worker.
//
// This file names the packages only through the constants below, so its own
// text never matches the scan.

const PP = "@papers" + "-please";
const VB = "@victor" + "-bajanov";
const CONTRACT = `${PP}/contract`;
const VENDORED_SPECIFIER = /^file:(?:\.\.\/)+vendor\/victor-bajanov-contract-\d+\.\d+\.\d+\.tgz$/;
const SOURCE_EXT = /\.(?:[cm]?[jt]s|[jt]sx)$/;
/** Build output and caches, skipped only directly under a package root. */
const BUILD_DIRS = new Set(["dist", ".wrangler", "coverage", ".turbo"]);
const QUOTES = new Set(['"', "'", "`"]);
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\-]/g, "\\$&");
/** A Papers Please scoped name (either scope), with the character before it and
 *  the rest of the name (path segments included). */
const SCOPED = new RegExp(`([\\s\\S]?)(${esc(PP)}|${esc(VB)})/([\\w.\\-/]*)`, "g");
/** A quoted string that reaches Papers Please sources by path. */
const PATH_REF = new RegExp(`(["'\`])[^"'\`\\n]*(?<!@)${esc(PP.slice(1))}/[^"'\`\\n]*\\1`, "g");

interface Walk {
  sources: string[];
  manifests: string[];
  symlinks: string[];
}

function walk(root: string): Walk {
  const out: Walk = { sources: [], manifests: [], symlinks: [] };
  const visit = (dir: string) => {
    const isPackageRoot = existsSync(join(dir, "package.json"));
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const abs = join(dir, entry.name);
      const rel = relative(root, abs).split(sep).join("/");
      if (entry.name === "node_modules") continue;
      if (entry.isSymbolicLink()) out.symlinks.push(rel);
      else if (entry.isDirectory()) {
        if (!(isPackageRoot && BUILD_DIRS.has(entry.name))) visit(abs);
      } else if (entry.isFile()) {
        if (entry.name === "package.json") out.manifests.push(rel);
        else if (SOURCE_EXT.test(entry.name)) out.sources.push(rel);
      }
    }
  };
  for (const top of ["packages", "apps"]) visit(join(root, top));
  out.manifests.push("package.json");
  return out;
}

/** C11 problems in one source file's text (`file` is repo-relative). */
function sourceViolations(file: string, text: string): string[] {
  const out: string[] = [];
  const inScaffold = file.startsWith("packages/scaffold/src/");
  for (const m of text.matchAll(SCOPED)) {
    const name = `${m[2]}/${m[3]}`;
    if (!inScaffold) out.push(`${file}: names ${name} outside packages/scaffold/src/`);
    else if (QUOTES.has(m[1]!) && name !== CONTRACT) out.push(`${file}: "${name}" is not exactly the contract`);
  }
  for (const m of text.matchAll(PATH_REF)) out.push(`${file}: ${m[0]} reaches Papers Please sources by path`);
  return out;
}

/** Every string under `v` (keys and values), for dependency blocks. */
function pairs(v: unknown, key = ""): Array<[string, string]> {
  if (typeof v === "string") return [[key, v]];
  if (Array.isArray(v)) return v.flatMap((x) => pairs(x, key));
  if (v && typeof v === "object") {
    return Object.entries(v).flatMap(([k, x]) => [[k, ""] as [string, string], ...pairs(x, k)]);
  }
  return [];
}

const DEP_BLOCKS = [
  "dependencies",
  "devDependencies",
  "peerDependencies",
  "optionalDependencies",
  "bundledDependencies",
  "bundleDependencies",
  "overrides",
  "resolutions",
  "pnpm",
];
const NAMES_PP = new RegExp(`${esc(PP.slice(1))}|${esc(VB.slice(1))}`);

/** C11 problems in one package.json. */
function manifestViolations(file: string, json: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const block of DEP_BLOCKS) {
    for (const [k, v] of pairs(json[block])) {
      if (!NAMES_PP.test(k) && !NAMES_PP.test(v)) continue;
      if (v === "" && k === CONTRACT && block === "dependencies") continue; // the key itself; value checked below
      const allowed =
        file === "packages/scaffold/package.json" &&
        block === "dependencies" &&
        k === CONTRACT &&
        (VENDORED_SPECIFIER.test(v) || /^\d+\.\d+\.\d+$/.test(v));
      if (!allowed) out.push(`${file}: ${block} ${JSON.stringify(k)}: ${JSON.stringify(v)}`);
    }
  }
  return out;
}

/** C11 problems in pnpm-lock.yaml: no Papers Please package but the
 *  contract, and only the packages/scaffold importer depends on it. */
function lockfileViolations(text: string): string[] {
  const out: string[] = [];
  let section = "";
  let importer = "";
  text.split("\n").forEach((line, i) => {
    const at = `pnpm-lock.yaml:${i + 1}`;
    if (/^\S/.test(line)) {
      section = line.replace(/:.*$/, "");
      importer = "";
    } else if (section === "importers" && /^ {2}\S/.test(line)) {
      importer = line.trim().replace(/:$/, "").replace(/^'(.*)'$/, "$1");
    }
    for (const m of line.matchAll(SCOPED)) {
      const pkg = /^[\w.-]*/.exec(m[3]!)![0];
      if (pkg !== "contract") out.push(`${at}: names ${m[2]}/${pkg}`);
    }
    if (new RegExp(`(?<!@)${esc(PP.slice(1))}`).test(line)) out.push(`${at}: names Papers Please unscoped`);
    if (section === "importers" && importer !== "packages/scaffold" && NAMES_PP.test(line)) {
      out.push(`${at}: importer ${importer} depends on a Papers Please package`);
    }
  });
  return out;
}

const THIS_FILE = "packages/scaffold/src/__tests__/approval-parity.test.ts";

describe("C11 no Papers Please server package (static)", () => {
  it(`${C11} [source files, package.json files and pnpm-lock.yaml]`, () => {
    const w = walk(REPO_ROOT);
    // The walk really ran: a broken root or filter must not pass vacuously.
    expect(w.sources.length).toBeGreaterThan(100);
    expect(w.sources).toContain(THIS_FILE);
    expect(w.manifests).toContain("packages/scaffold/package.json");
    expect(w.manifests.length).toBeGreaterThan(5);
    // A symlink could lead the walk out of the repository or hide a file.
    expect(w.symlinks).toEqual([]);
    const problems = [
      ...w.sources.flatMap((f) => sourceViolations(f, readFileSync(join(REPO_ROOT, f), "utf8"))),
      ...w.manifests.flatMap((f) =>
        manifestViolations(f, JSON.parse(readFileSync(join(REPO_ROOT, f), "utf8")) as Record<string, unknown>),
      ),
      ...lockfileViolations(readFileSync(join(REPO_ROOT, "pnpm-lock.yaml"), "utf8")),
    ];
    expect(problems.sort()).toEqual([]);
  });

  it("the C11 check itself flags each forbidden form and allows the scaffold's contract dependency", () => {
    const S = "packages/scaffold/src/approval/client.ts";
    const P = "packages/providers/gmail/src/index.ts";
    const bad = (f: string, t: string) => sourceViolations(f, t).length > 0;
    // Allowed: the contract, by its alias, from the scaffold's sources.
    expect(bad(S, `import { APPROVAL_CONTRACT } from "${CONTRACT}";`)).toBe(false);
    expect(bad(S, `// the vendored ${VB}/contract tarball`)).toBe(false); // a comment, not a string
    // Every load form of another module, anywhere.
    for (const form of [
      `import x from "${PP}/approval";`,
      `export * from '${PP}/vault';`,
      `await import("${PP}/" + "approval");`,
      `require("${VB}/contract");`,
      `require.resolve("${PP}/approval");`,
      `vi.mock("${PP}/approval", () => ({}));`,
      `const m = "${PP}/approval"; await import(m);`,
      `import { a } from "${CONTRACT}/dist/display.js";`,
      `/// <reference types="${PP}/approval" />`,
    ]) {
      expect(bad(S, form), form).toBe(true);
      expect(bad(P, form), form).toBe(true);
    }
    // The contract itself, anywhere but the scaffold's sources, in any form.
    expect(bad(P, `import { X } from "${CONTRACT}";`)).toBe(true);
    expect(bad("apps/gmail/src/index.ts", `vi.mock("${CONTRACT}");`)).toBe(true);
    expect(bad(P, `// see ${CONTRACT}`)).toBe(true);
    // Sources by path.
    expect(bad(S, `import x from "../../../../${PP.slice(1)}/src/index";`)).toBe(true);
    expect(bad(S, `import x from "/home/u/${PP.slice(1)}/packages/approval/src/index";`)).toBe(true);

    // package.json: before Card 0 (nothing) and after it (the vendored alias).
    const scaffoldDeps = (v: string) => ({ dependencies: { zod: "^4.0.0", [CONTRACT]: v } });
    expect(manifestViolations("packages/scaffold/package.json", { dependencies: { zod: "^4.0.0" } })).toEqual([]);
    expect(
      manifestViolations("packages/scaffold/package.json", scaffoldDeps("file:../../vendor/victor-bajanov-contract-0.1.0.tgz")),
    ).toEqual([]);
    expect(manifestViolations("packages/scaffold/package.json", scaffoldDeps("0.1.0"))).toEqual([]);
    expect(manifestViolations("packages/scaffold/package.json", scaffoldDeps(`file:../../../${PP.slice(1)}/packages/contract`))).not.toEqual([]);
    expect(manifestViolations("packages/providers/gmail/package.json", scaffoldDeps("0.1.0"))).not.toEqual([]);
    expect(manifestViolations("packages/scaffold/package.json", { devDependencies: { [`${PP}/approval`]: "1.0.0" } })).not.toEqual([]);
    expect(manifestViolations("packages/scaffold/package.json", { dependencies: { "pp-approval": `npm:${PP}/approval@1.0.0` } })).not.toEqual([]);
    expect(manifestViolations("package.json", { pnpm: { overrides: { [`${VB}/contract`]: "1.0.0" } } })).not.toEqual([]);

    // pnpm-lock.yaml: Card 0's exact shape passes; another importer or package fails.
    const lock = (importer: string, extra = "") =>
      [
        "lockfileVersion: '9.0'",
        "importers:",
        "  .: {}",
        `  ${importer}:`,
        "    dependencies:",
        `      '${CONTRACT}':`,
        "        specifier: file:../../vendor/victor-bajanov-contract-0.1.0.tgz",
        `        version: '${VB}/contract@file:vendor/victor-bajanov-contract-0.1.0.tgz'`,
        "packages:",
        `  '${VB}/contract@file:vendor/victor-bajanov-contract-0.1.0.tgz':`,
        "    resolution: {integrity: sha512-x, tarball: file:vendor/victor-bajanov-contract-0.1.0.tgz}",
        extra,
        "snapshots:",
        `  '${VB}/contract@file:vendor/victor-bajanov-contract-0.1.0.tgz': {}`,
        "",
      ].join("\n");
    expect(lockfileViolations("lockfileVersion: '9.0'\nimporters:\n  .: {}\n")).toEqual([]);
    expect(lockfileViolations(lock("packages/scaffold"))).toEqual([]);
    expect(lockfileViolations(lock("packages/providers/gmail"))).not.toEqual([]);
    expect(lockfileViolations(lock("packages/scaffold", `  '${PP}/approval@1.0.0':`))).not.toEqual([]);
    expect(lockfileViolations(lock("packages/scaffold", `  ${PP.slice(1)}@file:../${PP.slice(1)}:`))).not.toEqual([]);
  });
});
