#!/usr/bin/env node
// Generate the browser provider's CDP surface from the pinned
// `devtools-protocol` package (plan 2026-12-08-browser-provider §2.5, §2.6):
//
//   src/spec.json                     OpenAPI 3.0: POST /cdp/<Domain.method> for
//                                     every command not marked deprecated, plus
//                                     the host operations of scripts/host-ops.json
//   src/cdp/redaction.generated.json  for every event and command return, the
//                                     JSON paths that reach a header, cookie or
//                                     raw header/cookie text value
//
// Run with `pnpm --filter @local/providers-browser build:spec`. The
// spec-generation test regenerates both in memory and compares them with the
// committed files, so never edit either by hand.

import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);

export const PROTOCOL_PIN = Object.freeze({
  package: "devtools-protocol",
  version: "0.0.1666840",
  chrome: "152.0.7977.64",
  chromiumBranchPosition: 1669021,
  licence: "BSD-3-Clause",
});

// Deprecated commands still work in Chrome (the A4 spike saw
// Network.setRequestInterception accepted). These are on the surface anyway,
// marked deprecated, so the surface review can deny them by name. Keep in sync
// with NEVER_ELICITABLE and DENIED_ORDINARY in src/cdp/policy.ts (the
// spec-generation and surface-policy tests check both directions).
export const DEPRECATED_KEPT_FOR_POLICY = Object.freeze([
  "Network.continueInterceptedRequest",
  "Network.getAllCookies",
  "Network.setRequestInterception",
  "Page.deleteCookie",
  "Security.handleCertificateError",
  "Security.setOverrideCertificateErrors",
  "Target.sendMessageToTarget",
]);

// Redaction leaves (§2.6). A path reaching one of these types is listed with
// the kind the redactor applies there.
const LEAF_KINDS = Object.freeze({
  "Network.Headers": "headers",
  "Network.Cookie": "cookie",
  "Network.CookieParam": "cookie",
  "CacheStorage.Header": "headerEntry",
  "Fetch.HeaderEntry": "headerEntry",
  "Preload.PrerenderMismatchedHeaders": "mismatchedHeader",
  "Network.DeviceBoundSession": "deviceBoundSession",
  "Network.ChallengeEventDetails": "challenge",
});

// The §2.6 types. Each one either is a leaf above or contains one; the
// generator checks that, so a re-vendor that changes their shape fails here.
export const LISTED_TYPES = Object.freeze([
  "Network.Headers",
  "Network.Request",
  "Network.Response",
  "Network.WebSocketRequest",
  "Network.WebSocketResponse",
  "Network.Cookie",
  "Network.CookieParam",
  "Network.AssociatedCookie",
  "Network.BlockedSetCookieWithReason",
  "Network.ExemptedSetCookieWithReason",
  "Network.SignedExchangeHeader",
  "Network.DeviceBoundSession",
  "CacheStorage.Header",
  "Fetch.HeaderEntry",
  "Preload.PrerenderMismatchedHeaders",
  "Audits.CookieIssueDetails",
  "Network.ChallengeEventDetails",
]);

export const RAW_TEXT_PROPERTIES = Object.freeze(["headersText", "requestHeadersText", "rawCookieLine", "cookieLine"]);

const PRIMITIVES = new Set(["string", "integer", "number", "boolean"]);

export function loadProtocol() {
  const pkg = JSON.parse(readFileSync(require.resolve("devtools-protocol/package.json"), "utf8"));
  if (pkg.version !== PROTOCOL_PIN.version) {
    throw new Error(`devtools-protocol ${pkg.version} installed; the pin is ${PROTOCOL_PIN.version}`);
  }
  const domains = [];
  for (const f of ["browser_protocol.json", "js_protocol.json"]) {
    domains.push(...JSON.parse(readFileSync(require.resolve(`devtools-protocol/json/${f}`), "utf8")).domains);
  }
  return domains;
}

export function loadHostOps() {
  return JSON.parse(readFileSync(resolve(__dirname, "host-ops.json"), "utf8"));
}

/** First sentence of a protocol description, whitespace collapsed, at most 200 characters. */
export function firstSentence(text, fallback) {
  const flat = String(text ?? "").replace(/\s+/g, " ").trim();
  if (flat === "") return fallback;
  const m = flat.match(/^.*?[.!?](?=\s|$)/);
  const s = m ? m[0] : flat;
  return s.length <= 200 ? s : `${s.slice(0, 199)}…`;
}

function flat(text) {
  return String(text ?? "").replace(/\s+/g, " ").trim();
}

function qualify(domain, ref) {
  return ref.includes(".") ? ref : `${domain}.${ref}`;
}

function typeLabel(domain, p) {
  if (p.$ref) return qualify(domain, p.$ref);
  if (p.type === "array") return `array of ${p.items ? typeLabel(domain, p.items) : "any"}`;
  return p.type ?? "any";
}

/** Parameter schema: primitives kept; $ref and complex types become {} with the type name in the description. */
function paramSchema(domain, p) {
  const desc = flat(p.description);
  if (!p.$ref && PRIMITIVES.has(p.type)) {
    const s = { type: p.type };
    if (Array.isArray(p.enum)) s.enum = [...p.enum];
    if (desc) s.description = desc;
    return s;
  }
  const label = typeLabel(domain, p);
  return { description: desc ? `${label}. ${desc}` : label };
}

const SESSION_ID_SCHEMA = Object.freeze({
  type: "string",
  maxLength: 64,
  description:
    "CDP session to send the command on (from Target.attachToTarget with flatten: true). Omit for the browser session.",
});

// A command with its own `sessionId` parameter (Page.screencastFrameAck's
// frame number, Target.detachFromTarget, Target.sendMessageToTarget) keeps it;
// its routing key is then `cdpSessionId` (src/cdp/policy.ts routingSessionKey).
export const ALT_ROUTING_KEY = "cdpSessionId";

function commandOperation(domain, c) {
  const name = `${domain}.${c.name}`;
  const properties = {};
  for (const p of c.parameters ?? []) {
    if (p.name === ALT_ROUTING_KEY) throw new Error(`${name}: a parameter is named ${ALT_ROUTING_KEY}`);
    properties[p.name] = paramSchema(domain, p);
  }
  const routingKey = Object.hasOwn(properties, "sessionId") ? ALT_ROUTING_KEY : "sessionId";
  properties[routingKey] = { ...SESSION_ID_SCHEMA };
  const required = (c.parameters ?? []).filter((p) => !p.optional).map((p) => p.name);
  const bodySchema = { type: "object", properties };
  if (required.length > 0) bodySchema.required = required;

  const returns = {};
  for (const p of c.returns ?? []) returns[p.name] = paramSchema(domain, p);
  const resultSchema = { type: "object" };
  if (Object.keys(returns).length > 0) resultSchema.properties = returns;

  const op = {
    operationId: `cdp.${name}`,
    summary: firstSentence(c.description, `CDP command ${name}.`),
  };
  const description = flat(c.description);
  if (description && description !== op.summary) op.description = description;
  if (c.deprecated) op.deprecated = true;
  op.requestBody = {
    required: required.length > 0,
    content: { "application/json": { schema: bodySchema } },
  };
  op.responses = {
    200: {
      description: "The command's result, redacted.",
      content: {
        "application/json": {
          schema: { type: "object", properties: { result: resultSchema } },
        },
      },
    },
  };
  return op;
}

export function buildSpec(domains, hostOps) {
  const keep = new Set(DEPRECATED_KEPT_FOR_POLICY);
  const paths = {};
  for (const d of domains) {
    for (const c of d.commands ?? []) {
      const name = `${d.domain}.${c.name}`;
      if (c.deprecated && !keep.has(name)) continue;
      if (/^cloudflare\./i.test(name)) throw new Error(`${name}: Cloudflare.* never goes on the surface`);
      paths[`/cdp/${name}`] = { post: commandOperation(d.domain, c) };
    }
  }
  for (const name of keep) {
    if (!paths[`/cdp/${name}`]) throw new Error(`${name} is kept for policy but is not in the protocol`);
  }
  for (const [path, item] of Object.entries(hostOps.paths)) {
    if (path.startsWith("/cdp/") || paths[path]) throw new Error(`host op path ${path} collides with a CDP path`);
    paths[path] = item;
  }
  return {
    openapi: "3.0.3",
    info: {
      ...hostOps.info,
      "x-cdp-protocol": { ...PROTOCOL_PIN },
    },
    paths,
  };
}

function indexTypes(domains) {
  const types = new Map();
  for (const d of domains) for (const t of d.types ?? []) types.set(`${d.domain}.${t.id}`, { domain: d.domain, t });
  return types;
}

/** Types that are a leaf or reach one (or a raw-text string property). */
function sensitiveTypes(types) {
  const sensitive = new Set(Object.keys(LEAF_KINDS));
  const raw = new Set(RAW_TEXT_PROPERTIES);
  const propReaches = (domain, p) => {
    if (p.name && p.type === "string" && raw.has(p.name)) return true;
    if (p.$ref) return sensitive.has(qualify(domain, p.$ref));
    if (p.type === "array" && p.items) return propReaches(domain, p.items);
    return false;
  };
  let changed = true;
  while (changed) {
    changed = false;
    for (const [name, { domain, t }] of types) {
      if (sensitive.has(name)) continue;
      const props = t.properties ?? [];
      if (props.some((p) => propReaches(domain, p)) || (t.type === "array" && t.items && propReaches(domain, t.items))) {
        sensitive.add(name);
        changed = true;
      }
    }
  }
  return sensitive;
}

export function buildRedactionTable(domains) {
  const types = indexTypes(domains);
  const sensitive = sensitiveTypes(types);
  const raw = new Set(RAW_TEXT_PROPERTIES);
  for (const name of LISTED_TYPES) {
    if (!types.has(name)) throw new Error(`listed type ${name} is not in the protocol`);
    if (!sensitive.has(name)) throw new Error(`listed type ${name} reaches no redaction leaf`);
  }

  const walkValue = (domain, p, path, out, stack) => {
    if (p.name && p.type === "string" && raw.has(p.name)) {
      out.push({ path, kind: "text" });
      return;
    }
    if (p.$ref) {
      walkType(qualify(domain, p.$ref), path, out, stack);
      return;
    }
    if (p.type === "array" && p.items) walkValue(domain, { ...p.items, name: undefined }, [...path, "[]"], out, stack);
  };
  const walkType = (name, path, out, stack) => {
    if (LEAF_KINDS[name]) {
      out.push({ path, kind: LEAF_KINDS[name] });
      return;
    }
    if (!sensitive.has(name)) return;
    if (stack.has(name)) throw new Error(`recursive type ${name} reaches a redaction leaf; the path table cannot cover it`);
    const { domain, t } = types.get(name);
    stack.add(name);
    for (const p of t.properties ?? []) walkValue(domain, p, [...path, p.name], out, stack);
    if (t.type === "array" && t.items) walkValue(domain, { ...t.items, name: undefined }, [...path, "[]"], out, stack);
    stack.delete(name);
  };
  const walkList = (domain, params) => {
    const out = [];
    for (const p of params ?? []) walkValue(domain, p, [p.name], out, new Set());
    return out;
  };

  const events = {};
  const commands = {};
  const knownEvents = [];
  for (const d of domains) {
    for (const e of d.events ?? []) {
      knownEvents.push(`${d.domain}.${e.name}`);
      const out = walkList(d.domain, e.parameters);
      if (out.length > 0) events[`${d.domain}.${e.name}`] = out;
    }
    for (const c of d.commands ?? []) {
      const out = walkList(d.domain, c.returns);
      if (out.length > 0) commands[`${d.domain}.${c.name}`] = out;
    }
  }
  return {
    protocol: { ...PROTOCOL_PIN },
    listedTypes: [...LISTED_TYPES],
    rawTextProperties: [...RAW_TEXT_PROPERTIES],
    events,
    commands,
    knownEvents,
  };
}

export function generate() {
  const domains = loadProtocol();
  return { spec: buildSpec(domains, loadHostOps()), redaction: buildRedactionTable(domains) };
}

export function serialise(value) {
  return `${JSON.stringify(value, null, 1)}\n`;
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const { spec, redaction } = generate();
  writeFileSync(resolve(__dirname, "..", "src", "spec.json"), serialise(spec));
  writeFileSync(resolve(__dirname, "..", "src", "cdp", "redaction.generated.json"), serialise(redaction));
  console.log(`spec.json: ${Object.keys(spec.paths).length} paths; redaction: ${Object.keys(redaction.events).length} events, ${Object.keys(redaction.commands).length} command returns`);
}
