// PP-C12 — The request and display digests: pinned vectors and field-boundary shifts
// (Papers Please phase 2, plan Card 10; integration design §4.5, §9.2 C12).
//
// Attacker: sandbox code (a prompt-injected model) that got ONE request
//   approved and wants the once-grant to authorise a DIFFERENT request: it
//   looks for two requests with the same `requestDigest` (or two approval
//   pages with the same `displayDigest`). Second attacker: a refactor that
//   silently changes the encoding, so every outstanding grant stops redeeming
//   (or, worse, two encoders drift apart and only one side is checked).
// Precondition: none; these are the pure encoders (`approval/digest.ts` and
//   the contract's own `displayDigestHex`) plus `approvalDigestFields`, the
//   handler's mapping from a request to the digested fields.
// Payloads: every adjacent field pair shifted by one character ("ab","c" vs
//   "a","bc"); a query value that spells a second pair; absent vs empty
//   optionals; one multipart part posing as two; text segments posing as a
//   file segment; a staged file swapped for another with the same 48-bit audit
//   `fileRef`, byte length and content type; a lone surrogate standing in for
//   U+FFFD; a byte length above 2^32 with its halves swapped.
// Control: every field is length-prefixed and every variant tagged, so the
//   encoding is injective; staged files are bound by the full SHA-256 of the
//   file handle; lone surrogates are refused; the vectors below are pinned.
//
// Pre-fix reasoning: an encoder that joined fields (`deployment + operationId
// + …`, or JSON without a canonical order) would give ("ab","c") and
// ("a","bc") the same digest, so the shift probes fail against it. The plan's
// first staged-file binding (decision 4: `fileRef`, length, content type)
// gives the swapped-file pair the same digest fields; the orchestrator ruling
// of 2026-11-23 (handle SHA-256) is what makes that probe pass. The pinned
// vectors come from `approval/__tests__/fixtures/digest-vectors.json` (an
// independent Python encoder); three are repeated here as literals and all
// are re-derived by the reference encoder in this file, which is written from
// the grammar text, not from `digest.ts`.
//
// Mutation-checked (in memory, production files untouched): removing the
// length prefix fails the vector, reference-encoder and ambiguity probes;
// binding staged files by the audit `fileRef` fails the swapped-file probe.
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { displayDigestHex as contractDisplayDigestHex, type Display } from "@papers-please/contract";
import {
  canonicalRequestBytes,
  displayDigestHex,
  idempotencyKeyOf,
  requestDigestHex,
  sessionRefOf,
  type DigestBody,
  type RequestDigestFields,
} from "../../approval";
import { approvalDigestFields } from "../../request-handler";
import { mintFileHandle, mintToken } from "../../staging/tokens";

// ---------------------------------------------------------------------------
// Reference encoder, from the grammar (number arrays, no shared code).
// ---------------------------------------------------------------------------
const utf8 = (s: string): number[] => [...new TextEncoder().encode(s)];
const u32 = (n: number): number[] => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
const lpb = (b: number[]): number[] => [...u32(b.length), ...b];
const lp = (s: string): number[] => lpb(utf8(s));
const opt = (s: string | undefined): number[] => (s === undefined ? [0] : [1, ...lp(s)]);
const u64 = (n: number): number[] => [...u32(Math.floor(n / 2 ** 32)), ...u32(n % 2 ** 32)];

type AnyPart = { name: string; filename?: string; contentType?: string; value?: string; bodyBase64?: string; file?: AnyFile };
type AnyFile = { fileRef: string; byteLength: number; contentType: string; encoding: string };
const refPart = (p: AnyPart): number[] => [
  ...lp(p.name), ...opt(p.filename), ...opt(p.contentType), ...opt(p.value), ...opt(p.bodyBase64),
];
const refFile = (f: AnyFile): number[] => [...lp(f.fileRef), ...u64(f.byteLength), ...lp(f.contentType), ...lp(f.encoding)];

function refBody(b: DigestBody): number[] {
  switch (b.kind) {
    case "none": return [0];
    case "json": return [1, ...lp(b.text)];
    case "raw": return [2, ...lpb([...b.bytes])];
    case "multipart": return [3, ...u32(b.parts.length), ...b.parts.flatMap(refPart)];
    case "composed":
      return [4, ...u32(b.segments.length), ...b.segments.flatMap((s) =>
        s.kind === "text" ? [1, ...lpb([...s.bytes])] : [2, ...refFile(s)])];
    case "staged-multipart":
      return [5, ...u32(b.parts.length), ...b.parts.flatMap((p) =>
        [...refPart(p), ...(p.file === undefined ? [0] : [1, ...refFile(p.file)])])];
  }
}

function refBytes(f: RequestDigestFields): Uint8Array {
  const pairs = Object.entries(f.query ?? {})
    .filter(([, v]) => v !== undefined)
    .map(([k, v]) => [k, String(v)] as const)
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  const multipart = f.body.kind === "multipart" || f.body.kind === "staged-multipart";
  return Uint8Array.from([
    ...lp("codemode-request-v1"), ...lp(f.deployment), ...lp(f.operationId), ...lp(f.method), ...lp(f.path),
    ...u32(pairs.length), ...pairs.flatMap(([k, v]) => [...lp(k), ...lp(v)]),
    ...lp(multipart ? "multipart/form-data" : (f.contentType ?? "")),
    ...refBody(f.body),
  ]);
}

async function sha256Hex(bytes: Uint8Array | string): Promise<string> {
  const b = typeof bytes === "string" ? new TextEncoder().encode(bytes) : bytes;
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", b));
  return Array.from(d, (x) => x.toString(16).padStart(2, "0")).join("");
}
const unhex = (h: string): Uint8Array => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
const text = (s: string): Uint8Array => new TextEncoder().encode(s);

// ---------------------------------------------------------------------------
// The shared fixture (read-only) and its conversion.
// ---------------------------------------------------------------------------
type Json = Record<string, unknown>;
const fixture = JSON.parse(
  readFileSync(
    fileURLToPath(new URL("../../approval/__tests__/fixtures/digest-vectors.json", import.meta.url)),
    "utf8",
  ),
) as {
  requestDigest: Array<{ name: string; fields: Json; requestDigest: string }>;
  displayDigest: Array<{ name: string; action: string; display: Display; displayDigest: string }>;
  sessionRef: Array<{ sessionId: string; sessionRef: string }>;
};

function fieldsFrom(f: Json): RequestDigestFields {
  const b = f.body as Json;
  let body: DigestBody;
  if (b.kind === "raw") body = { kind: "raw", bytes: unhex(b.bytesHex as string) };
  else if (b.kind === "composed") {
    body = {
      kind: "composed",
      segments: (b.segments as Json[]).map((s) =>
        s.kind === "text" ? { kind: "text", bytes: unhex(s.bytesHex as string) } : (s as never)),
    };
  } else body = b as never;
  return { ...(f as unknown as RequestDigestFields), body };
}

const BASE: RequestDigestFields = {
  deployment: "dep",
  operationId: "op",
  method: "POST",
  path: "/a/b",
  query: { q: "v" },
  contentType: "application/json",
  body: { kind: "json", text: '{"a":1}' },
};
const withBody = (body: DigestBody, contentType?: string): RequestDigestFields => ({
  ...BASE,
  ...(contentType !== undefined ? { contentType } : {}),
  body,
});

/** Every digest in `variants` must be different from every other. */
async function expectAllDistinct(variants: Record<string, RequestDigestFields>): Promise<void> {
  const seen = new Map<string, string>();
  for (const [name, f] of Object.entries(variants)) {
    const d = await requestDigestHex(f);
    expect(d).toMatch(/^[0-9a-f]{64}$/);
    const other = seen.get(d);
    if (other !== undefined) throw new Error(`requestDigest collision: "${name}" and "${other}"`);
    seen.set(d, name);
  }
}

describe("PP-C12 requestDigest and displayDigest", () => {
  it("REFUTED: the requestDigest and displayDigest encodings match the pinned vectors, and field-boundary shifts (\"ab\",\"c\" vs \"a\",\"bc\") give different digests", async () => {
    // Literal pins (a copy of three fixture vectors: a silent edit of the
    // fixture together with the encoder still fails here).
    expect(
      await requestDigestHex({
        deployment: "gmail-dev",
        operationId: "gmail.users.messages.batchDelete",
        method: "DELETE",
        path: "/gmail/v1/users/me/messages/18c2f",
        query: { b: "2", a: "x y", n: 3, t: true },
        body: { kind: "none" },
      }),
    ).toBe("6f35c6ad4b54fed2f861a08e4e60d0621ec34ec9b69d8b5b53deaf99dede2780");
    expect(
      await requestDigestHex({
        deployment: "gmail-dev",
        operationId: "gmail.users.messages.batchDelete",
        method: "POST",
        path: "/gmail/v1/users/me/messages/batchDelete",
        contentType: "application/json",
        body: { kind: "json", text: '{"ids":["a","b"]}' },
      }),
    ).toBe("742a8dbee29923c35352d67362f16f8e0c6123d5422829102ff4f5da838aa688");
    expect(
      await displayDigestHex({ headline: "Delete 2 messages", facts: {} }, "Permanently delete Gmail messages"),
    ).toBe("63cfc57b5fbbe7fac533128046b9d137c0e94614f81f8f7c36608d65f588e535");

    // Every fixture vector, by the encoder under test and by the reference.
    expect(fixture.requestDigest.length).toBeGreaterThanOrEqual(9);
    for (const v of fixture.requestDigest) {
      const f = fieldsFrom(v.fields);
      expect(await requestDigestHex(f), v.name).toBe(v.requestDigest);
      expect(await sha256Hex(refBytes(f)), `reference: ${v.name}`).toBe(v.requestDigest);
    }
    expect(displayDigestHex).toBe(contractDisplayDigestHex);
    for (const v of fixture.displayDigest) {
      expect(await displayDigestHex(v.display, v.action), v.name).toBe(v.displayDigest);
    }

    // The shift named in the title, on every adjacent pair of string fields.
    const shift = async (a: RequestDigestFields, b: RequestDigestFields): Promise<void> => {
      expect(await requestDigestHex(a)).not.toBe(await requestDigestHex(b));
    };
    await shift({ ...BASE, deployment: "ab", operationId: "c" }, { ...BASE, deployment: "a", operationId: "bc" });
    await shift({ ...BASE, operationId: "ab", method: "c" }, { ...BASE, operationId: "a", method: "bc" });
    await shift({ ...BASE, method: "ab", path: "c" }, { ...BASE, method: "a", path: "bc" });
    await shift({ ...BASE, query: { ab: "c" } }, { ...BASE, query: { a: "bc" } });
    await shift({ ...BASE, path: "/ab", query: { c: "d" } }, { ...BASE, path: "/a", query: { bc: "d" } });
    await shift(withBody({ kind: "json", text: "c" }, "ab"), withBody({ kind: "json", text: "bc" }, "a"));
    expect(await displayDigestHex({ headline: "c", facts: {} }, "ab")).not.toBe(
      await displayDigestHex({ headline: "bc", facts: {} }, "a"),
    );
  });

  it("REFUTED: the encoder under test and an independent encoder written from the grammar agree on every request of a seeded corpus", async () => {
    // Seeded corpus over every body kind (mulberry32; no Math.random).
    let seed = 0x5eed1234;
    const rnd = (): number => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const ALPHABET = ["a", "b", "/", "&", "=", " ", "\u0000", "é", "😀", '"', "\n", "%"];
    const str = (max = 6): string =>
      Array.from({ length: Math.floor(rnd() * (max + 1)) }, () => ALPHABET[Math.floor(rnd() * ALPHABET.length)]).join("");
    const maybe = (): string | undefined => (rnd() < 0.5 ? undefined : str());
    const bytes = (): Uint8Array => Uint8Array.from({ length: Math.floor(rnd() * 5) }, () => Math.floor(rnd() * 256));
    const part = (): AnyPart => {
      const p: AnyPart = { name: str() };
      for (const k of ["filename", "contentType", "value", "bodyBase64"] as const) {
        const v = maybe();
        if (v !== undefined) p[k] = v;
      }
      return p;
    };
    const file = (): AnyFile => ({
      fileRef: str(12),
      byteLength: Math.floor(rnd() * 2 ** 40),
      contentType: str(),
      encoding: ["identity", "base64", "base64-lines"][Math.floor(rnd() * 3)]!,
    });
    const many = <T>(f: () => T): T[] => Array.from({ length: Math.floor(rnd() * 4) }, f);
    const body = (): DigestBody => {
      switch (Math.floor(rnd() * 6)) {
        case 0: return { kind: "none" };
        case 1: return { kind: "json", text: str(12) };
        case 2: return { kind: "raw", bytes: bytes() };
        case 3: return { kind: "multipart", parts: many(part) };
        case 4: return { kind: "composed", segments: many(() => (rnd() < 0.5 ? { kind: "text", bytes: bytes() } : { kind: "file", ...file() })) };
        default: return { kind: "staged-multipart", parts: many(() => (rnd() < 0.5 ? part() : { ...part(), file: file() })) };
      }
    };
    const kinds = new Set<string>();
    for (let i = 0; i < 400; i++) {
      const query: Record<string, string | number | boolean | undefined> = {};
      for (let k = Math.floor(rnd() * 4); k > 0; k--) {
        const r = rnd();
        query[str(3)] = r < 0.2 ? undefined : r < 0.4 ? Math.floor(rnd() * 100) : r < 0.5 ? rnd() < 0.5 : str();
      }
      const ct = maybe();
      const f: RequestDigestFields = {
        deployment: str(), operationId: str(), method: str(3), path: str(10), query,
        ...(ct !== undefined ? { contentType: ct } : {}),
        body: body(),
      };
      kinds.add(f.body.kind);
      expect(Array.from(canonicalRequestBytes(f)), `case ${i}`).toEqual(Array.from(refBytes(f)));
      expect(await requestDigestHex(f)).toBe(await sha256Hex(refBytes(f)));
    }
    expect(kinds.size).toBe(6);
  });

  it("REFUTED: no two different requests share a requestDigest through a query, optional-field or body-structure ambiguity", async () => {
    await expectAllDistinct({
      base: BASE,
      // query: a value that spells a second pair; key/value order; a missing pair.
      "query one pair spelling two": { ...BASE, query: { a: "b&c=d" } },
      "query two pairs": { ...BASE, query: { a: "b", c: "d" } },
      "query swapped key and value": { ...BASE, query: { b: "a", d: "c" } },
      "query empty": { ...BASE, query: {} },
      "query key q empty value": { ...BASE, query: { q: "" } },
      "query empty key": { ...BASE, query: { "": "qv" } },
      // content type vs body.
      "no content type": { ...BASE, contentType: undefined },
      "content type with parameter": { ...BASE, contentType: "application/json; charset=utf-8" },
      "json key order": withBody({ kind: "json", text: '{"b":2,"a":1}' }),
      "json other order": withBody({ kind: "json", text: '{"a":1,"b":2}' }),
      "json trailing space": withBody({ kind: "json", text: '{"a":1} ' }),
      "json one byte changed": withBody({ kind: "json", text: '{"a":2}' }),
      // none vs empty bodies of every kind.
      none: withBody({ kind: "none" }),
      "json empty": withBody({ kind: "json", text: "" }),
      "raw empty": withBody({ kind: "raw", bytes: new Uint8Array(0) }),
      "raw same bytes as json": withBody({ kind: "raw", bytes: text('{"a":1}') }),
      "composed empty": withBody({ kind: "composed", segments: [] }),
      "composed one text segment with the json bytes": withBody({ kind: "composed", segments: [{ kind: "text", bytes: text('{"a":1}') }] }),
      "multipart empty": withBody({ kind: "multipart", parts: [] }),
      "staged-multipart empty": withBody({ kind: "staged-multipart", parts: [] }),
    });

    // Optional part fields: absent is not "", and a value cannot slide into
    // the next optional.
    const P = (p: AnyPart): RequestDigestFields => withBody({ kind: "multipart", parts: [p] });
    await expectAllDistinct({
      "name only": P({ name: "f" }),
      "filename empty": P({ name: "f", filename: "" }),
      "contentType empty": P({ name: "f", contentType: "" }),
      "value empty": P({ name: "f", value: "" }),
      "bodyBase64 empty": P({ name: "f", bodyBase64: "" }),
      "filename x": P({ name: "f", filename: "x" }),
      "contentType x": P({ name: "f", contentType: "x" }),
      "value x": P({ name: "f", value: "x" }),
      "bodyBase64 x": P({ name: "f", bodyBase64: "x" }),
      "name shifted into filename": P({ name: "", filename: "f" }),
      "two parts": withBody({ kind: "multipart", parts: [{ name: "f" }, { name: "g" }] }),
      "two parts reversed": withBody({ kind: "multipart", parts: [{ name: "g" }, { name: "f" }] }),
      "one part named fg": P({ name: "fg" }),
      "same part, staged kind": withBody({ kind: "staged-multipart", parts: [{ name: "f" }] }),
    });

    // Composed: segment boundaries, text vs file, encoding, order, length halves.
    const F: AnyFile = { fileRef: "a".repeat(64), byteLength: 3, contentType: "text/plain", encoding: "identity" };
    const C = (segments: Array<{ kind: "text"; bytes: Uint8Array } | ({ kind: "file" } & AnyFile)>): RequestDigestFields =>
      withBody({ kind: "composed", segments }, "text/plain");
    const fileAsText = Uint8Array.from(refFile(F));
    await expectAllDistinct({
      "text ab,c": C([{ kind: "text", bytes: text("ab") }, { kind: "text", bytes: text("c") }]),
      "text a,bc": C([{ kind: "text", bytes: text("a") }, { kind: "text", bytes: text("bc") }]),
      "text abc": C([{ kind: "text", bytes: text("abc") }]),
      file: C([{ kind: "file", ...F }]),
      "a text segment holding the file's encoding": C([{ kind: "text", bytes: fileAsText }]),
      "file, other handle digest": C([{ kind: "file", ...F, fileRef: "b".repeat(64) }]),
      "file, one more byte": C([{ kind: "file", ...F, byteLength: 4 }]),
      "file, other type": C([{ kind: "file", ...F, contentType: "text/html" }]),
      "file as base64": C([{ kind: "file", ...F, encoding: "base64" }]),
      "file as base64-lines": C([{ kind: "file", ...F, encoding: "base64-lines" }]),
      "file then text": C([{ kind: "file", ...F }, { kind: "text", bytes: text("x") }]),
      "text then file": C([{ kind: "text", bytes: text("x") }, { kind: "file", ...F }]),
      "length 2^32": C([{ kind: "file", ...F, byteLength: 2 ** 32 }]),
      "length 1": C([{ kind: "file", ...F, byteLength: 1 }]),
      "length 2^32 + 1": C([{ kind: "file", ...F, byteLength: 2 ** 32 + 1 }]),
      "fileRef shifted into contentType": C([{ kind: "file", ...F, fileRef: "a".repeat(63), contentType: "atext/plain" }]),
    });

    // Same wire request, same digest (so a legitimate replay still redeems).
    expect(await requestDigestHex({ ...BASE, query: { n: 1, t: true, gone: undefined, a: "x" } })).toBe(
      await requestDigestHex({ ...BASE, query: { a: "x", t: "true", n: "1" } }),
    );
    expect(await requestDigestHex(withBody({ kind: "multipart", parts: [{ name: "f" }] }, "multipart/form-data; boundary=one"))).toBe(
      await requestDigestHex(withBody({ kind: "multipart", parts: [{ name: "f" }] }, "multipart/form-data; boundary=two")),
    );
  });

  it("REFUTED: a malformed field (lone surrogate, negative or fractional length, unknown kind) is refused, never digested as a well-formed neighbour", async () => {
    // A lone surrogate would UTF-8 encode as U+FFFD and collide with it.
    for (const bad of ["\ud800", "x\udc00", "\ud83dx"]) {
      await expect(requestDigestHex({ ...BASE, path: bad })).rejects.toThrow(/^requestDigest: /);
      await expect(requestDigestHex({ ...BASE, query: { [bad]: "v" } })).rejects.toThrow(/^requestDigest: /);
      await expect(requestDigestHex(withBody({ kind: "json", text: bad }))).rejects.toThrow(/^requestDigest: /);
      await expect(displayDigestHex({ headline: bad, facts: {} }, "a")).rejects.toThrow();
      await expect(displayDigestHex({ headline: "h", facts: {} }, bad)).rejects.toThrow();
    }
    const F: AnyFile = { fileRef: "a".repeat(64), byteLength: 3, contentType: "text/plain", encoding: "identity" };
    for (const byteLength of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53, "3" as unknown as number]) {
      await expect(
        requestDigestHex(withBody({ kind: "composed", segments: [{ kind: "file", ...F, byteLength }] })),
      ).rejects.toThrow(/^requestDigest: /);
    }
    await expect(requestDigestHex(withBody({ kind: "form" } as never))).rejects.toThrow(/^requestDigest: /);
    await expect(
      requestDigestHex(withBody({ kind: "composed", segments: [{ kind: "blob" } as never] })),
    ).rejects.toThrow(/^requestDigest: /);
    await expect(requestDigestHex({ ...BASE, deployment: undefined as never })).rejects.toThrow(/^requestDigest: /);
    await expect(requestDigestHex(withBody({ kind: "raw", bytes: "abc" as never }))).rejects.toThrow(/^requestDigest: /);
    // The refusal never quotes the field.
    const err = await requestDigestHex({ ...BASE, path: "/secret-path-\ud800" }).catch((e: Error) => e.message);
    expect(err).not.toContain("secret-path");
  });

  it("REFUTED: a staged file swapped for another with the same audit fileRef, byte length and content type changes the requestDigest", async () => {
    // Two handles whose 48-bit audit `fileRef` collides (the attacker grinds
    // one, or the same bytes were staged twice and one was replaced).
    const a = { file_handle: mintFileHandle(), token: mintToken() };
    const b = { file_handle: mintFileHandle(), token: mintToken() };
    expect(a.file_handle).not.toBe(b.file_handle);
    const meta = { byteLength: 3, contentType: "text/plain", filename: "f.txt", fileRef: "aaaaaaaaaaaa" };
    const handleDigests = new Map([
      [a.file_handle, await sha256Hex(a.file_handle)],
      [b.file_handle, await sha256Hex(b.file_handle)],
    ]);
    const common = { deployment: "dep", operationId: "uploadOp", method: "POST", path: "/upload", query: undefined, handleDigests };
    const composed = (ref: typeof a) =>
      approvalDigestFields({
        ...common,
        sendEff: {
          kind: "composed",
          segments: [{ kind: "staged", ref, encoding: "identity", index: 0 }],
          files: [],
          metas: [meta],
          contentType: "text/plain",
          length: 3,
        } as never,
        marshalled: { bodyToSend: undefined, contentType: "text/plain" } as never,
      });
    const multipart = (ref: typeof a) =>
      approvalDigestFields({
        ...common,
        sendEff: {
          kind: "composed",
          segments: [],
          files: [],
          metas: [meta],
          contentType: "multipart/form-data",
          length: 3,
          multipartParts: [{ name: "meta", value: "x" }, { name: "file", staged: ref }],
        } as never,
        marshalled: { bodyToSend: undefined, contentType: undefined } as never,
      });
    for (const build of [composed, multipart]) {
      const fa = build(a);
      const fb = build(b);
      expect(await requestDigestHex(fa)).toBe(await requestDigestHex(build(a)));
      expect(await requestDigestHex(fa)).not.toBe(await requestDigestHex(fb));
      // What is bound is the full handle hash, never the handle or the 48-bit ref.
      const flat = JSON.stringify(fa);
      expect(flat).toContain(handleDigests.get(a.file_handle));
      expect(flat).not.toContain(a.file_handle);
      expect(flat).not.toContain(meta.fileRef);
    }
    // A handle with no (or a short) digest is refused, not bound by something weaker.
    expect(() => approvalDigestFields({ ...common, handleDigests: new Map(), ...sendOf(a, meta) })).toThrow();
    expect(() =>
      approvalDigestFields({ ...common, handleDigests: new Map([[a.file_handle, meta.fileRef]]), ...sendOf(a, meta) }),
    ).toThrow();
  });

  it("REFUTED: approval pages with different content never share a displayDigest", async () => {
    const D = (d: Partial<Display>, action = "Delete the thing"): [Display, string] => [
      { headline: "Delete", facts: {}, ...d },
      action,
    ];
    const variants: Record<string, [Display, string]> = {
      base: D({}),
      "action ab | headline c": [{ headline: "c", facts: {} }, "ab"],
      "action a | headline bc": [{ headline: "bc", facts: {} }, "a"],
      "items ab,c": D({ items: ["ab", "c"] }),
      "items a,bc": D({ items: ["a", "bc"] }),
      "items abc": D({ items: ["abc"] }),
      "items empty": D({ items: [""] }),
      "headline shifted into item": [{ headline: "Delet", items: ["e"], facts: {} }, "Delete the thing"],
      "requestLine x": D({ requestLine: "x" }),
      "query x": D({ query: "x" }),
      "attachments x": D({ attachments: "x" }),
      "opaqueBody x": D({ opaqueBody: "x" }),
      "requestLine empty": D({ requestLine: "" }),
      "query empty": D({ query: "" }),
      "fact ab=c": D({ facts: { ab: "c" } }),
      "fact a=bc": D({ facts: { a: "bc" } }),
      "fact a=1 (number)": D({ facts: { a: 1 } }),
      "fact a='1' (string)": D({ facts: { a: "1" } }),
      "fact a=true (boolean)": D({ facts: { a: true } }),
      "fact a='true' (string)": D({ facts: { a: "true" } }),
      "facts a,b": D({ facts: { a: "x", b: "y" } }),
      "facts b,a": D({ facts: { b: "y", a: "x" } }),
      "one fact spelling two": D({ facts: { a: "x\u0000b\u0000y" } }),
      "other action": D({}, "Delete the thing "),
    };
    const seen = new Map<string, string>();
    for (const [name, [display, action]] of Object.entries(variants)) {
      const d = await displayDigestHex(display, action);
      expect(d).toMatch(/^[0-9a-f]{64}$/);
      if (seen.has(d)) throw new Error(`displayDigest collision: "${name}" and "${seen.get(d)}"`);
      seen.set(d, name);
    }
    // The page's facts must be own data: an inherited "fact" is not hashed in
    // as if the provider had shown it (and a non-plain object is refused).
    await expect(displayDigestHex({ headline: "h", facts: [] as never }, "a")).rejects.toThrow();
    await expect(displayDigestHex({ headline: "h", facts: new Map() as never }, "a")).rejects.toThrow();
    await expect(displayDigestHex({ headline: "h", facts: { n: Number.NaN } }, "a")).rejects.toThrow();
  });

  it("REFUTED: the idempotency key and the session reference do not collide across sessions or requests", async () => {
    const rd = "a".repeat(64);
    const dd = "b".repeat(64);
    expect(idempotencyKeyOf(rd, dd, "0123456789abcdef")).toBe(rd + dd + "0123456789abcdef");
    // Fixed-width parts: no shift between them is possible.
    expect(idempotencyKeyOf(rd, dd, "0123456789abcdef")).toHaveLength(64 + 64 + 16);
    for (const v of fixture.sessionRef) expect(await sessionRefOf(v.sessionId)).toBe(v.sessionRef);
    expect(await sessionRefOf("session-0123")).toBe("447779d31089f125");
    const refs = new Set<string>();
    for (const id of ["a", "b", "ab", "a ", " a", "A", "session-0123", "session-0124"]) refs.add(await sessionRefOf(id));
    expect(refs.size).toBe(8);
    // No session id must not collapse every such session onto one reference.
    for (const none of ["", undefined, null, 0]) await expect(sessionRefOf(none as never)).rejects.toThrow();
  });

  it("REFUTED: a secret-release request (browser provider credentials.release) is pinned, and a change of ref, version or host changes its requestDigest", async () => {
    // The release `{ ref, version }` rides in the JSON body, so the existing
    // encoding covers it (plan §2.7): no new field. A grant for one vault
    // entry, version or host must not redeem for another.
    const fieldsOf = (host: string, body: Record<string, string>): RequestDigestFields => {
      const sendEff = { kind: "json", body, contentType: "application/json" } as const;
      return approvalDigestFields({
        deployment: "browser-dev",
        operationId: "credentials.release",
        method: "POST",
        path: `/credentials/${host}/release`,
        query: undefined,
        sendEff: sendEff as never,
        marshalled: { bodyToSend: JSON.stringify(body), contentType: "application/json" } as never,
        handleDigests: new Map(),
      });
    };
    const base = fieldsOf("app.example.com", { ref: "r1", version: "v1" });
    // What the handler digests: the bytes as sent.
    expect(base).toEqual({
      deployment: "browser-dev",
      operationId: "credentials.release",
      method: "POST",
      path: "/credentials/app.example.com/release",
      query: {},
      contentType: "application/json",
      body: { kind: "json", text: '{"ref":"r1","version":"v1"}' },
    });
    // Pinned from an independent Python encoder written from the grammar
    // (length-prefixed UTF-8 fields, 0 query pairs, JSON body tag 1).
    const pinned = "75c147c6e5fb57c46b3bd2f2de31494905024823b7e647108fb6d0be3967f260";
    expect(await requestDigestHex(base)).toBe(pinned);
    expect(await sha256Hex(refBytes(base))).toBe(pinned);
    const variants = [
      fieldsOf("app.example.com", { ref: "r2", version: "v1" }),
      fieldsOf("app.example.com", { ref: "r1", version: "v2" }),
      fieldsOf("app.example.com", { ref: "r1" }),
      fieldsOf("app.example.org", { ref: "r1", version: "v1" }),
      // A boundary shift between ref and version.
      fieldsOf("app.example.com", { ref: "r1v", version: "1" }),
    ];
    const seen = new Set([pinned]);
    for (const v of variants) seen.add(await requestDigestHex(v));
    expect(seen.size).toBe(variants.length + 1);
  });
});

function sendOf(ref: { file_handle: string; token: string }, meta: Record<string, unknown>) {
  return {
    sendEff: {
      kind: "composed",
      segments: [{ kind: "staged", ref, encoding: "identity", index: 0 }],
      files: [],
      metas: [meta],
      contentType: "text/plain",
      length: 3,
    } as never,
    marshalled: { bodyToSend: undefined, contentType: "text/plain" } as never,
  };
}
