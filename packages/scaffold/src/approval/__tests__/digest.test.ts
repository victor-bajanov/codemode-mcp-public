// C12 (unit part): the requestDigest and displayDigest encodings match the
// pinned vectors, and field-boundary shifts give different digests. The
// vectors in fixtures/digest-vectors.json were produced by an independent
// encoder written from the grammar text, not from digest.ts.

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { displayDigestHex as contractDisplayDigestHex } from "@papers-please/contract";
import {
  DIGEST_HEX_RE,
  displayDigestHex,
  idempotencyKeyOf,
  requestDigestHex,
  REQUEST_DIGEST_DOMAIN,
  type DigestBody,
  type RequestDigestFields,
} from "../digest";

const fixture = JSON.parse(
  readFileSync(fileURLToPath(new URL("./fixtures/digest-vectors.json", import.meta.url)), "utf8"),
) as {
  grammar: string[];
  requestDigest: Array<{ name: string; fields: Record<string, unknown>; requestDigest: string }>;
  displayDigest: Array<{ name: string; action: string; display: never; displayDigest: string }>;
};

function hex(h: string): Uint8Array {
  return Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));
}

type Json = Record<string, unknown>;
function bodyFrom(b: Json): DigestBody {
  switch (b.kind) {
    case "raw":
      return { kind: "raw", bytes: hex(b.bytesHex as string) };
    case "composed":
      return {
        kind: "composed",
        segments: (b.segments as Json[]).map((s) =>
          s.kind === "text"
            ? { kind: "text", bytes: hex(s.bytesHex as string) }
            : (s as never),
        ),
      };
    default:
      return b as never;
  }
}
function fieldsFrom(f: Json): RequestDigestFields {
  return { ...(f as unknown as RequestDigestFields), body: bodyFrom(f.body as Json) };
}

const base: RequestDigestFields = {
  deployment: "gmail-dev",
  operationId: "op",
  method: "POST",
  path: "/a/b",
  query: { q: "v" },
  contentType: "application/json",
  body: { kind: "json", text: "{\"a\":1}" },
};

describe("requestDigestHex — pinned vectors (C12)", () => {
  it("uses the domain string of the grammar", () => {
    expect(REQUEST_DIGEST_DOMAIN).toBe("codemode-request-v1");
    expect(fixture.grammar.join("\n")).toContain('LP("codemode-request-v1")');
  });

  for (const v of fixture.requestDigest) {
    it(`matches the pinned vector "${v.name}"`, async () => {
      expect(await requestDigestHex(fieldsFrom(v.fields))).toBe(v.requestDigest);
    });
  }

  it("covers every body kind", () => {
    const kinds = new Set(fixture.requestDigest.map((v) => (v.fields.body as Json).kind));
    expect([...kinds].sort()).toEqual(["composed", "json", "multipart", "none", "raw", "staged-multipart"]);
  });

  it("is 64 lower-case hex", async () => {
    expect(await requestDigestHex(base)).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("requestDigestHex — field-boundary shifts (C12)", () => {
  const shift = async (a: RequestDigestFields, b: RequestDigestFields) =>
    expect(await requestDigestHex(a)).not.toBe(await requestDigestHex(b));

  it('("ab","c") vs ("a","bc") across deployment/operationId', () =>
    shift({ ...base, deployment: "ab", operationId: "c" }, { ...base, deployment: "a", operationId: "bc" }));
  it("operationId/method and method/path", async () => {
    await shift({ ...base, operationId: "opP", method: "OST" }, { ...base, operationId: "op", method: "POST" });
    await shift({ ...base, method: "GET/", path: "a" }, { ...base, method: "GET", path: "/a" });
  });
  it("query key/value and pair boundaries", async () => {
    await shift({ ...base, query: { ab: "c" } }, { ...base, query: { a: "bc" } });
    await shift({ ...base, query: { a: "b", c: "d" } }, { ...base, query: { a: "bc", "": "d" } });
    await shift({ ...base, query: {} }, { ...base, query: { "": "" } });
  });
  it("path/query and query/content type", async () => {
    await shift({ ...base, path: "/a?q=v", query: {} }, { ...base, path: "/a", query: { q: "v" } });
    await shift({ ...base, query: { q: "vapplication/json" }, contentType: "" }, { ...base });
  });
  it("json body", () =>
    shift({ ...base, contentType: "a", body: { kind: "json", text: "bc" } }, { ...base, contentType: "ab", body: { kind: "json", text: "c" } }));
  it("raw body", () =>
    shift(
      { ...base, contentType: "a", body: { kind: "raw", bytes: hex("6263") } },
      { ...base, contentType: "ab", body: { kind: "raw", bytes: hex("63") } },
    ));
  it("body kinds with equal payload never collide", async () => {
    const digests = await Promise.all(
      ([
        { kind: "none" },
        { kind: "json", text: "" },
        { kind: "raw", bytes: new Uint8Array() },
        { kind: "multipart", parts: [] },
        { kind: "composed", segments: [] },
        { kind: "staged-multipart", parts: [] },
      ] as DigestBody[]).map((body) => requestDigestHex({ ...base, contentType: "", body })),
    );
    expect(new Set(digests).size).toBe(6);
  });
  it("multipart part fields", async () => {
    const mp = (parts: unknown) => ({ ...base, body: { kind: "multipart", parts } as DigestBody });
    await shift(mp([{ name: "ab", value: "c" }]), mp([{ name: "a", value: "bc" }]));
    await shift(mp([{ name: "a", filename: "b" }]), mp([{ name: "a", contentType: "b" }]));
    await shift(mp([{ name: "a", value: "b" }]), mp([{ name: "a", bodyBase64: "b" }]));
    await shift(mp([{ name: "a", value: "b" }, { name: "c" }]), mp([{ name: "a", value: "b" }, { name: "", value: "c" }]));
    await shift(mp([{ name: "a" }, { name: "b" }]), mp([{ name: "ab" }]));
  });
  it("composed segments: text vs file and text/text", async () => {
    const enc = new TextEncoder();
    const c = (segments: unknown) => ({ ...base, body: { kind: "composed", segments } as DigestBody });
    await shift(c([{ kind: "text", bytes: enc.encode("ab") }, { kind: "text", bytes: enc.encode("c") }]),
      c([{ kind: "text", bytes: enc.encode("a") }, { kind: "text", bytes: enc.encode("bc") }]));
    await shift(c([{ kind: "text", bytes: enc.encode("ab") }]), c([{ kind: "text", bytes: enc.encode("a") }, { kind: "text", bytes: enc.encode("b") }]));
    const file = { kind: "file", fileRef: "r", byteLength: 1, contentType: "t", encoding: "identity" };
    // A text segment holding exactly the encoding of a file segment is not that file.
    const fileBytes = new Uint8Array([0, 0, 0, 1, 0x72, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0x74, 0, 0, 0, 8, ...enc.encode("identity")]);
    await shift(c([file]), c([{ kind: "text", bytes: fileBytes }]));
    await shift(c([{ ...file, fileRef: "rt", contentType: "" }]), c([{ ...file, fileRef: "r", contentType: "t" }]));
    await shift(c([{ ...file, contentType: "ti" }]), c([{ ...file, contentType: "t", encoding: "idensity" }]));
  });
  it("staged multipart: inline part vs staged part, part/file boundary", async () => {
    const sm = (parts: unknown) => ({ ...base, body: { kind: "staged-multipart", parts } as DigestBody });
    const file = { fileRef: "r", byteLength: 1, contentType: "t", encoding: "identity" };
    await shift(sm([{ name: "a" }]), sm([{ name: "a", file }]));
    await shift(sm([{ name: "ab", file }]), sm([{ name: "a", value: "b", file }]));
    await shift(sm([{ name: "a", file: { ...file, fileRef: "rt", contentType: "" } }]), sm([{ name: "a", file }]));
  });
});

describe("requestDigestHex — every byte-determining input is bound", () => {
  const differs = async (a: RequestDigestFields, b: RequestDigestFields) =>
    expect(await requestDigestHex(a)).not.toBe(await requestDigestHex(b));

  it("one changed body byte changes the digest (json and raw)", async () => {
    await differs(base, { ...base, body: { kind: "json", text: "{\"a\":2}" } });
    await differs(
      { ...base, body: { kind: "raw", bytes: hex("000000") } },
      { ...base, body: { kind: "raw", bytes: hex("000001") } },
    );
  });

  it("deployment, operationId, method, path, query value, content type", async () => {
    await differs(base, { ...base, deployment: "gmail" });
    await differs(base, { ...base, operationId: "op2" });
    await differs(base, { ...base, method: "PUT" });
    await differs(base, { ...base, path: "/a/c" });
    await differs(base, { ...base, query: { q: "w" } });
    await differs(base, { ...base, query: { q: "v", r: "1" } });
    await differs(base, { ...base, contentType: "text/json" });
  });

  const part = { name: "n", filename: "f", contentType: "c", value: "v" };
  const mpDigest = (p: unknown) => requestDigestHex({ ...base, body: { kind: "multipart", parts: [p] } as DigestBody });
  for (const [k, v] of [["name", "N"], ["filename", "F"], ["contentType", "C"], ["value", "V"]] as const) {
    it(`multipart part ${k}`, async () => {
      expect(await mpDigest({ ...part, [k]: v })).not.toBe(await mpDigest(part));
    });
  }
  it("multipart part bodyBase64", async () => {
    const p = { name: "n", bodyBase64: "AAA=" };
    expect(await mpDigest({ ...p, bodyBase64: "AAE=" })).not.toBe(await mpDigest(p));
  });

  const file = { kind: "file" as const, fileRef: "0123456789ab", byteLength: 10, contentType: "image/png", encoding: "base64" };
  const cDigest = (s: unknown) => requestDigestHex({ ...base, body: { kind: "composed", segments: [s] } as DigestBody });
  for (const [k, v] of [["fileRef", "0123456789ac"], ["byteLength", 11], ["contentType", "image/jpeg"], ["encoding", "base64-lines"]] as const) {
    it(`composed file segment ${k}`, async () => {
      expect(await cDigest({ ...file, [k]: v })).not.toBe(await cDigest(file));
    });
  }
  it("composed text segment byte", async () => {
    expect(await cDigest({ kind: "text", bytes: hex("00") })).not.toBe(await cDigest({ kind: "text", bytes: hex("01") }));
  });
  it("U64 byteLength: values 2^32 apart differ", async () => {
    expect(await cDigest({ ...file, byteLength: 1 })).not.toBe(await cDigest({ ...file, byteLength: 2 ** 32 + 1 }));
  });

  const { kind: _k, ...sfile } = file;
  const sPart = { name: "n", filename: "f", contentType: "c", file: sfile };
  const smDigest = (p: unknown) => requestDigestHex({ ...base, body: { kind: "staged-multipart", parts: [p] } as DigestBody });
  for (const [k, v] of [["name", "N"], ["filename", "F"], ["contentType", "C"]] as const) {
    it(`staged multipart part ${k}`, async () => {
      expect(await smDigest({ ...sPart, [k]: v })).not.toBe(await smDigest(sPart));
    });
  }
  for (const [k, v] of [["fileRef", "x"], ["byteLength", 11], ["contentType", "image/jpeg"], ["encoding", "identity"]] as const) {
    it(`staged multipart file ${k}`, async () => {
      expect(await smDigest({ ...sPart, file: { ...sfile, [k]: v } })).not.toBe(await smDigest(sPart));
    });
  }
  it("staged multipart inline value and bodyBase64", async () => {
    const p = { name: "n", value: "a" };
    expect(await smDigest({ ...p, value: "b" })).not.toBe(await smDigest(p));
    const q = { name: "n", bodyBase64: "AAA=" };
    expect(await smDigest({ ...q, bodyBase64: "AAE=" })).not.toBe(await smDigest(q));
  });
});

describe("requestDigestHex — canonicalisation and refusals", () => {
  it("query order and undefined values do not matter (as buildUpstreamUrl sends)", async () => {
    const a = await requestDigestHex({ ...base, query: { b: "2", a: "1" } });
    expect(await requestDigestHex({ ...base, query: { a: "1", b: "2", c: undefined } })).toBe(a);
  });
  it("absent query equals empty query; numbers and booleans are String(value)", async () => {
    const { query: _q, ...noQuery } = base;
    expect(await requestDigestHex(noQuery)).toBe(await requestDigestHex({ ...base, query: {} }));
    expect(await requestDigestHex({ ...base, query: { n: 3, t: true } })).toBe(
      await requestDigestHex({ ...base, query: { n: "3", t: "true" } }),
    );
  });
  it("multipart content type ignores the (random) boundary", async () => {
    const body: DigestBody = { kind: "multipart", parts: [{ name: "a", value: "b" }] };
    expect(await requestDigestHex({ ...base, contentType: "multipart/form-data; boundary=x", body })).toBe(
      await requestDigestHex({ ...base, contentType: "multipart/form-data; boundary=y", body }),
    );
  });
  it("refuses a lone surrogate (it would collide with U+FFFD)", async () => {
    await expect(requestDigestHex({ ...base, path: "/a\ud800" })).rejects.toThrow();
    await expect(requestDigestHex({ ...base, query: { q: "\udc00" } })).rejects.toThrow();
  });
  it("refuses a malformed byteLength and an unknown body kind", async () => {
    const seg = (byteLength: number) => ({ ...base, body: { kind: "composed", segments: [
      { kind: "file", fileRef: "r", byteLength, contentType: "t", encoding: "identity" }] } as DigestBody });
    await expect(requestDigestHex(seg(-1))).rejects.toThrow();
    await expect(requestDigestHex(seg(1.5))).rejects.toThrow();
    await expect(requestDigestHex(seg(2 ** 53))).rejects.toThrow();
    await expect(requestDigestHex({ ...base, body: { kind: "other" } as never })).rejects.toThrow();
    await expect(requestDigestHex({ ...base, body: { kind: "json", text: undefined } as never })).rejects.toThrow();
  });
});

describe("displayDigestHex (the contract's own)", () => {
  it("is the contract function, not a re-implementation", () => {
    expect(displayDigestHex).toBe(contractDisplayDigestHex);
  });
  for (const v of fixture.displayDigest) {
    it(`matches the pinned vector "${v.name}"`, async () => {
      expect(await displayDigestHex(v.display, v.action)).toBe(v.displayDigest);
    });
  }
  it('field-boundary shift ("ab","c") vs ("a","bc") between action and headline', async () => {
    expect(await displayDigestHex({ headline: "c", facts: {} }, "ab")).not.toBe(
      await displayDigestHex({ headline: "bc", facts: {} }, "a"),
    );
  });
});

describe("idempotencyKeyOf", () => {
  it("is requestDigest ‖ displayDigest ‖ sessionRef", () => {
    const r = "a".repeat(64);
    const d = "b".repeat(64);
    expect(idempotencyKeyOf(r, d, "0123456789abcdef")).toBe(r + d + "0123456789abcdef");
  });
});

describe("DIGEST_HEX_RE", () => {
  const hex = "0123456789abcdef".repeat(4);

  it("accepts exactly 64 lower-case hex characters", () => {
    expect(hex).toHaveLength(64);
    expect(DIGEST_HEX_RE.test(hex)).toBe(true);
    expect(DIGEST_HEX_RE.test("f".repeat(64))).toBe(true);
  });

  it.each([
    ["63 chars", hex.slice(1)],
    ["65 chars", hex + "0"],
    ["upper case", hex.toUpperCase()],
    ["a prefix", "x" + hex],
    ["a suffix", hex + "x"],
    ["a trailing newline", hex + "\n"],
    ["a leading newline", "\n" + hex],
    ["empty", ""],
    ["a non-hex letter", "g" + hex.slice(1)],
  ])("rejects %s", (_name, s) => {
    expect(DIGEST_HEX_RE.test(s)).toBe(false);
  });
});
