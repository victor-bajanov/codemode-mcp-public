// Behaviour 8: the Display is the dialog's render, sanitised as
// composeDialogMessage does, then cut to the contract's LIMITS.display in
// UTF-16 units, and it passes the Papers Please arrival check.

import { describe, it, expect } from "vitest";
import { LIMITS, displayDigestHex, type Display } from "@papers-please/contract";
import { cleanDialogText, sanitiseDialogText } from "../../elicit";
import { toContractDisplay, cutUtf16, middleCutUtf16, type DisplayParts } from "../display";
import { checkDisplayLikePapersPlease, PP_QUERY_MAX } from "../testing/stub-provider-api";

const B = LIMITS.display;
const LONE = /\p{Cs}/u;
const base: DisplayParts = {
  operationId: "op.delete",
  headline: "Delete 2 messages",
  method: "POST",
  path: "/gmail/v1/users/me/messages/batchDelete",
  facts: {},
};

function allStrings(d: Display): string[] {
  return [
    d.headline,
    ...(d.items ?? []),
    d.requestLine ?? "",
    d.query ?? "",
    ...Object.keys(d.facts),
    ...Object.values(d.facts).filter((v): v is string => typeof v === "string"),
    d.attachments ?? "",
    d.opaqueBody ?? "",
  ];
}

async function expectAccepted(d: Display): Promise<void> {
  for (const s of allStrings(d)) {
    expect(LONE.test(s)).toBe(false);
    expect(cleanDialogText(s)).toBe(s);
  }
  expect(() => checkDisplayLikePapersPlease(d)).not.toThrow();
  await expect(displayDigestHex(d, "Do it")).resolves.toMatch(/^[0-9a-f]{64}$/);
}

const astral = "😀"; // 2 UTF-16 units, 1 code point

describe("cutUtf16 / middleCutUtf16", () => {
  it("leaves a short string alone", () => {
    expect(cutUtf16("abc", 3)).toBe("abc");
    expect(middleCutUtf16("abc", 3)).toBe("abc");
  });
  it("cuts to at most max units with a trailing …, never splitting a pair", () => {
    const s = astral.repeat(10);
    for (let max = 1; max <= 19; max++) {
      const c = cutUtf16(s, max);
      expect(c.length).toBeLessThanOrEqual(max);
      expect(c.endsWith("…")).toBe(true);
      expect(LONE.test(c)).toBe(false);
    }
  });
  it("middle cut keeps head and tail", () => {
    const c = middleCutUtf16("/a/" + "x".repeat(400) + "/ID123", 40);
    expect(c.length).toBeLessThanOrEqual(40);
    expect(c.startsWith("/a/")).toBe(true);
    expect(c.endsWith("/ID123")).toBe(true);
    expect(c).toContain("…");
    const a = middleCutUtf16(astral.repeat(100), 21);
    expect(a.length).toBeLessThanOrEqual(21);
    expect(LONE.test(a)).toBe(false);
  });
});

describe("toContractDisplay", () => {
  it("ordinary input equals the dialog's sanitised parts", async () => {
    const d = toContractDisplay({
      ...base,
      headline: "Delete\tthe  messages",
      items: ["one", "two\nlines"],
      query: { b: "x", a: 2, z: undefined },
      facts: { count: 2, ok: true, who: "a‮b" },
      attachments: "a.pdf (3 bytes)",
    });
    expect(d).toEqual({
      headline: sanitiseDialogText("Delete\tthe  messages", 200),
      items: ["one", "two lines"],
      requestLine: "POST /gmail/v1/users/me/messages/batchDelete",
      query: 'b="x"&a=2',
      facts: { count: 2, ok: true, who: "a b" },
      attachments: "a.pdf (3 bytes)",
    });
    await expectAccepted(d);
  });

  it("an empty or blank headline falls back to Confirm operation: <operationId>", async () => {
    for (const h of ["", "  ", "​​"]) {
      const d = toContractDisplay({ ...base, headline: h });
      expect(d.headline).toBe("Confirm operation: op.delete");
      await expectAccepted(d);
    }
  });

  it("bounds every field in UTF-16 units with astral input", async () => {
    const big = astral.repeat(1000);
    const facts: Record<string, string> = {};
    for (let i = 0; i < 8; i++) facts[`${i}${big}`] = big;
    const d = toContractDisplay({
      ...base,
      headline: big,
      items: Array.from({ length: 25 }, () => big),
      path: "/" + big + "/tail",
      query: Object.fromEntries(Array.from({ length: 16 }, (_, i) => [`${i}${big}`, big])),
      facts,
      attachments: big,
      opaqueBody: big,
    });
    expect(d.headline.length).toBeLessThanOrEqual(B.headline);
    expect(d.items).toHaveLength(25);
    for (const it of d.items!) expect(it.length).toBeLessThanOrEqual(B.item);
    expect(d.requestLine!.length).toBeLessThanOrEqual(B.requestLine);
    expect(d.requestLine!.endsWith("/tail")).toBe(true);
    expect(d.query!.length).toBeLessThanOrEqual(PP_QUERY_MAX);
    expect(d.query!.split("&")).toHaveLength(16);
    expect(Object.keys(d.facts)).toHaveLength(8);
    for (const [k, v] of Object.entries(d.facts)) {
      expect(k.length).toBeLessThanOrEqual(B.factLabel);
      expect((v as string).length).toBeLessThanOrEqual(B.factValue);
    }
    expect(d.attachments!.length).toBeLessThanOrEqual(B.attachments);
    expect(d.opaqueBody!.length).toBeLessThanOrEqual(B.opaqueBody);
    await expectAccepted(d);
  });

  it("worst-case escaping still fits the query bound", async () => {
    const nasty = '"\\&%'.repeat(200);
    const d = toContractDisplay({
      ...base,
      query: Object.fromEntries(Array.from({ length: 16 }, (_, i) => [`${i}=&%`.repeat(20), nasty])),
    });
    expect(d.query!.split("&")).toHaveLength(16);
    expect(d.query!.length).toBeLessThanOrEqual(PP_QUERY_MAX);
    await expectAccepted(d);
  });

  it('a value with "&" shows as one pair (percent-encoded) and passes the PP check', async () => {
    const d = toContractDisplay({ ...base, query: { q: "a&b=c", "k&=": "%26", n: 1 } });
    expect(d.query).toBe('q="a%26b=c"&k%26%3D="%2526"&n=1');
    expect(d.query!.split("&")).toHaveLength(3);
    await expectAccepted(d);
  });

  it("refuses more items or query pairs than the dialog may show (callers refuse first)", () => {
    expect(() => toContractDisplay({ ...base, items: Array.from({ length: 26 }, () => "x") })).toThrow();
    expect(() =>
      toContractDisplay({ ...base, query: Object.fromEntries(Array.from({ length: 17 }, (_, i) => [`k${i}`, i])) }),
    ).toThrow();
  });

  it("omits empty items, query without defined pairs, and empty attachments", () => {
    const d = toContractDisplay({ ...base, items: [], query: { a: undefined }, attachments: "" });
    expect("items" in d).toBe(false);
    expect("query" in d).toBe(false);
    expect("attachments" in d).toBe(false);
  });

  it("keeps the first 8 facts, distinct even when labels collide after cutting", async () => {
    const long = "L".repeat(60);
    const facts: Record<string, string | number | boolean> = {};
    for (let i = 0; i < 10; i++) facts[`${long}${i}`] = i;
    const d = toContractDisplay({ ...base, facts });
    expect(Object.keys(d.facts)).toHaveLength(8);
    expect(Object.values(d.facts)).toEqual([0, 1, 2, 3, 4, 5, 6, 7]);
    await expectAccepted(d);
  });

  it('keeps a "__proto__" label as an own fact', async () => {
    const facts = JSON.parse('{"__proto__": "x", "a": 1}') as Record<string, string | number>;
    const d = toContractDisplay({ ...base, facts });
    expect(Object.keys(d.facts)).toEqual(["__proto__", "a"]);
    expect(Object.getPrototypeOf(d.facts)).toBe(Object.prototype);
    await expectAccepted(d);
  });

  it("turns non-finite numbers into strings (the contract refuses them)", async () => {
    const d = toContractDisplay({ ...base, facts: { a: NaN, b: Infinity } });
    expect(d.facts).toEqual({ a: "NaN", b: "Infinity" });
    await expectAccepted(d);
  });

  it("lone surrogates become spaces instead of reaching the contract encoder", async () => {
    const d = toContractDisplay({
      ...base,
      headline: "a\ud800b",
      items: ["\udc00x"],
      facts: { "l\ud800": "v\udfff" },
      query: { q: "\ud800" },
    });
    expect(d.headline).toBe("a b");
    await expectAccepted(d);
  });

  it("opaqueBody is sanitised and kept", async () => {
    const d = toContractDisplay({ ...base, opaqueBody: "composed,\n2 segments" });
    expect(d.opaqueBody).toBe("composed, 2 segments");
    await expectAccepted(d);
  });

  it("the method is shown as given (host value) and the path middle-cut as the dialog does", () => {
    const path = "/a/" + "b".repeat(400) + "/END";
    const d = toContractDisplay({ ...base, method: "DELETE", path });
    expect(d.requestLine!.startsWith("DELETE /a/")).toBe(true);
    expect(d.requestLine!.endsWith("/END")).toBe(true);
  });
});
