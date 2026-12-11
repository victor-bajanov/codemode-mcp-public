import { describe, it, expect } from "vitest";
import { scrub, scrubber, scrubDeep, scrubForms, REDACTED, SCRUB_MAX_ARRAY } from "../scrub";

const V = "dummy+secret/value=01 é\"\\<x>";
const PLAIN = "dummy-cookie-value-0001";

function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}
function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}
const utf8 = (s: string) => new TextEncoder().encode(s);
const hex = (s: string) => Buffer.from(utf8(s)).toString("hex");

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function expectGone(out: string, value: string) {
  expect(out).toContain(REDACTED);
  expect(out).not.toContain(value);
}

describe("scrub: textual forms at any offset", () => {
  const forms: [string, (v: string) => string][] = [
    ["raw", (v) => v],
    ["encodeURIComponent", (v) => encodeURIComponent(v)],
    ["encodeURIComponent, lower-case escapes", (v) => encodeURIComponent(v).replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase())],
    ["encodeURI", (v) => encodeURI(v)],
    ["form encoding", (v) => new URLSearchParams({ k: v }).toString().slice(2)],
    ["form encoding via encodeURIComponent and +", (v) => encodeURIComponent(v).replace(/%20/g, "+")],
    ["JSON-escaped", (v) => JSON.stringify(v).slice(1, -1)],
    ["JSON-escaped twice", (v) => JSON.stringify(JSON.stringify(v).slice(1, -1)).slice(1, -1)],
    ["lower-case hex", (v) => hex(v)],
    ["upper-case hex", (v) => hex(v).toUpperCase()],
  ];
  for (const [name, enc] of forms) {
    it(`redacts the ${name} form, alone and inside other text`, () => {
      const form = enc(V);
      for (const text of [form, `pre${form}`, `${form}post`, `a b c ${form} d e f`, `${form}${form}`]) {
        const out = scrub(text, [V]);
        expectGone(out, form);
      }
    });
  }
});

describe("scrub: base64 and base64url in all three alignments inside a larger blob", () => {
  for (const [name, enc] of [
    ["base64", b64],
    ["base64url", b64url],
  ] as const) {
    for (let before = 0; before < 6; before++) {
      for (let after = 0; after < 4; after++) {
        it(`${name}: ${before} bytes before, ${after} after`, () => {
          for (const value of [V, PLAIN]) {
            const blob = enc(concat(utf8("Q".repeat(before)), utf8(value), utf8("Z".repeat(after))));
            const out = scrub(`body=${blob};`, [value]);
            expect(out).toContain(REDACTED);
            // The value's own bytes can no longer be decoded from what is left.
            const decoded = Buffer.from(out.replace("body=", "").replace(";", "").split(REDACTED).join(""), name).toString("latin1");
            expect(decoded).not.toContain(value.slice(1, -1));
          }
        });
      }
    }
  }

  it("redacts a value base64-encoded on its own, with padding", () => {
    const out = scrub(b64(utf8(PLAIN)), [PLAIN]);
    expect(out).not.toContain(b64(utf8(PLAIN)).slice(0, 8));
  });
});

describe("scrubForms", () => {
  it("lists the raw form and the encoded forms, longest first, no duplicates", () => {
    const forms = scrubForms(V);
    expect(forms).toContain(V);
    expect(forms).toContain(encodeURIComponent(V));
    expect(forms).toContain(hex(V).toUpperCase());
    expect(new Set(forms).size).toBe(forms.length);
    for (let i = 1; i < forms.length; i++) expect(forms[i - 1]!.length).toBeGreaterThanOrEqual(forms[i]!.length);
  });

  it("gives at least three base64 and three base64url cores of a plain value", () => {
    const forms = scrubForms(PLAIN);
    const cores = forms.filter((f) => /^[A-Za-z0-9+/_-]+$/.test(f) && f !== PLAIN && !/^[0-9a-fA-F]+$/.test(f));
    expect(cores.length).toBeGreaterThanOrEqual(3);
  });
});

describe("scrub: no false positives", () => {
  it("leaves text unchanged when no values are set", () => {
    const text = "nothing secret here: ZHVtbXk= 64756d6d79 %41 \\u0041";
    expect(scrub(text, [])).toBe(text);
  });

  it("leaves text unchanged when the value does not occur", () => {
    const text = "a perfectly ordinary response body";
    expect(scrub(text, [PLAIN])).toBe(text);
  });

  it("ignores values that are not strings or are shorter than 8 characters", () => {
    expect(scrub("abc short1 x", ["abc", "short1", 5 as never, null as never])).toBe("abc short1 x");
  });
});

describe("scrubDeep", () => {
  it("scrubs strings and object keys at any depth and leaves the input untouched", () => {
    const input = {
      a: `x${PLAIN}y`,
      list: [1, true, null, { [PLAIN]: "k", nested: [b64(utf8(PLAIN))] }],
      [`key-${encodeURIComponent(PLAIN)}`]: "v",
    };
    const snapshot = JSON.stringify(input);
    const out = scrubDeep(input, [PLAIN]);
    const s = JSON.stringify(out);
    expect(s).not.toContain(PLAIN);
    expect(s).not.toContain(b64(utf8(PLAIN)).slice(0, 12));
    expect(s).toContain(REDACTED);
    expect(JSON.stringify(input)).toBe(snapshot);
    expect((out as { list: unknown[] }).list.slice(0, 3)).toEqual([1, true, null]);
  });

  it("redacts a number whose digits are a value", () => {
    const out = scrubDeep({ n: 123456789012 }, ["123456789012"]);
    expect(JSON.stringify(out)).not.toContain("123456789012");
  });

  it("does not let a __proto__ key change the prototype", () => {
    const input = JSON.parse(`{"__proto__": {"polluted": "${PLAIN}"}}`);
    const out = scrubDeep(input, [PLAIN]) as Record<string, unknown>;
    expect(Object.getPrototypeOf(out)).toBe(Object.prototype);
    expect(Object.keys(out)).toEqual(["__proto__"]);
    expect(JSON.stringify(out)).not.toContain(PLAIN);
  });

  it("returns the same value when no values are set", () => {
    const input = { a: "b", c: [1, 2] };
    expect(scrubDeep(input, [])).toEqual(input);
  });

  it("does not loop on a cycle", () => {
    const a: Record<string, unknown> = { s: PLAIN };
    a.self = a;
    const out = scrubDeep(a, [PLAIN]);
    expect(JSON.stringify((out as { s: string }).s)).not.toContain(PLAIN);
  });
});

describe("scrub: decoded views (C adjudication R2)", () => {
  const B = "Zm9v+YmFy/cXV4==";
  const C = "sess'ion|tok&en-12345";
  const pctAll = (s: string) => [...Buffer.from(utf8(s))].map((b) => `%${b.toString(16).padStart(2, "0").toUpperCase()}`).join("");
  const xAll = (s: string) => [...Buffer.from(utf8(s))].map((b) => `\\x${b.toString(16).padStart(2, "0")}`).join("");
  const mixHex = (h: string) => {
    let n = 0;
    return [...h].map((c) => (/[a-f]/i.test(c) ? (n++ % 2 ? c.toUpperCase() : c.toLowerCase()) : c)).join("");
  };
  const wrap76 = (s: string) => s.replace(/.{76}/g, "$&\r\n");
  const rows: [string, string, string][] = [
    ["Python quote", B, "Zm9v%2BYmFy/cXV4%3D%3D"],
    ["partial percent-encoding", B, "Zm9v%2BYmFy%2FcXV4=="],
    ["mixed-case escapes", B, "Zm9v%2bYmFy%2FcXV4%3d%3D"],
    ["double encoding", B, "Zm9v%252BYmFy%252FcXV4%253D%253D"],
    ["every byte percent-encoded", B, pctAll(B)],
    ["every byte percent-encoded, cookie", C, pctAll(C)],
    ["Chrome query: ' as %27, pipe raw", C, "sess%27ion|tok%26en-12345"],
    ["PHP \\/", B, "Zm9v+YmFy\\/cXV4=="],
    ["\\u002B / \\u002f", B, "Zm9v\\u002BYmFy\\u002fcXV4\\u003D\\u003d"],
    ["\\x-prefixed hex", B, xAll(B)],
    ["HTML entities in an attribute", B, '<a title="Zm9v&#43;YmFy&#x2F;cXV4&#X3D;&#61;">'],
    ["HTML &#47; and &amp;", C, "<i data-v=\"sess&apos;ion|tok&amp;en-12345\">"],
    ["HTML &#47;", "path/to/secret-123", "path&#47;to&#47;secret-123"],
    ["mixed-case hex", C, mixHex(Buffer.from(utf8(C)).toString("hex"))],
    ["hex separated by spaces", C, Buffer.from(utf8(C)).toString("hex").replace(/(..)(?!$)/g, "$1 ")],
    ["hex of UTF-16LE", C, Buffer.from(C, "utf16le").toString("hex")],
    ["hex of UTF-16LE, upper", C, Buffer.from(C, "utf16le").toString("hex").toUpperCase()],
  ];
  for (const [name, value, form] of rows) {
    it(`catches ${name}`, () => {
      const out = scrub(`prefix ${form} suffix`, [value]);
      expect(out).toContain(REDACTED);
      expect(out).not.toContain(form);
    });
  }

  for (let k = 0; k < 3; k++) {
    it(`catches base64 with a CRLF every 76 characters, alignment ${k}`, () => {
      for (const value of [B, C]) {
        const blob = concat(utf8("F".repeat(50 + k)), utf8(value), utf8("T".repeat(40)));
        const b64s = wrap76(b64(blob));
        expect(b64s).toContain("\r\n");
        const out = scrub(b64s, [value]);
        expect(out).toBe(REDACTED);
        const urls = wrap76(b64url(blob));
        expect(scrub(urls, [value])).toBe(REDACTED);
      }
    });
    it(`catches base64 and base64url of UTF-16LE, alignment ${k}`, () => {
      const blob = concat(utf8("F".repeat(k)), new Uint8Array(Buffer.from(C, "utf16le")), utf8("TT"));
      for (const enc of [b64(blob), b64url(blob)]) {
        const out = scrub(`x=${enc}`, [C]);
        expect(out).toContain(REDACTED);
        expect(Buffer.from(out.replace("x=", "").split(REDACTED).join(""), "base64").toString("utf16le")).not.toContain(C.slice(2, -2));
      }
    });
  }

  it("leaves text with %, \\ and & but no value unchanged", () => {
    const text = "100% of a\\b & c &amp; %41%42 \\u0041 &#65; \\x41";
    expect(scrub(text, [C, B])).toBe(text);
  });

  it("scrubs a 4 MiB string with many % runs in under 1 s", () => {
    const text = "%41%42%43 x \\u0041 &amp; ".repeat(Math.ceil((4 * 1024 * 1024) / 25));
    const t = performance.now();
    scrub(text, [C, B]);
    expect(performance.now() - t).toBeLessThan(1_000);
  });
});

describe("scrubForms: UTF-16LE needles", () => {
  it("includes the UTF-16LE hex in both cases", () => {
    const C = "sess'ion|tok&en-12345";
    const forms = scrubForms(C);
    expect(forms).toContain(Buffer.from(C, "utf16le").toString("hex"));
    expect(forms).toContain(Buffer.from(C, "utf16le").toString("hex").toUpperCase());
  });
});

describe("scrubDeep: input that is not plain JSON (R9)", () => {
  it("never calls or copies toJSON", () => {
    const out = scrubDeep({ a: { toJSON() { return PLAIN; } } }, [PLAIN]);
    expect(JSON.stringify(out)).not.toContain(PLAIN);
  });

  it("functions and symbols become [redacted]", () => {
    expect(scrubDeep({ f: () => PLAIN, s: Symbol(PLAIN) }, [PLAIN])).toEqual({ f: REDACTED, s: REDACTED });
  });

  it("a Uint8Array of the value's bytes becomes [redacted]", () => {
    expect(scrubDeep({ b: utf8(PLAIN) }, [PLAIN])).toEqual({ b: REDACTED });
    expect(scrubDeep([new Map([[PLAIN, 1]]), new Date(0)], [PLAIN])).toEqual([REDACTED, REDACTED]);
  });

  it("a shared-reference DAG 40 levels deep finishes in under 100 ms", () => {
    let node: Record<string, unknown> = { leaf: PLAIN };
    for (let i = 0; i < 40; i++) node = { l: node, r: node };
    const t = performance.now();
    const out = scrubDeep(node, [PLAIN]);
    expect(performance.now() - t).toBeLessThan(100);
    let n = out as Record<string, unknown>;
    for (let i = 0; i < 40; i++) n = n.l as Record<string, unknown>;
    expect(n.leaf).toBe(REDACTED);
  });

  it("20 000 levels of nesting do not throw and are redacted below the cap", () => {
    let node: unknown = PLAIN;
    for (let i = 0; i < 20_000; i++) node = { n: node };
    let out: unknown;
    expect(() => (out = scrubDeep(node, [PLAIN]))).not.toThrow();
    expect(JSON.stringify(out)).not.toContain(PLAIN);
    expect(JSON.stringify(out)).toContain(REDACTED);
  });
});

describe("scrubber input (R10)", () => {
  it("accepts any iterable", () => {
    expect(scrubber(new Set([PLAIN]))(`a${PLAIN}b`)).toBe(`a${REDACTED}b`);
  });
  it("throws a TypeError on anything else", () => {
    for (const bad of [5, undefined, null, {}, PLAIN]) {
      expect(() => scrubber(bad as never)).toThrow(TypeError);
      expect(() => scrubber(bad as never)).toThrow("scrub: values must be iterable");
    }
  });
});

describe("scrub: round 2 (C adjudication R2-1 to R2-8)", () => {
  const S = "s%3AabcDEF123.sig/with+chars";
  const B2 = "Zm9v+YmFy/cXV4==";
  const C2 = "sess'ion|tok&en-12345";
  const gone = (text: string, value: string) => {
    const out = scrub(`pre ${text} post`, [value]);
    expect(out).toContain(REDACTED);
    expect(out).not.toContain(text);
  };

  it("R2-1: a value holding %XX is caught in its decoded forms", () => {
    gone("s:abcDEF123.sig/with+chars", S);
    gone("s%3AabcDEF123.sig\\/with+chars", S);
    gone("s%3AabcDEF123.sig&#x2F;with+chars", S);
  });

  it("R2-2: + for space from encoders other than JavaScript's", () => {
    gone("tok+en%2Aw%2Fxyz", "tok en*w/xyz");
    gone("Bearer+abc~def!gh%2Fij".replace("!", "%21"), "Bearer abc~def!gh/ij");
  });

  it("R2-3: a bad byte next to a percent-encoded value does not hide it", () => {
    gone(`${encodeURIComponent(B2)}%FF`, B2);
    gone(`%E2${encodeURIComponent(B2)}`, B2);
    // every byte percent-encoded, so no precise needle matches and only the
    // decoded view can catch it
    const all = [...Buffer.from(utf8(B2))].map((b) => `%${b.toString(16).padStart(2, "0").toUpperCase()}`).join("");
    gone(`${all}%FF`, B2);
    gone(`%E2${all}`, B2);
  });

  for (let k = 0; k < 3; k++) {
    it(`R2-4: base64 wrapped with an escaped \\r\\n every 76 characters, alignment ${k}`, () => {
      const blob = concat(utf8("F".repeat(50 + k)), utf8(C2), utf8("T".repeat(40)));
      const wrapped = b64(blob).replace(/.{76}/g, "$&\\r\\n");
      expect(wrapped).toContain("\\r\\n");
      expect(scrub(wrapped, [C2])).toBe(REDACTED);
    });
  }

  it("R2-4: upper-case hex with an escaped \\n in the middle", () => {
    const h = Buffer.from(utf8(C2)).toString("hex").toUpperCase();
    gone(`${h.slice(0, 10)}\\n${h.slice(10)}`, C2);
  });

  it("R2-4: hex separated by %20", () => {
    gone(Buffer.from(utf8(C2)).toString("hex").replace(/(..)(?!$)/g, "$1%20"), C2);
  });

  it("R2-6: an array longer than SCRUB_MAX_ARRAY is redacted without being walked", () => {
    expect(SCRUB_MAX_ARRAY).toBe(1_000_000);
    const arr: unknown[] = [];
    arr.length = 3e7;
    arr[12_345_678] = PLAIN;
    const t = performance.now();
    expect(scrubDeep({ a: arr }, [PLAIN])).toEqual({ a: REDACTED });
    expect(performance.now() - t).toBeLessThan(100);
  });

  it("R2-8: an entity wrapping a percent escape needs the second round (V2)", () => {
    gone("Zm9v&#37;2BYmFy/cXV4==", B2);
  });
});
