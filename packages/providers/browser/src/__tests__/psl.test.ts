// Card P (plan §9, owner decision 2): the vendored Public Suffix List.
//
// The upstream vectors are read from the vendored tests/test_psl.txt at test
// time (never copied by hand), so a re-vendor runs the new vectors. Inputs and
// expected values go through the same `new URL` host normalisation the
// provider applies before it calls into src/psl, which is how the mixed-case
// and Unicode (IDN) vectors are exercised.

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { publicSuffix, registrableDomain } from "../psl";

const VECTORS_PATH = fileURLToPath(new URL("../psl/test_psl.txt", import.meta.url));

interface Vector {
  line: number;
  input: string | null;
  expected: string | null;
}

function parseVectors(text: string): Vector[] {
  const out: Vector[] = [];
  const re = /^checkPublicSuffix\((null|'[^']*'), (null|'[^']*')\);$/;
  text.split("\n").forEach((raw, i) => {
    const line = raw.trim();
    if (!line.startsWith("checkPublicSuffix(")) return;
    const m = re.exec(line);
    if (!m) throw new Error(`unparsed vector at line ${i + 1}`);
    const arg = (s: string) => (s === "null" ? null : s.slice(1, -1));
    out.push({ line: i + 1, input: arg(m[1]!), expected: arg(m[2]!) });
  });
  return out;
}

// The provider's normalisation: the host of `new URL`. An input `new URL`
// rejects is not a host the provider can ever see.
function normaliseHost(h: string): string | undefined {
  try {
    return new URL(`http://${h}/`).hostname;
  } catch {
    return undefined;
  }
}

const vectors = parseVectors(readFileSync(VECTORS_PATH, "utf8"));

describe("vendored test_psl.txt vectors", () => {
  it("parses every checkPublicSuffix line in the vendored file", () => {
    // 78 active vectors in the pinned file; the four commented-out `.local`
    // ones start with `//` and are skipped. The parser throws on any
    // `checkPublicSuffix(` line it cannot read, so none is silently dropped.
    expect(vectors.length).toBe(78);
    expect(vectors.some((v) => v.input === null)).toBe(true);
    expect(vectors.some((v) => v.input !== null && /[^\x00-\x7f]/.test(v.input))).toBe(true);
  });

  it.each(vectors.map((v) => [v.line, v.input, v.expected] as const))(
    "line %i: %s -> %s",
    (_line, input, expected) => {
      const host = input === null ? null : normaliseHost(input);
      const want = expected === null ? undefined : normaliseHost(expected);
      if (expected !== null) expect(want).toBeDefined();
      const got = registrableDomain(host as unknown as string);
      expect(got).toBe(want);
    },
  );
});

describe("publicSuffix / registrableDomain: rule kinds", () => {
  it("exact rules, longest wins (com.au over au)", () => {
    expect(publicSuffix("example.com.au")).toBe("com.au");
    expect(registrableDomain("example.com.au")).toBe("example.com.au");
    expect(registrableDomain("a.b.example.com.au")).toBe("example.com.au");
    expect(registrableDomain("com.au")).toBeUndefined();
    expect(publicSuffix("com.au")).toBe("com.au");
  });

  it("wildcard rules (*.ck, *.mm, *.kobe.jp)", () => {
    expect(publicSuffix("b.test.ck")).toBe("test.ck");
    expect(registrableDomain("a.b.test.ck")).toBe("b.test.ck");
    expect(publicSuffix("c.mm")).toBe("c.mm");
    expect(registrableDomain("c.mm")).toBeUndefined();
    expect(registrableDomain("x.y.c.kobe.jp")).toBe("y.c.kobe.jp");
  });

  it("exception rules win (!www.ck, !city.kobe.jp)", () => {
    expect(publicSuffix("www.ck")).toBe("ck");
    expect(registrableDomain("a.www.ck")).toBe("www.ck");
    expect(publicSuffix("city.kobe.jp")).toBe("kobe.jp");
    expect(registrableDomain("www.city.kobe.jp")).toBe("city.kobe.jp");
  });

  it("default rule * for an unlisted TLD", () => {
    expect(publicSuffix("foo.notatld-xyz")).toBe("notatld-xyz");
    expect(registrableDomain("a.foo.notatld-xyz")).toBe("foo.notatld-xyz");
    expect(publicSuffix("notatld-xyz")).toBe("notatld-xyz");
    expect(registrableDomain("notatld-xyz")).toBeUndefined();
  });

  it("private-section entries are rules (github.io, blogspot.com)", () => {
    expect(publicSuffix("victor.github.io")).toBe("github.io");
    expect(registrableDomain("victor.github.io")).toBe("victor.github.io");
    expect(registrableDomain("other.github.io")).not.toBe(registrableDomain("victor.github.io"));
    expect(registrableDomain("github.io")).toBeUndefined();
    expect(registrableDomain("a.b.blogspot.com")).toBe("b.blogspot.com");
    // github.com itself stays an ordinary registrable domain.
    expect(registrableDomain("api.github.com")).toBe("github.com");
  });

  it("IDN rules match in A-label form", () => {
    expect(publicSuffix("xn--85x722f.xn--55qx5d.cn")).toBe("xn--55qx5d.cn");
    expect(registrableDomain("www.xn--85x722f.xn--fiqs8s")).toBe("xn--85x722f.xn--fiqs8s");
  });
});

describe("publicSuffix / registrableDomain: edge inputs are undefined", () => {
  const BAD: Array<[string, unknown]> = [
    ["empty", ""],
    ["null", null],
    ["undefined", undefined],
    ["number", 42],
    ["leading dot", ".example.com"],
    ["double trailing dot", "example.com.."],
    ["trailing dot on IPv4", "1.2.3.4."],
    ["trailing dot on hex last label", "foo.0x7f."],
    ["empty label", "a..example.com"],
    ["lone dot", "."],
    ["IPv4", "192.168.0.1"],
    ["IPv4-like numeric last label", "1.2.3"],
    ["hex last label", "foo.0x7f"],
    ["IPv6 bracketed", "[::1]"],
    ["IPv6 bare", "::1"],
    ["host:port", "example.com:443"],
    ["upper case (not normalised)", "Example.com"],
    ["Unicode (not normalised)", "食狮.com.cn"],
    ["whitespace", "example .com"],
    ["slash", "example.com/x"],
    ["percent", "exa%41mple.com"],
  ];
  it.each(BAD)("%s", (_name, input) => {
    expect(publicSuffix(input as string)).toBeUndefined();
    expect(registrableDomain(input as string)).toBeUndefined();
  });

  it("a host that is itself a public suffix has no registrable domain", () => {
    expect(registrableDomain("com")).toBeUndefined();
    expect(registrableDomain("co.uk")).toBeUndefined();
    expect(publicSuffix("co.uk")).toBe("co.uk");
  });

  it("wildcard parent is itself a public suffix (Chromium)", () => {
    expect(registrableDomain("kobe.jp")).toBeUndefined();
    expect(publicSuffix("kobe.jp")).toBe("kobe.jp");
    expect(registrableDomain("compute.amazonaws.com")).toBeUndefined();
    expect(publicSuffix("compute.amazonaws.com")).toBe("compute.amazonaws.com");
    expect(registrableDomain("nom.br")).toBeUndefined();
    expect(registrableDomain("sch.uk")).toBeUndefined();
    // Unchanged around it.
    expect(registrableDomain("a.kobe.jp")).toBeUndefined();
    expect(registrableDomain("b.a.kobe.jp")).toBe("b.a.kobe.jp");
    expect(registrableDomain("city.kobe.jp")).toBe("city.kobe.jp");
    expect(registrableDomain("www.ck")).toBe("www.ck");
  });

  it("one trailing dot is kept on both results (Chromium GetRegistryImpl)", () => {
    expect(registrableDomain("example.com.")).toBe("example.com.");
    expect(publicSuffix("example.com.")).toBe("com.");
    expect(publicSuffix("com.")).toBe("com.");
    expect(registrableDomain("com.")).toBeUndefined();
    expect(registrableDomain("a.b.kobe.jp.")).toBe("a.b.kobe.jp.");
    expect(registrableDomain("kobe.jp.")).toBeUndefined();
  });

  it("allows underscores and hyphens in labels", () => {
    expect(registrableDomain("_dmarc.my-site.example.com")).toBe("example.com");
  });
});
