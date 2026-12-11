import { describe, it, expect } from "vitest";
import type { ConsumerEntry, Locator } from "@papers-please/contract";
import { selectEntry, locatorsCoverExact, normaliseTargetHost } from "../select";

const HOST = "app.example.com";
const e = (ref: string, locators: Locator[]): ConsumerEntry => ({ ref, label: ref, locators });

describe("normaliseTargetHost", () => {
  it("normalises a bare host and refuses anything else", () => {
    expect(normaliseTargetHost("App.Example.COM")).toBe(HOST);
    expect(normaliseTargetHost("app.example.com.")).toBe(HOST);
    expect(normaliseTargetHost("bücher.example")).toBe("xn--bcher-kva.example");
    for (const bad of [
      "",
      "https://app.example.com",
      "app.example.com:443",
      "app.example.com/x",
      "user@app.example.com",
      "*.example.com",
      "10.0.0.1",
      "[::1]",
      " app.example.com",
      "app.example.com?x",
      42,
      null,
    ]) {
      expect(normaliseTargetHost(bad as never)).toBeNull();
    }
  });
});

describe("selectEntry", () => {
  it("returns the single entry with an exact locator for the host", () => {
    const one = e("one", [{ host: HOST, match: "exact" }]);
    expect(selectEntry([e("other", [{ host: "other.example.com", match: "exact" }]), one], HOST)).toBe(one);
  });

  it("returns undefined for zero matches", () => {
    expect(selectEntry([], HOST)).toBeUndefined();
    expect(selectEntry([e("x", [{ host: "example.com", match: "exact" }])], HOST)).toBeUndefined();
  });

  it("returns undefined for two matches", () => {
    const a = e("a", [{ host: HOST, match: "exact" }]);
    const b = e("b", [{ host: "APP.example.com", match: "exact" }]);
    expect(selectEntry([a, b], HOST)).toBeUndefined();
  });

  it("does not count a subdomains-only match", () => {
    expect(selectEntry([e("s", [{ host: "example.com", match: "subdomains" }])], HOST)).toBeUndefined();
    expect(selectEntry([e("s", [{ host: HOST, match: "subdomains" }])], HOST)).toBeUndefined();
  });

  it("counts an entry once even when it has the exact locator twice", () => {
    const a = e("a", [{ host: HOST, match: "exact" }, { host: "app.example.com.", match: "exact" }]);
    expect(selectEntry([a], HOST)).toBe(a);
  });

  it("normalises the hosts on both sides", () => {
    const a = e("a", [{ host: "App.Example.com.", match: "exact" }]);
    expect(selectEntry([a], "APP.example.com")).toBe(a);
  });

  it("returns undefined for an invalid host", () => {
    const a = e("a", [{ host: HOST, match: "exact" }]);
    expect(selectEntry([a], "https://app.example.com")).toBeUndefined();
  });
});

describe("locatorsCoverExact", () => {
  it("is true only for an exact locator equal to the host after normalisation", () => {
    expect(locatorsCoverExact([{ host: HOST, match: "exact" }], HOST)).toBe(true);
    expect(locatorsCoverExact([{ host: "APP.EXAMPLE.COM.", match: "exact" }], HOST)).toBe(true);
    expect(locatorsCoverExact([{ host: "example.com", match: "subdomains" }], HOST)).toBe(false);
    expect(locatorsCoverExact([{ host: HOST, match: "subdomains" }], HOST)).toBe(false);
    expect(locatorsCoverExact([{ host: "other.example.com", match: "exact" }], HOST)).toBe(false);
    expect(locatorsCoverExact([{ host: "app.example.com.evil.test", match: "exact" }], HOST)).toBe(false);
    expect(locatorsCoverExact([], HOST)).toBe(false);
    expect(locatorsCoverExact([{ host: HOST, match: "exact" }], "app.example.com:8443")).toBe(false);
  });

  it("tolerates malformed input without throwing", () => {
    expect(locatorsCoverExact(null as never, HOST)).toBe(false);
    expect(locatorsCoverExact([null, 5, { host: 5, match: "exact" }] as never, HOST)).toBe(false);
  });
});
