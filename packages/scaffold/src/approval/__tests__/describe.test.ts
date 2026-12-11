// Behaviour 7 (action sentence) and the approval target (Card 2).

import { describe, it, expect } from "vitest";
import { LIMITS } from "@papers-please/contract";
import type { SurfaceReviewEntry, InspectRequest } from "@local/shared";
import { cleanDialogText } from "../../elicit";
import { actionFor, specSummaryOf, targetFor } from "../describe";

const elicit = (approval?: SurfaceReviewEntry["approval"]): SurfaceReviewEntry => ({
  decision: "elicit",
  ...(approval ? { approval } : {}),
});
const T = { kind: "path", value: "/gmail/v1/users/me/messages/18c2f" };
const LONE = /\p{Cs}/u;

function wellFormedClean(s: string): void {
  expect(LONE.test(s)).toBe(false);
  expect(cleanDialogText(s)).toBe(s);
  expect(s.length).toBeLessThanOrEqual(LIMITS.action);
  expect(s.length).toBeGreaterThan(0);
}

describe("actionFor", () => {
  it("1. describe, with {target} replaced by the target value", () => {
    expect(actionFor(elicit({ describe: "Permanently delete Gmail messages" }), "Summary", "op", T)).toBe(
      "Permanently delete Gmail messages",
    );
    expect(actionFor(elicit({ describe: "Delete {target} now" }), undefined, "op", T)).toBe(
      `Delete ${T.value} now`,
    );
    expect(actionFor(elicit({ describe: "{target} and {target}" }), undefined, "op", { kind: "id", value: "x" })).toBe(
      "x and x",
    );
  });

  it("2. else the raw spec summary", () => {
    expect(actionFor(elicit(), "Create a new task in optical's planner.", "op", T)).toBe(
      "Create a new task in optical's planner.",
    );
  });

  it("3. else Requires approval: <operationId>", () => {
    expect(actionFor(elicit(), undefined, "gmail.users.messages.batchDelete", T)).toBe(
      "Requires approval: gmail.users.messages.batchDelete",
    );
    expect(actionFor(elicit({ describe: " ​ " }), "  ", "op", T)).toBe("Requires approval: op");
  });

  it("the target is substituted once, never re-scanned (no template injection, no $ patterns)", () => {
    const evil = { kind: "path", value: "{target}$&$'$`" };
    expect(actionFor(elicit({ describe: "Delete {target}" }), undefined, "op", evil)).toBe("Delete {target}$&$'$`");
  });

  it("cuts the target, not the static text, to keep the sentence within 160 units", () => {
    const long = { kind: "path", value: "/x/" + "y".repeat(400) };
    const a = actionFor(elicit({ describe: "Delete {target} permanently" }), undefined, "op", long);
    wellFormedClean(a);
    expect(a.startsWith("Delete /x/y")).toBe(true);
    expect(a.endsWith(" permanently")).toBe(true);
  });

  it("is clean, well-formed and ≤160 units whatever the inputs (astral, controls, lone surrogates)", () => {
    const nasty = "😀‮\n\ud800".repeat(200);
    for (const a of [
      actionFor(elicit({ describe: nasty + "{target}" + nasty }), undefined, "op", { kind: "k", value: nasty }),
      actionFor(elicit(), nasty, "op", T),
      actionFor(elicit(), undefined, nasty, T),
      actionFor(elicit({ describe: "{target}" }), undefined, "op", { kind: "k", value: nasty }),
    ]) wellFormedClean(a);
  });

  it("never contains body text: it reads only describe, the summary, the operationId and the target", () => {
    // The signature has no body or upstream input; a describe with no
    // {target} ignores the target entirely.
    expect(actionFor(elicit({ describe: "Static text" }), "Summary", "op", { kind: "k", value: "SECRET-BODY" })).toBe(
      "Static text",
    );
    expect(actionFor.length).toBe(4);
  });
});

describe("specSummaryOf", () => {
  const spec = {
    paths: {
      "/a": {
        post: { operationId: "a.create", summary: "Create an a", description: "IGNORED" },
        parameters: [{ name: "x" }],
      },
      "/b": { get: { operationId: "b.get", description: "only a description" } },
    },
  };
  it("returns the raw summary of the operation", () => {
    expect(specSummaryOf(spec, "a.create")).toBe("Create an a");
  });
  it("is undefined without a summary or operation", () => {
    expect(specSummaryOf(spec, "b.get")).toBeUndefined();
    expect(specSummaryOf(spec, "nope")).toBeUndefined();
    expect(specSummaryOf({}, "a.create")).toBeUndefined();
  });
  it("ignores a non-string summary", () => {
    expect(specSummaryOf({ paths: { "/a": { post: { operationId: "x", summary: 5 } } } }, "x")).toBeUndefined();
  });
});

describe("targetFor", () => {
  it("defaults to the path as sent", () => {
    expect(targetFor(elicit(), { id: "1" }, "/things/1")).toEqual({ kind: "path", value: "/things/1" });
  });

  it("cuts a long default path to LIMITS.targetValue, keeping the tail", () => {
    const t = targetFor(elicit(), {}, "/a/" + "b".repeat(400) + "/ID9");
    expect(t.value.length).toBeLessThanOrEqual(LIMITS.targetValue);
    expect(t.value.endsWith("/ID9")).toBe(true);
    expect(cleanDialogText(t.value)).toBe(t.value);
  });

  it("calls approval.target with a request holding only a copy of pathParams", () => {
    let seen: InspectRequest | undefined;
    const params = { messageId: "m1" };
    const t = targetFor(
      elicit({
        target: (req) => {
          seen = req;
          return { kind: "message", value: req.pathParams!.messageId! };
        },
      }),
      params,
      "/m/m1",
    );
    expect(t).toEqual({ kind: "message", value: "m1" });
    expect(Object.keys(seen!)).toEqual(["pathParams"]);
    expect(seen!.pathParams).toEqual(params);
    expect(seen!.pathParams).not.toBe(params);
  });

  it("a target function cannot mutate the caller's pathParams", () => {
    const params = { id: "1" };
    targetFor(
      elicit({
        target: (req) => {
          try { (req.pathParams as Record<string, string>).id = "2"; } catch { /* frozen */ }
          return { kind: "id", value: "1" };
        },
      }),
      params,
      "/x/1",
    );
    expect(params.id).toBe("1");
  });

  it("cleans and bounds a custom target value", () => {
    const t = targetFor(elicit({ target: () => ({ kind: "host", value: "a‮\nb" + "c".repeat(400) }) }), {}, "/x");
    expect(t.value.startsWith("a b")).toBe(true);
    expect(t.value.length).toBeLessThanOrEqual(LIMITS.targetValue);
  });

  it("throws (fixed text) on a bad kind, an empty value, a malformed result or a throwing extractor", () => {
    const bad = [
      () => ({ kind: "Host", value: "x" }),
      () => ({ kind: "k".repeat(33), value: "x" }),
      () => ({ kind: "host", value: " ​" }),
      () => ({ kind: "host" }),
      () => null,
      () => { throw new Error("SECRET upstream text"); },
    ] as unknown as Array<NonNullable<NonNullable<SurfaceReviewEntry["approval"]>["target"]>>;
    for (const target of bad) {
      let msg = "";
      try { targetFor(elicit({ target }), {}, "/x"); } catch (e) { msg = (e as Error).message; }
      expect(msg).toBe("approval target: invalid");
    }
  });

  it("throws on an empty default path", () => {
    expect(() => targetFor(elicit(), {}, "")).toThrow("approval target: invalid");
  });
});
