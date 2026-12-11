// PP-S1 — A released value never reaches the model in any encoded form
// (browser provider plan §2.2 Suite S, Card C; integration design §5.4, §9.2 S1).
//
// Attacker: a prompt-injected model, or a page it drives, that wants a
//   released credential back in the tool result. Plain echo is the obvious
//   path; the cheaper ones are encodings the host would not recognise: the
//   page URL-encodes it into a query, a script base64s it into a response
//   body (`Network.getResponseBody` with `base64Encoded`), a log line hex-
//   dumps it, a JSON serialiser escapes its quotes and backslashes, and the
//   encoded copy sits at an arbitrary byte offset inside a larger blob.
// Precondition: a value is live in the holder; the envelope the model gets
//   (result, sandbox logs, `errors[].message`, a thrown error's message)
//   passes through `scrubDeep` with the run's `scrubValues()` (Card I wires the
//   exit; this file proves the forms and the walk).
// Payloads: each dummy value placed raw, `encodeURIComponent`d (upper- and
//   lower-case escapes), `encodeURI`d, form-encoded, JSON-escaped once and
//   twice, hex (both cases), and base64 / base64url behind 0..5 filler bytes
//   with 0..3 trailing bytes, in strings and in object keys, at depth.
// Control: `scrubForms` lists every form; base64 and base64url are matched
//   in all three alignments by their neighbour-independent core; `scrubDeep`
//   walks strings, keys and numbers. A refusal from the secrets package is a
//   fixed text and carries no value.
//
// Pre-fix reasoning: a scrub that matched the raw value only leaves every
// encoded row standing. One that base64-encoded the value at offset 0 only
// misses two thirds of the blob rows (`before` of 1, 2, 4, 5). One that
// walked values but not keys misses the key rows. The decode assertion shows
// what is left cannot be decoded back to the value.
//
// Dummy values only. No network.
import { describe, it, expect } from "vitest";
import { scrubDeep, scrubForms, REDACTED } from "../../secrets/scrub";
import { SecretHolder } from "../../secrets/holder";
import { vaultClient } from "../../secrets/vault-client";
import { createStubConsumerApi } from "../../secrets/testing/stub-consumer-api";

const VALUES = ["s1-dummy-session-cookie-0001", "s1 dummy/header+value=\"quoted\"\\é", "s%3As1DUMMY123.sig/with+chars"];
const enc = new TextEncoder();
const cat = (...p: Uint8Array[]) => Buffer.concat(p.map((x) => Buffer.from(x)));

function encodings(v: string): string[] {
  const out = [
    v,
    // R2-1: a value that is itself percent-encoded (an Express cookie), as the app decodes it
    decodeURIComponent(v),
    encodeURIComponent(v),
    encodeURIComponent(v).replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()),
    encodeURI(v),
    new URLSearchParams({ q: v }).toString().slice(2),
    JSON.stringify(v).slice(1, -1),
    JSON.stringify(JSON.stringify(v)).slice(1, -1),
    Buffer.from(enc.encode(v)).toString("hex"),
    Buffer.from(enc.encode(v)).toString("hex").toUpperCase(),
  ];
  for (let before = 0; before < 6; before++) {
    for (let after = 0; after < 4; after++) {
      const blob = cat(enc.encode("F".repeat(before)), enc.encode(v), enc.encode("T".repeat(after)));
      out.push(blob.toString("base64"), blob.toString("base64url"));
    }
  }
  // Decoded-view forms (C adjudication R2): any valid percent or escape
  // encoding, HTML entities, MIME-wrapped base64, UTF-16LE.
  const bytes = [...Buffer.from(enc.encode(v))];
  const hex2 = (b: number) => b.toString(16).padStart(2, "0");
  const allPct = bytes.map((b) => `%${hex2(b).toUpperCase()}`).join("");
  out.push(
    allPct,
    allPct.replace(/%/g, "%25"),
    bytes.map((b, i) => `%${i % 2 ? hex2(b).toUpperCase() : hex2(b)}`).join(""),
    encodeURIComponent(v).replace(/%2F/g, "/"),
    v.replace(/\//g, "\\/"),
    [...v].map((c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`).join(""),
    bytes.map((b) => `\\x${hex2(b)}`).join(""),
    [...v].map((c) => `&#${c.codePointAt(0)};`).join(""),
    [...v].map((c) => `&#x${c.codePointAt(0)!.toString(16).toUpperCase()};`).join(""),
    Buffer.from(v, "utf16le").toString("hex"),
  );
  for (let k = 0; k < 3; k++) {
    const blob = cat(enc.encode("F".repeat(60 + k)), enc.encode(v), enc.encode("T".repeat(60)));
    out.push(blob.toString("base64").replace(/.{76}/g, "$&\r\n"));
    out.push(cat(enc.encode("F".repeat(k)), Buffer.from(v, "utf16le"), enc.encode("TT")).toString("base64"));
  }
  return out;
}

describe("PP-S1: scrub forms at the exit", () => {
  it("REFUTED: a released value, and its URL-encoded, base64, base64url, hex and JSON-escaped forms, never appear in a tool result, sandbox log or error", () => {
    const holder = new SecretHolder({
      now: () => 1_800_000_000_000,
      checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
      onPurge: () => {},
      setTimer: () => 0,
      clearTimer: () => {},
    });
    const run = holder.beginRun();
    holder.hold("g1", { host: "app.example.com", fields: [{ name: "a", value: VALUES[0]!, kind: "cookie" }], leaseSeconds: 15 });
    holder.hold("g2", { host: "b.example.com", fields: [{ name: "b", value: VALUES[1]!, kind: "header" }], leaseSeconds: 15 });
    // One purged mid-run: still scrubbed at this run's exit.
    holder.hold("g3", { host: "c.example.com", fields: [{ name: "connect.sid", value: VALUES[2]!, kind: "cookie" }], leaseSeconds: 15 });
    holder.purge("g2", "closed");

    for (const v of VALUES) {
      for (const form of encodings(v)) {
        const envelope = {
          result: { body: `<p>${form}</p>`, nested: [{ deep: { deeper: `x${form}y` } }], [`k-${form}`]: 1 },
          logs: [`console.log: ${form}`, `prefix:${form}:suffix`],
          errors: [{ message: `TypeError at ${form}` }],
          thrown: `Error: ${form}`,
        };
        const out = JSON.stringify(scrubDeep(envelope, run.scrubValues()));
        expect(out).toContain(REDACTED);
        // What is left decodes to nothing that holds the value's interior.
        const interior = v.slice(2, -2);
        expect(out).not.toContain(interior);
        for (const piece of out.split(/[^A-Za-z0-9+/=_-]+/)) {
          for (const codec of ["base64", "base64url", "hex"] as const) {
            expect(Buffer.from(piece, codec).toString("utf8")).not.toContain(interior);
          }
        }
      }
    }
  });

  it("REFUTED: scrubForms omits one of the required forms", () => {
    for (const v of VALUES) {
      const forms = scrubForms(v);
      for (const f of [v, encodeURIComponent(v), JSON.stringify(v).slice(1, -1), Buffer.from(enc.encode(v)).toString("hex").toUpperCase()]) {
        expect(forms).toContain(f);
      }
    }
  });

  it("REFUTED: a refusal from the secrets package carries the value", async () => {
    const v = createStubConsumerApi({
      entries: [{ ref: "e1", label: "L", locators: [{ host: "app.example.com", match: "exact" }] }],
      secrets: { e1: { fields: [{ name: "a", value: VALUES[0]!, kind: "cookie" }, { name: "b", value: "zq7xw" }] } },
    }).allowGrant("g1");
    const c = vaultClient({ VAULT: v, APPROVALS: {} }, { caller: { principal: "p", sessionRef: "0123456789abcdef" } })!;
    const e = await c
      .release({ grantId: "g1", capability: "x:y", target: { kind: "host", value: "app.example.com" }, ref: "e1" })
      .catch((x: unknown) => x as Error);
    const s = `${String(e)} ${(e as Error).stack ?? ""} ${JSON.stringify(e)}`;
    expect(s).not.toContain(VALUES[0]);
    expect(s).not.toContain("zq7xw");
  });
});
