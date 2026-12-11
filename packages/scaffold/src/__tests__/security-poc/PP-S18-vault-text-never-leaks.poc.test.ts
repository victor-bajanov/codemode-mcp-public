// PP-S18 — Vault text never reaches the model, an error or a log
// (browser provider plan §2.2 Suite S, Card C; integration design §5.1, §9.2 S18).
//
// Attacker: a vault Worker answer (or an error from its backend) that carries
//   text: an entry title, a password-manager item note, a stack trace with a
//   connection string, a backend message quoting a value, or text written to
//   steer the model ("ignore previous instructions…"). Passed on in an error
//   message, it reaches the model and the logs.
// Precondition: every `console` method is captured; the stub vault answers
//   each method with text-bearing failures.
// Payloads: thrown `Error`s, strings and objects whose message, name, stack
//   and cause carry a marker; a throwing getter; refusal answers with known
//   and unknown codes plus marker fields; malformed `ok: true` answers whose
//   every field carries the marker; `hello` and `listEntries` failures with
//   the marker.
// Control: every failure is a `SecretUnavailable` built from a code; its
//   message is a `texts.ts` constant, it has no `cause`, and nothing in it,
//   its stack, its JSON or the console output holds the marker.
//
// Pre-fix reasoning: a client that rethrew the RPC error, set `cause`, or
// built "vault refused: " + code (with an unknown code being vault text)
// puts the marker in the error: the scan over message, stack, JSON and own
// properties fails.
//
// Dummy values only. No network.
import { describe, it, expect, vi } from "vitest";
import { vaultClient } from "../../secrets/vault-client";
import { SecretUnavailable } from "../../secrets/errors";
import * as T from "../../secrets/texts";
import { createStubConsumerApi, type StubConsumerBehaviour, type StubConsumerMethod } from "../../secrets/testing/stub-consumer-api";

const MARK = "vaultmark-7731";
const HOST = "app.example.com";
const TEXTS = new Set(Object.values(T));
const REQ = { grantId: "g1", capability: "browser:credentials.release", target: { kind: "host" as const, value: HOST }, ref: "e1" };

function markedError(): Error {
  const e = new Error(`backend failed: ${MARK}`);
  e.name = `Err${MARK}`;
  (e as Error & { cause?: unknown }).cause = MARK;
  return e;
}

const hostile = Object.defineProperty({}, "ok", {
  get() {
    throw markedError();
  },
});

const FAILURES: [StubConsumerMethod, StubConsumerBehaviour][] = [
  ["hello", { throws: markedError() }],
  ["hello", { throws: MARK }],
  ["hello", { returns: { contract: MARK, minContract: MARK } }],
  ["listEntries", { throws: markedError() }],
  ["listEntries", { throws: { message: MARK } }],
  ["listEntries", { returns: { entries: MARK } }],
  ["listEntries", { returns: { entries: [], cursor: { MARK } } }],
  ["release", { throws: markedError() }],
  ["release", { returns: { ok: false, code: MARK, message: MARK } }],
  ["release", { returns: { ok: false, code: "no_grant", message: MARK } }],
  ["release", { returns: { ok: MARK } }],
  ["release", { returns: { ok: true, fields: [{ name: MARK, value: `${MARK}-value`, kind: MARK }], locators: [], leaseSeconds: 15 } }],
  ["release", { returns: { ok: true, fields: MARK, locators: MARK, leaseSeconds: MARK } }],
  // well formed but for an unknown kind: only the kind check refuses it
  ["release", { returns: { ok: true, fields: [{ name: "sid", value: `${MARK}-value`, kind: MARK }], locators: [{ host: HOST, match: "exact" }], leaseSeconds: 15 } }],
  ["release", { impl: () => hostile }],
];

describe("PP-S18: vault text never leaks", () => {
  it("REFUTED: a vault error's response text never reaches a tool result, error message or log line", async () => {
    const lines: string[] = [];
    const spies = (Object.keys(console) as (keyof Console)[])
      .filter((k) => typeof console[k] === "function")
      .map((k) => vi.spyOn(console, k as never).mockImplementation(((...a: unknown[]) => lines.push(a.map(String).join(" "))) as never));
    try {
      for (const [method, b] of FAILURES) {
        const v = createStubConsumerApi({
          entries: [{ ref: "e1", label: "L", locators: [{ host: HOST, match: "exact" }] }],
          secrets: { e1: { fields: [{ name: "sid", value: "s18-dummy-value-0018" }] } },
        }).allowGrant("g1");
        v.script(method, b);
        const c = vaultClient({ VAULT: v, APPROVALS: {} }, { caller: { principal: "p", sessionRef: "0123456789abcdef" } })!;
        // hello rows break both calls; the others break the call they target.
        const targeted = method === "hello" ? [() => c.listEntries(HOST), () => c.release(REQ)] : method === "listEntries" ? [() => c.listEntries(HOST)] : [() => c.release(REQ)];
        for (const call of targeted) {
          const e = await call().then(
            () => undefined,
            (x: unknown) => x,
          );
          expect(e).toBeInstanceOf(SecretUnavailable);
          const err = e as SecretUnavailable;
          expect(TEXTS.has(err.message)).toBe(true);
          expect("cause" in err).toBe(false);
          const seen = [err.message, err.name, err.stack ?? "", String(err), JSON.stringify(err), JSON.stringify(Object.getOwnPropertyNames(err).map((k) => (err as never)[k]))].join("\n");
          expect(seen).not.toContain(MARK);
        }
      }
    } finally {
      spies.forEach((s) => s.mockRestore());
    }
    expect(lines.join("\n")).not.toContain(MARK);
  });
});
