// Bulk permanent delete (gmail.users.messages.batchDelete): one
// all-or-nothing approval that lists every message. End to end: the real
// request handler with the real Gmail provider; only fetch, the token broker
// and the MCP client's elicitation answer are faked.
//
// Attacker: a prompt-injected LLM in the user's own session. It narrates
//   "deleting those three newsletters" and sends a batch that also (or
//   instead) names mail that matters.
// Payload: a batch whose ids the user cannot read (ids mean nothing to a
//   person), padded so the ones that matter sit past what a preview shows; a
//   body with extra keys; duplicate, missing or unreadable ids.
// Control: the host reads every message first (messages.get, metadata only)
//   and the dialog lists each one, numbered, in request order, as a grouped
//   item `group:"<sender address>" subject — date` (the papers-please page
//   groups the batch by sender). A batch too large to list in full is denied
//   before any read; any message that cannot be read denies the whole batch.
// Pre-fix: the dialog showed a count and the first three raw ids, so a
//   1,000-message batch was approvable on three opaque strings.
import { describe, it, expect, vi, afterEach } from "vitest";
import { handleUpstreamRequest, type HandleArgs, type UpstreamCtx } from "@local/scaffold";
import { gmailProvider } from "../index";
import { inspectBatchDeleteStored, MAX_BATCH_DELETE } from "../inspectors/batch-delete";
import { parseGroupedItem } from "../inspectors/item-group";

const BATCH = "/gmail/v1/users/me/messages/batchDelete";

/** Dialog line `n` for a grouped item of `key` and `text`: the scaffold shows
 *  the key and the text as two numbered JSON string literals, `"<key>" — "<text>"`,
 *  never the raw grammar. */
const lineOf = (n: number, key: string, text: string): string =>
  `${n}. ${JSON.stringify(key)} — ${JSON.stringify(text)}`;

interface Stored {
  status?: number;
  from?: string;
  subject?: string;
  internalDate?: string;
  body?: unknown;
}

function messageBody(id: string, m: Stored): unknown {
  if (m.body !== undefined) return m.body;
  const headers: Array<{ name: string; value: string }> = [{ name: "Received", value: "by mx.example" }];
  if (m.from !== undefined) headers.push({ name: "From", value: m.from });
  if (m.subject !== undefined) headers.push({ name: "subject", value: m.subject });
  return { id, internalDate: m.internalDate ?? "1762128000000", payload: { headers } };
}

function world(mailbox: Record<string, Stored>, opts: { answer?: unknown; caps?: unknown } = {}) {
  const fetchSpy = vi.fn<typeof fetch>(async (url, init) => {
    const u = new URL(String(url));
    const m = /^\/gmail\/v1\/users\/me\/messages\/([^/]+)$/.exec(u.pathname);
    if ((init?.method ?? "GET") === "GET" && m) {
      const id = decodeURIComponent(m[1]!);
      const stored = mailbox[id];
      if (!stored) return new Response(JSON.stringify({ error: { code: 404 } }), { status: 404, headers: { "content-type": "application/json" } });
      return new Response(JSON.stringify(messageBody(id, stored)), {
        status: stored.status ?? 200,
        headers: { "content-type": "application/json" },
      });
    }
    return new Response(null, { status: 204 });
  });
  vi.stubGlobal("fetch", fetchSpy);
  const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
  const audits = () =>
    logSpy.mock.calls
      .map((c) => c[0])
      .filter((s: unknown): s is string => typeof s === "string" && s.startsWith("AUDIT "))
      .map((s) => JSON.parse(s.slice(6)) as Record<string, unknown>);
  const messages: string[] = [];
  const elicitInput = vi.fn(async (params: { message: string }) => {
    messages.push(params.message);
    return opts.answer ?? { action: "accept", content: { confirm: true } };
  });
  const run = (body: unknown) =>
    handleUpstreamRequest({
      ctx: { method: "POST", path: BATCH, body } as UpstreamCtx,
      spec: gmailProvider.spec,
      surfaceReview: gmailProvider.surfaceReview,
      apiBaseUrl: gmailProvider.apiBaseUrl,
      deploymentName: "test",
      props: { refreshToken: "r", userId: "u" },
      server: { server: { getClientCapabilities: () => opts.caps ?? { elicitation: {} }, elicitInput } } as never,
      oauth: {
        refreshTokenAccessor: () => "r",
        userIdAccessor: () => "u",
        broker: { getOrRefreshAccessToken: async () => "AT" },
      },
      audit: {},
      env: {} as { ALLOW_PII_IN_LOGS?: string },
      // As the agent factory passes it: the read's `fields` is a standard parameter.
      ...(gmailProvider.standardQueryParams ? { standardQueryParams: gmailProvider.standardQueryParams } : {}),
      ...(gmailProvider.elicitRenderers ? { elicitRenderers: gmailProvider.elicitRenderers } : {}),
    } as HandleArgs<Record<string, unknown>>);
  const sent = () =>
    fetchSpy.mock.calls.map(([url, init]) => ({
      method: String(init?.method ?? "GET"),
      url: new URL(String(url)),
      body: typeof init?.body === "string" ? init.body : "",
    }));
  return { run, messages, elicitInput, audits, sent };
}

const settle = async (p: Promise<unknown>): Promise<{ ok: boolean; message: string }> =>
  p.then(
    () => ({ ok: true, message: "" }),
    (e: unknown) => ({ ok: false, message: e instanceof Error ? e.message : String(e) }),
  );

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("gmail batchDelete: one approval listing every message", () => {
  it("reads each message, lists them all in request order, and one confirm sends the batch", async () => {
    const w = world({
      m1: { from: "Shop News <news@shop.example>", subject: "Weekly deals", internalDate: "1762128000000" },
      m2: { from: "billing@bank.example", subject: "Your statement is ready", internalDate: "1762214400000" },
      m3: { from: "Jane Doe <jane@corp.example>", subject: "Re: contract", internalDate: "1762300800000" },
    });
    const r = await settle(w.run({ ids: ["m3", "m1", "m2"] }));
    expect(r).toEqual({ ok: true, message: "" });

    expect(w.elicitInput).toHaveBeenCalledTimes(1);
    const lines = w.messages[0]!.split("\n");
    // The count is in the headline and the messages follow it directly: a
    // client that shows only the first three lines (Claude Code) still shows
    // what is at stake and the first two messages.
    expect(lines.slice(0, 6)).toEqual([
      "Permanently delete 3 Gmail messages (gmail.users.messages.batchDelete)",
      lineOf(1, "jane@corp.example", "Re: contract — 2025-11-05"),
      lineOf(2, "news@shop.example", "Weekly deals — 2025-11-03"),
      lineOf(3, "billing@bank.example", "Your statement is ready — 2025-11-04"),
      `Request: POST ${BATCH}`,
      "count: 3",
    ]);
    expect(lines.at(-1)).toBe("Approve only if this is exactly the request you intended.");
    // Raw ids mean nothing to the user; the preview of them is gone.
    expect(w.messages[0]).not.toContain("ids:");

    const calls = w.sent();
    const reads = calls.filter((c) => c.method === "GET");
    expect(reads.map((c) => c.url.pathname).sort()).toEqual(
      ["m1", "m2", "m3"].map((id) => `/gmail/v1/users/me/messages/${id}`),
    );
    for (const c of reads) {
      expect(c.url.searchParams.get("format")).toBe("metadata");
      expect(c.url.searchParams.get("fields")).toBe("id,internalDate,payload/headers");
    }
    // The delete goes last, once, with the judged body.
    expect(calls.at(-1)).toMatchObject({ method: "POST", body: JSON.stringify({ ids: ["m3", "m1", "m2"] }) });
    expect(calls.filter((c) => c.method === "POST")).toHaveLength(1);
  });

  it("a decline deletes nothing", async () => {
    const w = world({ m1: { from: "a@x.example", subject: "s" } }, { answer: { action: "decline" } });
    const r = await settle(w.run({ ids: ["m1"] }));
    expect(w.messages[0]!.split("\n")[0]).toBe("Permanently delete 1 Gmail message (gmail.users.messages.batchDelete)");
    expect(r).toEqual({
      ok: false,
      message: "Operation gmail.users.messages.batchDelete requires user approval; outcome: declined",
    });
    expect(w.sent().filter((c) => c.method === "POST")).toEqual([]);
  });

  it(`a full batch of ${MAX_BATCH_DELETE} is read and listed in full`, async () => {
    const ids = Array.from({ length: MAX_BATCH_DELETE }, (_, i) => `id${i}`);
    const w = world(Object.fromEntries(ids.map((id, i) => [id, { from: `s${i}@x.example`, subject: `subject ${i}` }])));
    const r = await settle(w.run({ ids }));
    expect(r.ok).toBe(true);
    const lines = w.messages[0]!.split("\n");
    expect(lines).toContain(`count: ${MAX_BATCH_DELETE}`);
    ids.forEach((_, i) => {
      expect(lines).toContain(lineOf(i + 1, `s${i}@x.example`, `subject ${i} — 2025-11-03`));
    });
    expect(w.sent().filter((c) => c.method === "GET")).toHaveLength(MAX_BATCH_DELETE);
  });

  it(`a full batch of ${MAX_BATCH_DELETE} from 3 senders: every item the hook returns is a grouped item`, async () => {
    const senders = ["Shop <news@shop.example>", "billing@bank.example", '"PayPal" <a@evil.example>'];
    const ids = Array.from({ length: MAX_BATCH_DELETE }, (_, i) => `id${i}`);
    const mailbox = Object.fromEntries(ids.map((id, i) => [id, { from: senders[i % 3]!, subject: ` subject ${i}` }]));
    const w = world(mailbox);
    const r = await settle(w.run({ ids }));
    expect(r.ok).toBe(true);
    const keys = ids.map((_, i) => ["news@shop.example", "billing@bank.example", "a@evil.example"][i % 3]!);
    const lines = w.messages[0]!.split("\n");
    ids.forEach((_, i) => {
      expect(lines).toContain(lineOf(i + 1, keys[i]!, `subject ${i} — 2025-11-03`));
    });
    // The same hook, called directly, gives the items the Display carries.
    const result = await inspectBatchDeleteStored(
      { body: { ids }, pathParams: { userId: "me" } },
      {
        get: async (path: string) => {
          const id = decodeURIComponent(path.split("/").at(-1)!);
          const headers = [
            { name: "From", value: mailbox[id]!.from },
            { name: "Subject", value: mailbox[id]!.subject },
          ];
          return { status: 200, body: { id, internalDate: "1762128000000", payload: { headers } } };
        },
      } as never,
    );
    expect(result.items).toHaveLength(MAX_BATCH_DELETE);
    const parsed = result.items!.map((item) => parseGroupedItem(item));
    expect(parsed.every((p) => p !== null)).toBe(true);
    expect(parsed.map((p) => p!.key)).toEqual(keys);
    expect(parsed[0]!.text).toBe("subject 0 — 2025-11-03");
  });

  it("FIXED: a 1,000-message batch is denied before any read or dialog", async () => {
    const w = world({});
    const ids = Array.from({ length: 1000 }, (_, i) => `18${String(i).padStart(14, "0")}`);
    const r = await settle(w.run({ ids }));
    expect(r.ok).toBe(false);
    expect(r.message).toContain(`at most ${MAX_BATCH_DELETE} messages`);
    expect(w.elicitInput).not.toHaveBeenCalled();
    expect(w.sent()).toEqual([]);
    expect(w.audits().at(-1)).toMatchObject({ decision: "deny", reason: "batch-delete-too-many" });
  });

  it("one message that is not there denies the whole batch: no dialog, nothing deleted", async () => {
    const w = world({ m1: { from: "a@x.example", subject: "s" } });
    const r = await settle(w.run({ ids: ["m1", "gone"] }));
    expect(r.ok).toBe(false);
    expect(r.message).toContain("message 2 of 2");
    expect(w.elicitInput).not.toHaveBeenCalled();
    expect(w.sent().filter((c) => c.method === "POST")).toEqual([]);
    expect(w.audits().at(-1)).toMatchObject({ decision: "deny", reason: "batch-delete-message-not-found" });
  });

  it("a read that fails upstream denies the batch without quoting the upstream body", async () => {
    const w = world({ m1: { status: 500, body: { error: { message: "SECRET-UPSTREAM-TEXT" } } } });
    const r = await settle(w.run({ ids: ["m1"] }));
    expect(r.ok).toBe(false);
    expect(r.message).toContain("upstream status 500");
    expect(r.message).not.toContain("SECRET-UPSTREAM-TEXT");
    expect(w.elicitInput).not.toHaveBeenCalled();
    expect(w.audits().at(-1)).toMatchObject({ decision: "deny", reason: "batch-delete-read-failed" });
  });

  it("an answer that is not the message asked for denies the batch", async () => {
    const w = world({ m1: { body: { id: "some-other-message", payload: { headers: [] } } } });
    const r = await settle(w.run({ ids: ["m1"] }));
    expect(r.ok).toBe(false);
    expect(w.elicitInput).not.toHaveBeenCalled();
    expect(w.audits().at(-1)).toMatchObject({ decision: "deny", reason: "batch-delete-message-unreadable" });
  });

  it("a message with no sender or subject is still listed, and says so", async () => {
    const w = world({ m1: {} });
    await w.run({ ids: ["m1"] });
    expect(w.messages[0]!.split("\n")).toContain(lineOf(1, "— no sender —", "(no subject) — 2025-11-03"));
  });

  it("a long sender cannot push the subject out of the line; forged line breaks are flattened", async () => {
    const w = world({
      m1: { from: `${"A".repeat(300)} <a@x.example>`, subject: "The subject that matters" },
      m2: { from: "a@x.example", subject: 'harmless"\n3. "Something else — 2025-11-03' },
    });
    await w.run({ ids: ["m1", "m2"] });
    const lines = w.messages[0]!.split("\n");
    const first = lines.find((l) => l.startsWith("1. "))!;
    expect(first).toContain("The subject that matters — 2025-11-03");
    expect(first).not.toMatch(/…"$/);
    expect(lines.filter((l) => /^\d+\. /.test(l))).toHaveLength(2);
  });

  it("FIXED (review 1): a sender cannot forge the field separator to pose as another message", async () => {
    const w = world({
      m1: { from: "billing@bank.example — Your statement — 2025-11-04", subject: "Weekly — deals" },
    });
    await w.run({ ids: ["m1"] });
    const line = w.messages[0]!.split("\n").find((l) => l.startsWith("1. "))!;
    expect(line).toBe(lineOf(1, "billing@bank.example — Your statement — 2025-11-04", "Weekly - deals — 2025-11-03"));
    // The sender is the group key, kept as written but shown inside its own
    // literal: its dashes cannot read as the host's separator. The subject is
    // still folded, so the text literal holds exactly the host's one ` — `.
    expect(line.startsWith(`1. ${JSON.stringify("billing@bank.example — Your statement — 2025-11-04")} — "`)).toBe(true);
  });

  // Review round 2: the exact em dash was not the only way to draw the separator.
  const lookalikes: Array<[string, string]> = [
    ["horizontal bar U+2015", "\u2015"],
    ["en dash U+2013", "\u2013"],
    ["figure dash U+2012", "\u2012"],
    ["two-em dash U+2E3A", "\u2E3A"],
    ["small em dash U+FE58", "\uFE58"],
    ["fullwidth hyphen U+FF0D", "\uFF0D"],
    ["minus U+2212", "\u2212"],
    ["box drawing U+2500", "\u2500"],
    ["heavy box drawing U+2501", "\u2501"],
    ["horizontal line extension U+23AF", "\u23AF"],
    ["katakana prolonged sound mark U+30FC", "\u30FC"],
    ["halfwidth prolonged sound mark U+FF70", "\uFF70"],
    ["hyphen with a long stroke overlay", "-\u0336"],
    ["em dash with a long stroke overlay", "\u2014\u0336"],
    ["a run of hyphens (a dash ligature in some fonts)", "---"],
    // Review round 3.
    ["a sound mark after a hyphen", "-\u30FC"],
    ["two sound marks", "\u30FC\u30FC"],
    ["two halfwidth sound marks", "\uFF70\uFF70"],
    ["hyphens then a sound mark", "--\u30FC"],
    ["straightness U+23E4", "\u23E4"],
    ["Canadian syllabics final stroke U+1428", "\u1428"],
    ["a loose run of Arabic tatweel", "\u0640\u0640\u0640"],
  ];
  for (const [name, glyph] of lookalikes) {
    it(`FIXED (review 1): ${name} cannot draw the field separator`, async () => {
      const w = world({ m1: { from: `bank ${glyph} Your statement ${glyph} 2025-11-04`, subject: `Weekly ${glyph} deals` } });
      await w.run({ ids: ["m1"] });
      const line = w.messages[0]!.split("\n").find((l) => l.startsWith("1. "))!;
      expect(line).toBe(lineOf(1, `bank ${glyph} Your statement ${glyph} 2025-11-04`, "Weekly - deals — 2025-11-03"));
    });
  }

  it("sound marks and tatweel inside words are kept, runs included", async () => {
    const subject = "メール コーヒー すごーーい مـــرحبا";
    const w = world({ m1: { from: "a@x.example", subject } });
    await w.run({ ids: ["m1"] });
    expect(w.messages[0]!.split("\n")).toContain(lineOf(1, "a@x.example", `${subject} — 2025-11-03`));
  });

  it("FIXED (review 4): a sender or subject of invisible characters only is shown as missing", async () => {
    const w = world({ m1: { from: "\u200B\u200B\u2060", subject: "\u200E \u00AD" } });
    await w.run({ ids: ["m1"] });
    expect(w.messages[0]!.split("\n")).toContain(lineOf(1, "— no sender —", "(no subject) — 2025-11-03"));
  });

  it("FIXED (review 3): a client that cannot be asked is refused before any message is read", async () => {
    const ids = Array.from({ length: MAX_BATCH_DELETE }, (_, i) => `id${i}`);
    const w = world(Object.fromEntries(ids.map((id) => [id, { from: "a@x.example", subject: "s" }])), { caps: { tools: {} } });
    const r = await settle(w.run({ ids }));
    expect(r).toEqual({
      ok: false,
      message: "Operation gmail.users.messages.batchDelete requires user approval; outcome: unsupported",
    });
    expect(w.sent()).toEqual([]);
    expect(w.elicitInput).not.toHaveBeenCalled();
    expect(w.audits().at(-1)).toMatchObject({ decision: "elicit", elicitationOutcome: "unsupported" });
  });

  const malformed: Array<[string, unknown, string]> = [
    ["no ids", {}, "batch-delete-malformed"],
    ["an empty ids array", { ids: [] }, "batch-delete-malformed"],
    ["ids that is not an array", { ids: "m1" }, "batch-delete-malformed"],
    ["a non-string id", { ids: ["m1", 2] }, "batch-delete-malformed"],
    ["an empty id", { ids: ["m1", ""] }, "batch-delete-malformed"],
    ["a repeated id", { ids: ["m1", "m1"] }, "batch-delete-duplicate-id"],
    ["a key beside ids", { ids: ["m1"], note: "x" }, "batch-delete-malformed"],
    ["an array body", [{ ids: ["m1"] }], "batch-delete-malformed"],
  ];
  for (const [name, body, reason] of malformed) {
    it(`${name}: denied before any read or dialog`, async () => {
      const w = world({ m1: { from: "a@x.example", subject: "s" } });
      const r = await settle(w.run(body));
      expect(r.ok).toBe(false);
      expect(w.elicitInput).not.toHaveBeenCalled();
      expect(w.sent()).toEqual([]);
      expect(w.audits().at(-1)).toMatchObject({ decision: "deny", reason });
    });
  }
});

describe("gmail delete notes steer several deletes to the one-approval batch", () => {
  const note = (id: string): string => gmailProvider.surfaceReview[id]?.clientNote ?? "";

  it("batchDelete states the batch size and that every message is listed", () => {
    expect(note("gmail.users.messages.batchDelete")).toContain(`at most ${MAX_BATCH_DELETE}`);
    expect(note("gmail.users.messages.batchDelete")).toMatch(/one approval/i);
  });

  it("batchDelete's reasoning describes the listing as it is: by sender address, then subject and date", () => {
    const entry = gmailProvider.surfaceReview["gmail.users.messages.batchDelete"]!;
    expect(entry.reasoning).toMatch(/sender address/);
    expect(entry.reasoning).toMatch(/grouped by sender/);
    expect(entry.reasoning).toMatch(/listed ungrouped/);
    // The client note is pinned by the C10 no-binding golden (access-lines.json)
    // and stays true: the text dialog shows sender (address), subject and date.
    expect(entry.clientNote).toContain("listed to the user by sender, subject and date");
  });

  for (const id of ["gmail.users.messages.delete", "gmail.users.threads.delete"]) {
    it(`${id} points at batchDelete`, () => {
      expect(note(id)).toContain("gmail.users.messages.batchDelete");
    });
  }
});

// `InspectRequest.pathParams` is absent in unit probes; the request handler
// always sets it, so this is only reachable by calling the hook directly. An
// inspector that needs it must fail closed.
describe("gmail batchDelete hook called without path parameters", () => {
  const cases: Array<[string, Record<string, string> | undefined]> = [
    ["no pathParams", undefined],
    ["pathParams without userId", {}],
    ["an empty userId", { userId: "" }],
  ];
  for (const [name, pathParams] of cases) {
    it(`${name}: denied without reading anything`, async () => {
      const get = vi.fn();
      const r = await inspectBatchDeleteStored(
        { body: { ids: ["m1"] }, ...(pathParams !== undefined ? { pathParams } : {}) },
        { get },
      );
      expect(r).toMatchObject({ decision: "deny", category: "malformed", reason: "batch-delete-path-params-missing" });
      expect(r.items).toBeUndefined();
      expect(get).not.toHaveBeenCalled();
    });
  }
});
