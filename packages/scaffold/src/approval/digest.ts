/**
 * `requestDigest`: what exactly is being authorised (integration design
 * §4.5, plan Behaviour 5, refined by the orchestrator decision of
 * 2026-11-23: tagged composed segments, the staged `encoding`, and a
 * boundary-free staged-multipart form). Papers Please treats it as opaque
 * 64-hex and only compares it, so this encoding is the scaffold's own; it is
 * pinned by `__tests__/fixtures/digest-vectors.json` (C12), because a silent
 * change would make every outstanding grant unredeemable.
 *
 *   requestDigest = lower-case hex SHA-256 of
 *     LP("codemode-request-v1") ‖ LP(deployment) ‖ LP(operationId)
 *     ‖ LP(method) ‖ LP(path as sent)
 *     ‖ U32(n) ‖ (LP(key) ‖ LP(String(value))) × n
 *         -- defined query pairs (undefined values dropped, as
 *            buildUpstreamUrl drops them), sorted by key, then value,
 *            in UTF-16 code-unit order
 *     ‖ LP(contentType)
 *         -- the effective content type, "" when none; for `multipart` and
 *            `staged-multipart` always "multipart/form-data" (the wire
 *            boundary is random per send)
 *     ‖ BODY
 *
 *   BODY    = 0x00                                       none
 *           | 0x01 ‖ LP(json text)                       json: JSON.stringify(body), the bytes marshalBody sends
 *           | 0x02 ‖ LPB(bytes)                          raw
 *           | 0x03 ‖ U32(parts) ‖ PART × parts           inline multipart
 *           | 0x04 ‖ U32(segments) ‖ SEG × segments      composed
 *           | 0x05 ‖ U32(parts) ‖ (PART ‖ OPTFILE) × parts   multipart with staged parts
 *   PART    = LP(name) ‖ OPT(filename) ‖ OPT(contentType) ‖ OPT(value) ‖ OPT(bodyBase64)
 *   SEG     = 0x01 ‖ LPB(text bytes) | 0x02 ‖ FILE
 *   FILE    = LP(fileRef) ‖ U64(byteLength) ‖ LP(contentType) ‖ LP(encoding)
 *   OPTFILE = 0x00 | 0x01 ‖ FILE
 *
 *   LP(s)  = U32(UTF-8 byte length) ‖ UTF-8 bytes; a string with a lone
 *            surrogate is refused (it would encode as U+FFFD and collide)
 *   LPB(b) = U32(length) ‖ b
 *   OPT(s) = 0x00 when absent, else 0x01 ‖ LP(s)
 *   U32    = 4-byte big-endian; U64(n) = U32(floor(n / 2^32)) ‖ U32(n mod 2^32),
 *            n a non-negative safe integer
 *
 * Staged files are bound by the full SHA-256 of their staging handle (the
 * `FILE` `fileRef` field carries it as lower-case hex, not the 48-bit audit
 * `fileRef`; orchestrator ruling of 2026-11-23), byte length, content type
 * and encoding, not by content: a claimed staging row is written once (plan
 * decision 4).
 *
 * `displayDigest` is the contract's own `displayDigestHex` (re-exported);
 * the scaffold never re-implements it.
 *
 * Neutral input types: nothing here imports the request handler.
 */
export { displayDigestHex } from "@papers-please/contract";

export const REQUEST_DIGEST_DOMAIN = "codemode-request-v1";

export interface DigestMultipartPart {
  name: string;
  filename?: string;
  contentType?: string;
  value?: string;
  bodyBase64?: string;
}

export interface DigestStagedFile {
  /** The staged file's identity: lower-case hex SHA-256 of its full staging
   *  handle (`stagedHandleDigests`), not the 48-bit `StagedFileMeta.fileRef`. */
  fileRef: string;
  byteLength: number;
  contentType: string;
  /** `base64-lines` | `base64` | `identity` (staged multipart parts: `identity`). */
  encoding: string;
}

export type DigestSegment =
  | { kind: "text"; bytes: Uint8Array }
  | ({ kind: "file" } & DigestStagedFile);

/** A part of a multipart body with staged parts; `filename`/`contentType`
 *  as sent (the staged row's defaults applied). */
export interface DigestStagedMultipartPart extends DigestMultipartPart {
  file?: DigestStagedFile;
}

export type DigestBody =
  | { kind: "none" }
  | { kind: "json"; text: string }
  | { kind: "raw"; bytes: Uint8Array }
  | { kind: "multipart"; parts: readonly DigestMultipartPart[] }
  | { kind: "composed"; segments: readonly DigestSegment[] }
  | { kind: "staged-multipart"; parts: readonly DigestStagedMultipartPart[] };

export interface RequestDigestFields {
  deployment: string;
  operationId: string;
  method: string;
  /** The path as sent, from the built URL. */
  path: string;
  query?: Readonly<Record<string, string | number | boolean | undefined>>;
  /** The effective content type (ignored for multipart kinds). */
  contentType?: string;
  body: DigestBody;
}

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const MULTIPART_CONTENT_TYPE = "multipart/form-data";

function refuse(what: string): never {
  throw new Error(`requestDigest: ${what}`);
}

class Writer {
  private readonly parts: Uint8Array[] = [];
  private size = 0;
  private readonly enc = new TextEncoder();

  bytes(b: Uint8Array): void {
    this.parts.push(b);
    this.size += b.byteLength;
  }
  byte(n: number): void {
    this.bytes(Uint8Array.of(n));
  }
  u32(n: number): void {
    if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) refuse("length out of range");
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, n, false);
    this.bytes(b);
  }
  u64(n: number): void {
    if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0) refuse("byteLength is not a non-negative safe integer");
    this.u32(Math.floor(n / 2 ** 32));
    this.u32(n % 2 ** 32);
  }
  lpb(b: Uint8Array): void {
    if (!(b instanceof Uint8Array)) refuse("bytes expected");
    this.u32(b.byteLength);
    this.bytes(b);
  }
  lp(s: string): void {
    if (typeof s !== "string") refuse("string expected");
    if (LONE_SURROGATE.test(s)) refuse("lone surrogate");
    this.lpb(this.enc.encode(s));
  }
  opt(s: string | undefined): void {
    if (s === undefined) {
      this.byte(0);
      return;
    }
    this.byte(1);
    this.lp(s);
  }
  done(): Uint8Array {
    const out = new Uint8Array(this.size);
    let at = 0;
    for (const p of this.parts) {
      out.set(p, at);
      at += p.byteLength;
    }
    return out;
  }
}

function codeUnitCompare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function writePart(w: Writer, p: DigestMultipartPart): void {
  w.lp(p.name);
  w.opt(p.filename);
  w.opt(p.contentType);
  w.opt(p.value);
  w.opt(p.bodyBase64);
}

function writeFile(w: Writer, f: DigestStagedFile): void {
  w.lp(f.fileRef);
  w.u64(f.byteLength);
  w.lp(f.contentType);
  w.lp(f.encoding);
}

function writeBody(w: Writer, body: DigestBody): void {
  switch (body.kind) {
    case "none":
      w.byte(0x00);
      return;
    case "json":
      w.byte(0x01);
      w.lp(body.text);
      return;
    case "raw":
      w.byte(0x02);
      w.lpb(body.bytes);
      return;
    case "multipart":
      w.byte(0x03);
      w.u32(body.parts.length);
      for (const p of body.parts) writePart(w, p);
      return;
    case "composed":
      w.byte(0x04);
      w.u32(body.segments.length);
      for (const s of body.segments) {
        if (s.kind === "text") {
          w.byte(0x01);
          w.lpb(s.bytes);
        } else if (s.kind === "file") {
          w.byte(0x02);
          writeFile(w, s);
        } else {
          refuse("unknown segment kind");
        }
      }
      return;
    case "staged-multipart":
      w.byte(0x05);
      w.u32(body.parts.length);
      for (const p of body.parts) {
        writePart(w, p);
        if (p.file === undefined) {
          w.byte(0x00);
        } else {
          w.byte(0x01);
          writeFile(w, p.file);
        }
      }
      return;
    default:
      refuse("unknown body kind");
  }
}

/** The canonical bytes of the request (exported for tests and the C12 file). */
export function canonicalRequestBytes(f: RequestDigestFields): Uint8Array {
  const w = new Writer();
  w.lp(REQUEST_DIGEST_DOMAIN);
  w.lp(f.deployment);
  w.lp(f.operationId);
  w.lp(f.method);
  w.lp(f.path);
  const pairs = Object.entries(f.query ?? {})
    .filter(([, v]) => v !== undefined)
    .map(([k, v]): [string, string] => [k, String(v)])
    .sort((a, b) => codeUnitCompare(a[0], b[0]) || codeUnitCompare(a[1], b[1]));
  w.u32(pairs.length);
  for (const [k, v] of pairs) {
    w.lp(k);
    w.lp(v);
  }
  const multipart = f.body.kind === "multipart" || f.body.kind === "staged-multipart";
  w.lp(multipart ? MULTIPART_CONTENT_TYPE : (f.contentType ?? ""));
  writeBody(w, f.body);
  return w.done();
}

/** A lower-case hex SHA-256: the shape of `requestDigest`, `displayDigest`
 *  and a staged file's identity. */
export const DIGEST_HEX_RE = /^[0-9a-f]{64}$/;

/** Lower-case hex SHA-256 of `bytes`. */
export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  let hex = "";
  for (const b of digest) hex += b.toString(16).padStart(2, "0");
  return hex;
}

/** `requestDigest`: lower-case hex SHA-256 of `canonicalRequestBytes`. Throws
 *  (fixed text, no field content) on a malformed field. */
export async function requestDigestHex(f: RequestDigestFields): Promise<string> {
  return sha256Hex(canonicalRequestBytes(f));
}

/** `ApprovalRequest.idempotencyKey` = requestDigest ‖ displayDigest ‖ sessionRef. */
export function idempotencyKeyOf(requestDigest: string, displayDigest: string, sessionRef: string): string {
  return requestDigest + displayDigest + sessionRef;
}
