import type { ElicitRenderer, Primitive } from "./elicit.js";

export type Decision = "allow" | "elicit" | "deny";

export type SurfaceReviewCategory =
  | "persistent_state"
  | "external_data_flow"
  | "capability_escalation"
  | "credential_change"
  | "financial_legal"
  | "bulk_destructive"
  | "irreversible"
  | "standard_read"
  | "standard_write"
  | "malformed"
  | "url_safety";

/**
 * One part of a multipart/form-data upload as seen by an inspector. Structural
 * subset of the scaffold's outbound `MultipartPart` (name/filename/contentType
 * + one of value|bodyBase64), carried so inspectors can read an uploaded
 * message part without re-parsing the assembled wire body.
 */
export interface InspectMultipartPart {
  name: string;
  filename?: string;
  contentType?: string;
  value?: string;
  bodyBase64?: string;
  /** Present when the part's bytes come from a staged file the host attaches
   *  at send time. The bytes themselves are never shown to an inspector; only
   *  this metadata (filename sanitised, contentType from the part or the row). */
  staged?: { byteLength: number; contentType: string; filename: string | null };
}

/**
 * Metadata for one staged-file slot of a host-assembled (`composed`) body. In
 * the inspection view's `rawBody` each staged slot is a single U+FFFC (OBJECT
 * REPLACEMENT CHARACTER); `index` is the segment index in `composed.segments`.
 */
export interface InspectStaged {
  index: number;
  byteLength: number;
  contentType: string;
  filename: string | null;
  encoding: "base64-lines" | "base64" | "identity";
}

/**
 * The canonical view of the *effective* outbound payload — the bytes that will
 * actually be sent upstream, not any unsent channel. At most one of
 * `{body, rawBody, multipart}` is populated (none for query-only requests):
 *   - `body`      → effective payload is JSON within the parse cap (parsed object)
 *   - `rawBody`   → effective payload is non-JSON bytes (e.g. message/rfc822 media upload)
 *   - `multipart` → effective payload is a multipart/form-data upload
 * `contentType` is the effective outbound content-type. `query` is always the
 * outbound query. An inspector that cannot interpret the populated channel must
 * fail closed (deny).
 */
export interface InspectRequest {
  body?: unknown;
  query?: Record<string, string | number | boolean | undefined>;
  contentType?: string;
  rawBody?: ArrayBuffer | string | Uint8Array;
  multipart?: InspectMultipartPart[];
  /** Staged-file slots of a `composed` body, in segment order. Present only
   *  when the effective payload is host-assembled. */
  staged?: ReadonlyArray<InspectStaged>;
  /** Exact byte length of the assembled outbound body (composed or staged
   *  multipart), staged slots expanded in their encoding. */
  assembledByteLength?: number;
  /** Path-template parameters of the matched operation (the target that is
   *  sent), keyed by template parameter name, DECODED (`/things/a%23b` gives
   *  `{ id: "a#b" }`). Set by the request handler on every inspected call;
   *  absent in unit probes, where an inspector that needs it must fail
   *  closed. To read the same target with `UpstreamLookup.get`, re-encode
   *  each value (`encodeLookupPath`). */
  pathParams?: Readonly<Record<string, string>>;
}

/** What `UpstreamLookup.get` returns: the upstream status and its parsed
 *  JSON body (text when it is not JSON), untruncated. A non-2xx answer is a
 *  result, not a throw — the hook decides what it means. */
export interface UpstreamLookupResult {
  status: number;
  body: unknown;
}

/** Build an encoded lookup path from a path template and DECODED parameter
 *  values (`InspectRequest.pathParams`): each `{name}` becomes
 *  `encodeURIComponent(value)`, so a value is always exactly one segment.
 *  Throws when a parameter is missing or empty (the hook then fails closed). */
export function encodeLookupPath(template: string, params: Readonly<Record<string, string>>): string {
  return template.replace(/\{([^}]+)\}/g, (_m, name: string) => {
    const v = Object.hasOwn(params, name) ? params[name] : undefined;
    if (typeof v !== "string" || v === "") {
      throw new Error(`encodeLookupPath: path parameter "${name}" is missing or empty`);
    }
    return encodeURIComponent(v);
  });
}

/** Host-side read handed to `SurfaceReviewEntry.inspectUpstream` and
 *  `SurfaceReviewEntry.displayUpstream`. */
export interface UpstreamLookup {
  /** GET `path` (with optional `query`) on this provider with the caller's
   *  credentials, through the same request handler as any other request:
   *  path guards, query policy, audit, no redirects. Only a path whose
   *  matched GET operation is a plain `allow` with no inspector or hook may
   *  be read, at most four times per request (or the entry's
   *  `upstreamLookupLimit`); anything else throws before
   *  any fetch. For `inspectUpstream`, any throw (awaited or not) denies the
   *  write that asked. For `displayUpstream`, a throw is the hook's to catch:
   *  it may show less, and only a throw out of the hook itself (or a
   *  malformed result) makes the scaffold ignore its result.
   *
   *  `path` is ENCODED: build it with `encodeLookupPath(template,
   *  req.pathParams)`, never by pasting decoded `pathParams` values (a `#`,
   *  `?`, `/` or `%` in an id would read another target or be refused).
   *  `query` is the hook's own: never forward the sandbox's `req.query`. */
  get(path: string, query?: Record<string, string>): Promise<UpstreamLookupResult>;
}

export interface InspectResult {
  decision: Decision;
  category?: SurfaceReviewCategory;
  /** Short, greppable machine code for audit logs (e.g. "creditnote-not-draft"). */
  reason?: string;
  /**
   * Human-readable explanation surfaced to the caller when a deny is thrown.
   * Explains *why* the operation was blocked (e.g. "only DRAFT or SUBMITTED
   * credit notes can be modified") instead of the opaque "denied by surface
   * review". Keep `reason` as the terse log code; this is the caller-facing prose.
   */
  message?: string;
  /** Inspector-extracted, primitives-only summary surfaced into elicitation forms. */
  summary?: Record<string, Primitive>;
  /** One line per record the request acts on (e.g. each message of a bulk
   *  delete), for one all-or-nothing approval. When the request is elicited
   *  the scaffold shows EVERY item, numbered, straight after the headline, whatever
   *  renderer runs; each is sanitised and cut at 200 characters. More than
   *  the scaffold's item cap (25) denies the request before any dialog, so an
   *  inspector must refuse a larger batch itself with a clearer message.
   *  Like `summary`, items may carry upstream strings (they reach the user,
   *  never the model). A hook's `items` replace the sync inspector's; a
   *  hook that returns none (or an empty list) leaves them in place. */
  items?: readonly string[];
}

/** What a `SurfaceReviewEntry.displayUpstream` hook may add to an approval:
 *  shown facts and items only. It has no decision, category, reason or
 *  message, and the scaffold copies nothing else from the hook's result.
 *  A failed lookup does not void it (only a hook throw or a malformed result
 *  does), and it must never carry a caught error's text. */
export interface DisplayUpstreamResult {
  summary?: Record<string, Primitive>;
  items?: readonly string[];
}

/** What the user approved, handed to `SurfaceReviewEntry.afterApprovedWrite`:
 *  the inspectors' (and display hook's) summary and the items, as shown.
 *  Frozen. */
export interface ApprovedWrite {
  summary?: Readonly<Record<string, Primitive>>;
  items?: readonly string[];
}

/** What a `SurfaceReviewEntry.afterApprovedWrite` hook may report. */
export interface AfterApprovedWriteResult {
  /** Caller-facing warnings, added to the result envelope as `warnings`. At
   *  most 5, each a non-empty string of at most 1000 characters. They reach
   *  the model: fixed text only, never an upstream or request string. */
  warnings?: readonly string[];
  /** Short audit code (`^[a-z0-9][a-z0-9-]{0,63}$`) for the post-write audit
   *  line written when there are warnings. */
  reason?: string;
}

/** Deployment vars visible to an inspector (the worker's wrangler `vars`,
 *  passed through by the request handler). Lets an inspector resolve
 *  per-deployment policy — e.g. an outbound recipient allowlist — instead of
 *  baking it in at compile time. */
export type InspectEnv = Readonly<Record<string, unknown>>;

export interface SurfaceReviewEntry {
  decision: Decision;
  category?: SurfaceReviewCategory;
  /** Reviewer-facing justification for the decision — why a human reviewer
   *  chose it (e.g. "Same concern as gmail delegates.list"). Internal prose:
   *  it is NEVER shown to a client. Client-visible text goes in `clientNote`;
   *  the two are deliberately separate fields so review rationale cannot leak
   *  into the model's context. */
  reasoning?: string;
  /** Client-visible prose, aimed at the model, describing any request-time
   *  condition that determines whether this call actually succeeds — what will
   *  get it refused, and what shape of request passes. Typically that is the
   *  condition this entry's `inspect` hook applies, but it also covers
   *  conditions outside the inspector, e.g. an operation the surface review
   *  allows but the granted OAuth scopes cannot reach (it will 403 whatever the
   *  inspector decides), so the model does not plan around an endpoint that
   *  cannot work.
   *
   *  Appended to the operation's spec `description` by
   *  `annotateSpecWithSurfaceReview`, so `search` surfaces it at the moment it
   *  is relevant. Distinct from `reasoning` (reviewer-facing, never surfaced):
   *  keep the two apart. Terse — it is paid for on every search hit. The
   *  structural facts (denied / needs approval / inspected at all) are
   *  generated from `decision` + the presence of `inspect`, so do not repeat
   *  them here. */
  clientNote?: string;
  /** Body-level inspector. `env` is optional (test batteries and probes omit
   *  it); an inspector whose policy depends on env must fail closed — treat a
   *  missing var the same as an empty policy, never fall back to a permissive
   *  default. */
  inspect?: (req: InspectRequest, env?: InspectEnv) => InspectResult;
  /** Async check that needs upstream state (e.g. who organises the stored
   *  event). Runs after `inspect`, only when it did not deny, and only on a
   *  JSON or empty body (an opaque or staged body is denied instead). Its
   *  decision is merged with `mostRestrictive` and its `summary` is merged
   *  over the sync one. `lookup` reads plain-allow GETs only; a failed
   *  lookup, a throw or a malformed result denies the request. Must be
   *  paired with `inspect` on a body-bearing method (the provider battery
   *  checks it). Note: a lookup mints the access token before the decision.
   *
   *  The lookup result is upstream data the sandbox did not see: never copy
   *  its strings (or a lookup error's text) into `message` or `reason`.
   *  Return them only as `summary` facts, which the scaffold sanitises and
   *  shows to the user in the approval dialog, never to the model. A throw
   *  from the hook is reported to the caller without its text. */
  inspectUpstream?: (req: InspectRequest, lookup: UpstreamLookup, env?: InspectEnv) => Promise<InspectResult>;
  /** Lookups `inspectUpstream` may make per request, when the default of
   *  four is too few (a hook that reads every record of a bulk write). An
   *  integer from 1 to the scaffold's ceiling (25); any other value denies
   *  the request (the provider battery reports it). */
  upstreamLookupLimit?: number;
  /** Display-only upstream read for an approval. Runs only when the
   *  request's final decision is `elicit`, after every inspector and hook,
   *  on a JSON or empty body, and only when the request can be asked (an
   *  approval gate, or a client that can show a form); otherwise it is
   *  skipped. It can never change the decision, category, reason or message.
   *  Its lookups are the same plain-allow reads as `inspectUpstream` (at
   *  most four). A throw from the hook or a malformed result is ignored: the
   *  approval goes out without it.
   *
   *  A lookup may throw (refused before any fetch, or failed). The hook may
   *  catch that and show less (e.g. "payee unknown"); unlike
   *  `inspectUpstream`, a failed lookup does NOT void the hook's result. The
   *  hook must never put a caught error's text into `summary` or `items`:
   *  those reach the Display and the audit.
   *
   *  Merge: the inspectors' `summary` keys come first, in their order and
   *  with their values; then the hook's keys the inspectors did not set. The
   *  hook's `items` are used only when the inspectors produced none (more
   *  than the scaffold's item cap, 25, is malformed and ignored). The result
   *  is read once. Everything it adds is in the approval Display and covered
   *  by its digest, so on replay it reads again and a changed answer asks
   *  for a fresh approval. Like `inspectUpstream` summaries, its strings
   *  reach the user, never the model. The provider battery reports it on a
   *  `deny` entry, or on an `allow` entry with no `inspect` (it could never
   *  run).
   *
   *  Renderer contract: the hook's keys reach renderers in
   *  `inspectorSummary`, after every inspector key. A hook must not reuse a
   *  key any inspector on the same entry sets. A renderer must accept any
   *  primitive for a hook key and never throw on one: a renderer that throws
   *  turns this hook's fail-open into a refusal. */
  displayUpstream?: (req: InspectRequest, lookup: UpstreamLookup, env?: InspectEnv) => Promise<DisplayUpstreamResult>;
  /** Post-write check after an APPROVED write. Runs only when the request's
   *  final decision was `elicit` and it was accepted in band or granted by
   *  the approval gate, the write was sent and the upstream answered 2xx
   *  (not on a `returnAs: "stage"` download), on a JSON or empty body. It
   *  never runs for an allow, a deny, a pending or refused approval, a
   *  declined dialog or a non-2xx answer.
   *
   *  For an upstream with no conditional update: an approval binds what was
   *  read before it, and an edit landing between that read and the write is
   *  applied unseen. The hook may read again (the same plain-allow GETs as
   *  `inspectUpstream`, at most four) and compare with `approved`, what the
   *  user was shown. It detects such a race after the fact; it cannot
   *  prevent or undo it.
   *
   *  Its only effect is `warnings`, added to the result envelope, and one
   *  audit line (`phase: "post-write"`). It can never change the envelope's
   *  status, success, result or errors, so a successful write is never
   *  turned into a failure. A throw, a malformed result, or a failed lookup
   *  while the hook reports no warning adds one fixed "could not verify"
   *  warning (no hook or lookup text). The provider battery reports it on a
   *  `deny` entry, or on an `allow` entry with no `inspect` (it could never
   *  run). */
  afterApprovedWrite?: (
    req: InspectRequest,
    approved: ApprovedWrite,
    lookup: UpstreamLookup,
    env?: InspectEnv,
  ) => Promise<AfterApprovedWriteResult | undefined>;
  /** Best-effort JSON-body normalizer, applied by the request handler BEFORE
   *  the effective payload is resolved — so inspection, the elicit dialog, and
   *  the upstream send all see the same normalized payload (the inspected ==
   *  approved == sent invariant holds over the normalized bytes). Return the
   *  replacement body, or `undefined` to leave the payload unchanged.
   *
   *  Scope: presentation-layer repair only (e.g. Gmail rewriting a mojibake'd
   *  Subject header into a proper RFC 2047 encoded-word). It must never change
   *  the semantics an inspector rules on — recipients, ids, amounts. Fail-open
   *  by contract: a throw is treated as "no change"; repair never blocks a
   *  request it cannot confidently improve. Only the parsed JSON channel is
   *  normalized — rawBody/bodyBase64/multipart payloads pass through untouched. */
  normalizeBody?: (body: unknown) => unknown;
  /** Opt in to host-assembled bodies (`composed` or `multipart[].staged`).
   *  On an inspected or `elicit` operation without it, any staged reference
   *  is denied `staged-not-supported` before the inspector runs: an inspector
   *  written for JSON or inline parts must not be asked to judge a body whose
   *  bytes it cannot see. Bare-allow operations are unaffected. */
  acceptsStaged?: true;
  /** Best-effort normaliser for a `composed` body, applied to the text that
   *  precedes the first staged segment (all text segments before it, joined).
   *  Same contract as `normalizeBody`: presentation repair only, fail-open,
   *  `undefined` = no change. A no-op when the body is a sole identity
   *  segment. */
  normalizeComposedText?: (text: string) => string | undefined;
  /** Per-op override; runs ahead of `provider.elicitRenderers[category]`. */
  elicit?: ElicitRenderer;
  /** Out-of-band approval (Papers Please) refinements for an `elicit`
   *  decision (integration design §4.1). Read only when the deployment has an
   *  `APPROVALS` binding (and by the provider battery). Primitive types only:
   *  `packages/shared` does not depend on the Papers Please contract package. */
  approval?: SurfaceReviewApproval;
}

/** See `SurfaceReviewEntry.approval`. */
export interface SurfaceReviewApproval {
  /** Default 2. */
  tier?: 1 | 2 | 3;
  /** Lowest tier tenant policy may set; default = `tier` (at most 2). */
  minTier?: 1 | 2;
  /** Default "once". Only "once" is accepted this phase: the gate refuses
   *  a reusable grant as a configuration error (it would be redeemed without
   *  the request and display digests). */
  grant?: "once" | { maxReuseSeconds: number };
  /** Stable label for the thing acted on, from path params only (it is
   *  called with a request holding nothing but a copy of `pathParams`).
   *  Default: `{ kind: "path", value: <path as sent> }`. `kind` matches
   *  `^[a-z][a-z0-9_-]{0,31}$`. Shown on the approval page and used for
   *  cool-down. */
  target?: (req: InspectRequest) => { kind: string; value: string };
  /** Plain description of the action (§4.8): static text, `{target}` is
   *  replaced by the target's value. Default: the operation's OpenAPI
   *  `summary`, else "Requires approval: <operationId>". */
  describe?: string;
  /** A vault secret release (browser provider plan §2.3, §2.7): the vault
   *  entry this approval releases, read from the frozen request (its body;
   *  so the request digest covers it). Sent as `ApprovalRequest.release`.
   *  `ref` must pass the contract's `isReleaseRef` and `version`, when set,
   *  `isReleaseVersion`; anything else (or a throw) denies. Only on a static
   *  `elicit` entry for a POST operation at tier and minTier 2 or above (the
   *  provider battery checks it; the gate refuses a lower tier). Without an
   *  `APPROVALS` binding the request handler denies the operation outright:
   *  no in-band form ever stands in for a release approval. Primitive types
   *  only, like the rest of this interface. */
  release?: (req: InspectRequest) => { ref: string; version?: string };
}

export type SurfaceReview = Readonly<Record<string, SurfaceReviewEntry>>;
