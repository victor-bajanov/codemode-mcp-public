/**
 * The plain action sentence (integration design §4.8, plan Behaviour 7) and
 * the approval target.
 *
 * Action, first that applies: `approval.describe` with `{target}` replaced
 * by the host-resolved target value; else the operation's raw spec
 * `summary` (from `provider.spec`, never the annotated copy carrying
 * `[ACCESS: …]`); else `Requires approval: <operationId>`. Cleaned with
 * `cleanDialogText` and at most `LIMITS.action` (160) UTF-16 units; when a
 * template overflows, the target is cut, not the static text. Never model
 * text, never body or upstream text: those are not inputs.
 */
import { LIMITS, type Target } from "@papers-please/contract";
import type { InspectRequest, SurfaceReviewEntry } from "@local/shared";
import { cleanText, cutUtf16, middleCutUtf16 } from "./display";

const PLACEHOLDER = "{target}";
const TARGET_KIND_RE = /^[a-z][a-z0-9_-]{0,31}$/;

function finish(sentence: string): string {
  return cutUtf16(cleanText(sentence).trim(), LIMITS.action);
}

function nonBlank(s: unknown): s is string {
  return typeof s === "string" && cleanText(s).trim() !== "";
}

export function actionFor(
  entry: SurfaceReviewEntry,
  specSummary: string | undefined,
  operationId: string,
  target: Target,
): string {
  const describe = entry.approval?.describe;
  if (nonBlank(describe)) {
    const pieces = describe.split(PLACEHOLDER).map(cleanText);
    const slots = pieces.length - 1;
    if (slots === 0) return finish(pieces[0]!);
    const staticLen = pieces.reduce((n, p) => n + p.length, 0);
    const perSlot = Math.floor((LIMITS.action - staticLen) / slots);
    const value = cutUtf16(cleanText(target.value), Math.max(0, perSlot));
    // join, not replace: the value is never re-scanned for {target} or `$` patterns.
    return finish(pieces.join(value));
  }
  if (nonBlank(specSummary)) return finish(specSummary);
  return finish(`Requires approval: ${operationId}`);
}

/** The raw `summary` of `operationId` in an OpenAPI-shaped spec. */
export function specSummaryOf(spec: unknown, operationId: string): string | undefined {
  const paths = (spec as { paths?: unknown } | null)?.paths;
  if (typeof paths !== "object" || paths === null) return undefined;
  for (const item of Object.values(paths as Record<string, unknown>)) {
    if (typeof item !== "object" || item === null) continue;
    for (const op of Object.values(item as Record<string, unknown>)) {
      if (typeof op !== "object" || op === null || Array.isArray(op)) continue;
      const o = op as { operationId?: unknown; summary?: unknown };
      if (o.operationId === operationId) return typeof o.summary === "string" ? o.summary : undefined;
    }
  }
  return undefined;
}

function invalid(): never {
  throw new Error("approval target: invalid");
}

/** The approval target: `approval.target(req)` called with a request that
 *  holds only a frozen copy of `pathParams`, or `{ kind: "path", value:
 *  <path as sent> }`. The value is cleaned and middle-cut to
 *  `LIMITS.targetValue` UTF-16 units. Throws `approval target: invalid`
 *  (never the extractor's own text) on a bad kind, an empty value, a
 *  malformed result or a throwing extractor. */
export function targetFor(
  entry: SurfaceReviewEntry,
  pathParams: Readonly<Record<string, string>>,
  pathAsSent: string,
): Target {
  const extract = entry.approval?.target;
  let raw: unknown;
  if (extract) {
    const req: InspectRequest = { pathParams: Object.freeze({ ...pathParams }) };
    try {
      raw = extract(Object.freeze(req));
    } catch {
      invalid();
    }
  } else {
    raw = { kind: "path", value: pathAsSent };
  }
  if (typeof raw !== "object" || raw === null) invalid();
  const { kind, value } = raw as { kind?: unknown; value?: unknown };
  if (typeof kind !== "string" || !TARGET_KIND_RE.test(kind)) invalid();
  if (typeof value !== "string") invalid();
  const shown = middleCutUtf16(cleanText(value).trim(), LIMITS.targetValue);
  if (shown === "") invalid();
  return { kind, value: shown };
}
