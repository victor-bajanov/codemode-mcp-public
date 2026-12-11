// createBatchPayment approval (plan 2026-12-03-xero-approval-cards §2.3,
// §2.4, card C2).
//
// - `readBatchPayments(body)` reads the body the way Xero does (keys match
//   case-insensitively; a key spelt twice, or a non-ASCII lookalike, is
//   unreadable and recorded). The renderer (`batchPaymentFacts` in
//   elicit-renderers.ts) and the hook below share it, so the facts and the
//   items always describe the same payments.
// - `paymentItem(parts)` writes one Display item per payment in the §2.3
//   grammar, which the approval page parses:
//
//     TARGET " · " PAYEE " · " ACCOUNT " · " AMOUNT
//
//   Every free text (invoice number or id, payee, account) is cleaned,
//   trimmed and JSON-quoted, so it can never close its field, add a
//   separator or pose as "payee unknown" or an account constant. The
//   invoice number or id and the payee are cut to their quoted limits with
//   "…"; the account (the payment's BankAccountNumber, the account Xero
//   pays; finding S1) is never cut, so differing digits cannot hide behind
//   a cut: past its limit it is "account too long". An item is at most 200
//   UTF-16 units and already clean, so the Display never cuts or refuses it.
// - `batchPaymentDisplay` is the entry's display-only upstream hook: it reads
//   each payment's invoice (at most two reads: by IDs, then by numbers) for
//   its payee and currency, and returns shown facts and items only. It never
//   decides anything. A failed or refused lookup leaves those payees
//   unknown (the rows still go out); the scaffold ignores the result only
//   when the hook itself throws, and the renderer then assumes the currency
//   and every payee unknown.

import type { DisplayUpstreamResult, InspectRequest, Primitive, UpstreamLookup, UpstreamLookupResult } from "@local/shared";
import { cleanDialogText } from "@local/scaffold";
import { normId } from "./inspectors/drafts.js";
import { ASCII_ONLY, fold, getCaseInsensitive, isRecord } from "./inspectors/keys.js";

/** The currency this org's invoices are expected in (Victor: always AUD;
 *  plan §6 F3). The `currency` fact says how it was derived. */
export const XERO_EXPECTED_CURRENCY = "AUD";

/** Most payments the hook reads and lists (the scaffold's MAX_DIALOG_ITEMS). */
export const MAX_ITEMS = 25;
const INVOICES_PATH = "/api.xro/2.0/Invoices";
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CURRENCY = /^[A-Z]{3}$/;
const SEP = " · ";
const ELLIPSIS = "…";
/** Quoted limits (UTF-16 units). At the bound an item is 19 ("Overpayment
 *  number ", as a bound) + 40 + 3 + 6 + 45 + 3 + 8 + 44 + 3 + 25 (the longest
 *  NUM) + 4 (" CUR") = 200 units (plan §2.3). */
const TARGET_QUOTED_MAX = 40;
const PAYEE_QUOTED_MAX = 45;
/** The quoted account: 42 characters fit, an IBAN (34) printed in groups of
 *  four, and every shorter format (an AU BSB and account number). */
export const ACCOUNT_QUOTED_MAX = 44;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

export const ASSUMED_CURRENCY = `${XERO_EXPECTED_CURRENCY} (assumed: no invoice could be read)`;

export type PaymentTargetKind = "Invoice" | "CreditNote" | "Prepayment" | "Overpayment";

/** The account a payment pays (its `BankAccountNumber`): a string
 *  (`named`, written as `account QSTR`), or "no account named" (absent or
 *  visibly blank), "account unreadable" (not a string, or the key spelt
 *  twice) or "account too long" (too long to show whole). */
export type PaymentAccount =
  | { kind: "named"; number: string }
  | { kind: "none" }
  | { kind: "unreadable" }
  | { kind: "tooLong" };

/** One payment's parts, as written into its item and parsed back by the
 *  page: `target` null is "no invoice named", `payee` null "payee unknown",
 *  `amount` null "amount unreadable" (the currency is then not shown). */
export interface PaymentItemParts {
  target: { kind: PaymentTargetKind; by: "id" | "number"; ref: string } | null;
  payee: string | null;
  account: PaymentAccount;
  amount: number | null;
  currency: string | null;
}

// --- reading the body ------------------------------------------------------

const NO_ACCOUNT: PaymentAccount = Object.freeze({ kind: "none" });
const UNREADABLE_ACCOUNT: PaymentAccount = Object.freeze({ kind: "unreadable" });

/** A payment's BankAccountNumber as Xero reads it (case-insensitively). A
 *  key spelt twice, or only as a non-ASCII lookalike, is unreadable (the
 *  reader lists it in ambiguousKeys); so is any value but a string. */
function accountOf(p: Record<string, unknown>): PaymentAccount {
  const r = getCaseInsensitive(p, "BankAccountNumber");
  if (!r.present) return NO_ACCOUNT;
  if (r.ambiguous || typeof r.value !== "string") return UNREADABLE_ACCOUNT;
  return visiblyBlank(r.value) ? NO_ACCOUNT : { kind: "named", number: r.value };
}

/** Body reader that records every key it could not read unambiguously. */
class Reader {
  readonly ambiguous = new Set<string>();

  get(obj: unknown, key: string): unknown {
    if (!isRecord(obj)) return undefined;
    const r = getCaseInsensitive(obj, key);
    if (r.ambiguous) {
      this.ambiguous.add(key);
      return undefined;
    }
    return r.value;
  }

  /** The first of `keys` present on `obj`, with its value as display text.
   *  Lower-priority keys are consulted only while higher ones are absent:
   *  an ambiguous or non-primitive higher key yields `undefined`, never a
   *  fall-through. */
  labelOf(obj: unknown, ...keys: string[]): { key: string; text: string } | undefined {
    if (!isRecord(obj)) return undefined;
    for (const k of keys) {
      const r = getCaseInsensitive(obj, k);
      if (!r.present) continue;
      if (r.ambiguous) {
        this.ambiguous.add(k);
        return undefined;
      }
      return typeof r.value === "string" || typeof r.value === "number" ? { key: k, text: String(r.value) } : undefined;
    }
    return undefined;
  }

  label(obj: unknown, ...keys: string[]): string | undefined {
    return this.labelOf(obj, ...keys)?.text;
  }
}

/** Folded names of batch-level keys: beside the `BatchPayments` wrapper they
 *  make it unclear which payload Xero reads (the F2-3 decoy). */
const BATCH_LEVEL_KEYS = new Set(["account", "payments", "amount"]);

/** Folded BatchPayment schema properties a bare (unwrapped) batch may carry;
 *  any other top-level key is listed as unexpected. */
const BARE_BATCH_KEYS = new Set(
  ["Account", "Date", "DateString", "Reference", "Particulars", "Code", "Details", "Narrative", "Payments", "Amount"]
    .map(fold),
);

/** Payment targets with their id keys in priority order; the first key of
 *  each is its id, the second (when any) its number. */
const PAYMENT_TARGETS: ReadonlyArray<[PaymentTargetKind, string[]]> = [
  ["Invoice", ["InvoiceID", "InvoiceNumber"]],
  ["CreditNote", ["CreditNoteID", "CreditNoteNumber"]],
  ["Prepayment", ["PrepaymentID"]],
  ["Overpayment", ["OverpaymentID"]],
];

/** One payment entry, in request order. `target` is the first target kind
 *  the payment names (every named target is in `targets`); `amount` is set
 *  only for a finite number read unambiguously. */
export interface PaymentRead {
  target?: { kind: PaymentTargetKind; by: "id" | "number"; ref: string };
  amount?: number;
  /** Set when the payment names more than one target kind: which one Xero
   *  pays is unclear, so the hook reads none and shows "payee unknown". */
  multipleTargets?: true;
  /** The payment's BankAccountNumber, the account Xero pays. */
  account: PaymentAccount;
  /** Set when a target kind is present but its id or number cannot be read
   *  (null, not a primitive, ambiguous, the kind is not an object, or the
   *  kind key itself is spelt twice): the
   *  row shows `<Kind> id ""`, never "no invoice named", and is not read. */
  unreadableTarget?: true;
}

export interface BatchPaymentRead {
  batches: number;
  payments: PaymentRead[];
  /** Sum of the amounts; meaningful only when `numeric`. */
  total: number;
  /** False when any amount, wrapper or list is unreadable, or any amount is
   *  ≤ 0: a dialog must never show a total that hides money. */
  numeric: boolean;
  nonPositive: number;
  shape: string[];
  unexpected: string[];
  ambiguous: string[];
  accounts: string[];
  bankAccounts: string[];
  targets: string[];
  dates: string[];
  references: string[];
}

/** createBatchPayment: `{ BatchPayments: [{ Account, Date, Reference,
 *  Payments: [{ Invoice, BankAccountNumber, Amount }] }] }`, or one bare
 *  batch object (read the way inspectors/drafts.ts reads a by-id body). */
export function readBatchPayments(body: unknown): BatchPaymentRead {
  const reader = new Reader();
  const shape = new Set<string>();
  let batches: unknown[] = [];
  let unexpected: string[] = [];
  let shapeUnreadable = false;

  if (Array.isArray(body)) {
    shape.add("body is a list");
    batches = body;
  } else if (isRecord(body)) {
    // A non-ASCII top-level key may be a lookalike of a key Xero folds onto
    // (e.g. a zero-width space inside "BatchPayments"): unreadable.
    const nonAscii = Object.keys(body).filter((k) => !ASCII_ONLY.test(k));
    for (const k of nonAscii) reader.ambiguous.add(k);
    const wrapper = getCaseInsensitive(body, "BatchPayments");
    if (wrapper.present) {
      unexpected = Object.keys(body).filter(
        (k) => fold(k) !== fold("BatchPayments") && !nonAscii.includes(k),
      );
      if (unexpected.some((k) => BATCH_LEVEL_KEYS.has(fold(k)))) shape.add("batch keys beside BatchPayments");
      if (wrapper.ambiguous) reader.ambiguous.add("BatchPayments");
      else if (Array.isArray(wrapper.value)) batches = wrapper.value;
      else shape.add("BatchPayments is not a list");
    } else if (Object.keys(body).length > 0) {
      batches = [body];
      unexpected = Object.keys(body).filter((k) => !BARE_BATCH_KEYS.has(fold(k)) && !nonAscii.includes(k));
    }
    if (nonAscii.length > 0) shapeUnreadable = true;
  }

  const out: BatchPaymentRead = {
    batches: batches.length,
    payments: [],
    total: 0,
    numeric: true,
    nonPositive: 0,
    shape: [],
    unexpected,
    ambiguous: [],
    accounts: [],
    bankAccounts: [],
    targets: [],
    dates: [],
    references: [],
  };

  // Shape reasons that do not hide money from the sum (merged after `numeric`).
  const unreadableTargets = new Set<string>();

  for (const batch of batches) {
    if (!isRecord(batch)) {
      shape.add("batch is not an object");
      continue;
    }
    const acct = reader.label(reader.get(batch, "Account"), "AccountID", "Code");
    if (acct !== undefined) out.accounts.push(acct);
    const date = reader.label(batch, "Date", "DateString");
    if (date !== undefined) out.dates.push(date);
    const ref = reader.label(batch, "Reference");
    if (ref !== undefined) out.references.push(ref);
    const ps = reader.get(batch, "Payments");
    if (ps === undefined) continue; // absent (no payments) or ambiguous (recorded)
    if (!Array.isArray(ps)) {
      shape.add("Payments is not a list");
      continue;
    }
    for (const p of ps) {
      const pay: PaymentRead = { account: UNREADABLE_ACCOUNT };
      out.payments.push(pay);
      if (!isRecord(p)) {
        shape.add("payment is not an object");
        out.numeric = false;
        continue;
      }
      const amount = reader.get(p, "Amount");
      if (typeof amount === "number" && Number.isFinite(amount)) {
        pay.amount = amount;
        out.total += amount;
        if (amount <= 0) out.nonPositive += 1;
      } else {
        out.numeric = false;
      }
      const bank = reader.label(p, "BankAccountNumber");
      if (bank !== undefined) out.bankAccounts.push(bank);
      pay.account = accountOf(p);
      for (const [kind, idKeys] of PAYMENT_TARGETS) {
        const named = getCaseInsensitive(p, kind);
        if (!named.present) continue;
        // A kind key spelt twice is named but unreadable: it is listed in
        // ambiguousKeys and shown as `<Kind> id ""`, never "no invoice named".
        if (named.ambiguous) reader.ambiguous.add(kind);
        const id = named.ambiguous ? undefined : reader.labelOf(named.value, ...idKeys);
        const target =
          id === undefined
            ? { kind, by: "id" as const, ref: "" }
            : { kind, by: id.key === idKeys[0] ? ("id" as const) : ("number" as const), ref: id.text };
        out.targets.push(id === undefined ? `${kind} (unreadable)` : `${kind} ${id.text}`);
        if (id === undefined) {
          pay.unreadableTarget = true;
          unreadableTargets.add(`a payment's ${kind} id${idKeys.length > 1 ? " or number" : ""} cannot be read`);
        }
        if (pay.target === undefined) pay.target = target;
        else pay.multipleTargets = true;
      }
    }
  }

  // An unreadable shape, wrapper, payment list or amount, or a zero/negative
  // amount netting against the rest, hides money from the sum.
  if (
    shape.size > 0 ||
    shapeUnreadable ||
    out.nonPositive > 0 ||
    ["BatchPayments", "Payments", "Amount"].some((k) => reader.ambiguous.has(k))
  ) {
    out.numeric = false;
  }
  out.shape = [...shape, ...unreadableTargets];
  out.ambiguous = [...reader.ambiguous];
  return out;
}

// --- the item writer -------------------------------------------------------

/** Quote lookalikes (U+2018-U+201F, U+2032-U+2037, U+FF02, U+FF07, U+02BA,
 *  U+02DD, U+3003): inside a QSTR they read as the closing quote of a field
 *  (security review L2), so they are written as `'`. */
const QUOTE_LOOKALIKE = /[\u2018-\u201F\u2032-\u2037\uFF02\uFF07\u02BA\u02DD\u3003]/g;
/** Separator lookalikes (U+2022, U+2027, U+30FB, U+FF65, U+22C5), written as `.`. */
const DOT_LOOKALIKE = /[\u2022\u2027\u30FB\uFF65\u22C5]/g;
/** U+00B7 itself, the separator's own dot. Folded only on request: the shared
 *  item vectors (fixtures/xero-payment-item-vectors.json, also read by the
 *  approval page) pin it inside a createBatchPayment QSTR. */
const MIDDLE_DOT = /\u00B7/g;

/** Cleaned, trimmed, lookalike quotes and dots folded (all single BMP units,
 *  so lengths and cut points are unchanged), then cut by code points with a trailing `…` until its
 *  JSON-quoted form is at most `max` units; returns the quoted form. Linear
 *  in the input: the request controls its length, and a Worker CPU kill
 *  would stop the approval going out at all. */
function qstr(s: string, max: number, foldMiddleDot = false): string {
  let text = cleanDialogText(s.replace(LONE_SURROGATE, " "))
    .trim()
    .replace(QUOTE_LOOKALIKE, "'")
    .replace(DOT_LOOKALIKE, ".");
  if (foldMiddleDot) text = text.replace(MIDDLE_DOT, ".");
  let quoted = JSON.stringify(text);
  if (quoted.length <= max) return quoted;
  // A quoted string of n code points is at least n + 2 units, so no prefix
  // longer than `max` code points can fit: cut there before the search
  // (2 * max units hold at least `max` code points; a pair split at the
  // slice end is past that point and dropped).
  const cps = Array.from(text.slice(0, 2 * max)).slice(0, max);
  for (let n = cps.length - 1; n >= 0; n--) {
    quoted = JSON.stringify(cps.slice(0, n).join("") + ELLIPSIS);
    if (quoted.length <= max) return quoted;
  }
  return JSON.stringify(ELLIPSIS);
}

function visiblyBlank(s: string): boolean {
  return cleanDialogText(s.replace(LONE_SURROGATE, " ")).trim() === "";
}

/** The ACCOUNT field: the cleaned, trimmed account quoted whole, or one of
 *  the three constants. Never cut. Linear in the input. */
function accountField(a: PaymentAccount): string {
  switch (a.kind) {
    case "named": {
      if (visiblyBlank(a.number)) return "no account named";
      const text = cleanDialogText(a.number.replace(LONE_SURROGATE, " ")).trim();
      // a quoted string is at least 2 units longer than its text
      if (text.length + 2 > ACCOUNT_QUOTED_MAX) return "account too long";
      const quoted = JSON.stringify(text);
      return quoted.length <= ACCOUNT_QUOTED_MAX ? `account ${quoted}` : "account too long";
    }
    case "none":
      return "no account named";
    case "unreadable":
      return "account unreadable";
    default:
      return "account too long";
  }
}

/** Writer options. `foldMiddleDot` also writes U+00B7 inside the invoice
 *  number and payee as `.`, so an item holds exactly three " · " separators
 *  (the createPayment(s) rows; createBatchPayment keeps the pinned vectors). */
export interface PaymentItemOptions {
  foldMiddleDot?: boolean;
}

/** The §2.3 item for one payment. Free texts are quoted, so the item always
 *  parses back to the same fields (their cleaned, folded text); at most 200
 *  UTF-16 units. */
export function paymentItem(parts: PaymentItemParts, options: PaymentItemOptions = {}): string {
  const fold = options.foldMiddleDot === true;
  const t = parts.target;
  const target = t === null ? "no invoice named" : `${t.kind} ${t.by} ${qstr(t.ref, TARGET_QUOTED_MAX, fold)}`;
  const payee =
    parts.payee === null || visiblyBlank(parts.payee) ? "payee unknown" : `payee ${qstr(parts.payee, PAYEE_QUOTED_MAX, fold)}`;
  let amount = "amount unreadable";
  if (typeof parts.amount === "number" && Number.isFinite(parts.amount)) {
    amount = String(parts.amount);
    if (typeof parts.currency === "string" && CURRENCY.test(parts.currency)) amount += ` ${parts.currency}`;
  }
  return target + SEP + payee + SEP + accountField(parts.account) + SEP + amount;
}

// --- the hook ----------------------------------------------------------------

export interface ReadInvoice {
  payee: string | undefined;
  currency: string | undefined;
}

/** One Invoices read. A lookup that throws (refused, or the fetch failed)
 *  gives no answer: those payees are unknown. The error is never read, so
 *  none of its text can reach the summary or the items. */
async function readInvoices(lookup: UpstreamLookup, query: Record<string, string>): Promise<UpstreamLookupResult | undefined> {
  try {
    return await lookup.get(INVOICES_PATH, query);
  } catch {
    return undefined;
  }
}

/** The invoices of a 2xx `{ Invoices: [...] }` answer; nothing otherwise. */
export function invoicesOf(res: UpstreamLookupResult | undefined): Record<string, unknown>[] {
  if (res === undefined || res.status < 200 || res.status > 299 || !isRecord(res.body)) return [];
  const list = res.body["Invoices"];
  return Array.isArray(list) ? list.filter(isRecord) : [];
}

function readInvoice(inv: Record<string, unknown>): ReadInvoice {
  const contact = inv["Contact"];
  const name = isRecord(contact) ? contact["Name"] : undefined;
  const cur = inv["CurrencyCode"];
  return {
    payee: typeof name === "string" && !visiblyBlank(name) ? name : undefined,
    currency: typeof cur === "string" ? cur : undefined,
  };
}

/** The one invoice each key matches; a key matched by two is left out. */
function matchOne(invoices: Record<string, unknown>[], keyOf: (inv: Record<string, unknown>) => string | undefined) {
  const found = new Map<string, ReadInvoice | null>();
  for (const inv of invoices) {
    const k = keyOf(inv);
    if (k === undefined) continue;
    found.set(k, found.has(k) ? null : readInvoice(inv));
  }
  return found;
}

/** The `currency` fact text (plan §2.4). */
export function currencyText(read: ReadInvoice[], payments: number): string {
  if (read.length === 0) return ASSUMED_CURRENCY;
  const codes = [...new Set(read.map((r) => (r.currency !== undefined && CURRENCY.test(r.currency) ? r.currency : "unknown")))]
    .sort();
  if (codes.length === 1 && codes[0] === XERO_EXPECTED_CURRENCY) {
    return read.length === payments
      ? `${XERO_EXPECTED_CURRENCY} (from the invoices' currency)`
      : `${XERO_EXPECTED_CURRENCY} (from ${read.length} of ${payments} invoices' currency)`;
  }
  const shown = codes.length > 3 ? `${codes.slice(0, 3).join(", ")} (+${codes.length - 3})` : codes.join(", ");
  return read.length === payments
    ? `${shown} (from the invoices' currency)`
    : `${shown} (from ${read.length} of ${payments} invoices' currency)`;
}

/** Display-only hook for createBatchPayment: one item per payment (when 1 to
 *  25), with the payee and currency of the invoice it pays, and the
 *  `currency`, `payeesUnknown` and `nonAudInvoices` facts. Reads at most
 *  `GET /Invoices?IDs=` (GUID ids) and `GET /Invoices?InvoiceNumbers=`
 *  (numbers without a comma). A non-2xx or unexpected answer, or a lookup
 *  that throws, leaves those payees unknown. A payment naming more than one
 *  target kind is not read. */
export async function batchPaymentDisplay(req: InspectRequest, lookup: UpstreamLookup): Promise<DisplayUpstreamResult> {
  const { payments } = readBatchPayments(req.body);
  if (payments.length === 0) return {};
  if (payments.length > MAX_ITEMS) {
    return { summary: { currency: ASSUMED_CURRENCY, payeesUnknown: payments.length, nonAudInvoices: 0 } };
  }

  const ids = new Map<string, string>(); // normId -> id as sent (first)
  const numbers = new Set<string>();
  for (const p of payments) {
    const t = p.target;
    if (t?.kind !== "Invoice" || p.multipleTargets || p.unreadableTarget) continue;
    if (t.by === "id" && GUID.test(t.ref)) {
      if (!ids.has(normId(t.ref))) ids.set(normId(t.ref), t.ref);
    } else if (t.by === "number" && t.ref !== "" && !t.ref.includes(",")) {
      numbers.add(t.ref);
    }
  }

  let byId = new Map<string, ReadInvoice | null>();
  let byNumber = new Map<string, ReadInvoice | null>();
  if (ids.size > 0) {
    const res = await readInvoices(lookup, { IDs: [...ids.values()].join(",") });
    byId = matchOne(invoicesOf(res), (inv) => {
      const id = inv["InvoiceID"];
      return typeof id === "string" && ids.has(normId(id)) ? normId(id) : undefined;
    });
  }
  if (numbers.size > 0) {
    const res = await readInvoices(lookup, { InvoiceNumbers: [...numbers].join(",") });
    byNumber = matchOne(invoicesOf(res), (inv) => {
      const n = inv["InvoiceNumber"];
      return typeof n === "string" && numbers.has(n) ? n : undefined;
    });
  }

  const items: string[] = [];
  const read: ReadInvoice[] = [];
  let payeesUnknown = 0;
  let nonAud = 0;
  for (const p of payments) {
    const t = p.target;
    let inv: ReadInvoice | undefined;
    if (t?.kind === "Invoice" && !p.multipleTargets && !p.unreadableTarget) {
      inv = (t.by === "id" ? byId.get(normId(t.ref)) : byNumber.get(t.ref)) ?? undefined;
    }
    if (inv !== undefined) {
      read.push(inv);
      if (inv.currency !== XERO_EXPECTED_CURRENCY) nonAud += 1;
    }
    const payee = inv?.payee ?? null;
    if (payee === null) payeesUnknown += 1;
    items.push(paymentItem({ target: t ?? null, payee, account: p.account, amount: p.amount ?? null, currency: inv?.currency ?? null }));
  }

  const summary: Record<string, Primitive> = {
    currency: currencyText(read, payments.length),
    payeesUnknown,
    nonAudInvoices: nonAud,
  };
  return { summary, items };
}
