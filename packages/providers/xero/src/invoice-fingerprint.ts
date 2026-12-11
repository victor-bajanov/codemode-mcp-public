// Whole-invoice content fingerprint (plan 2026-12-03-xero-approve-and-pay
// §10 "Fingerprint and post-write check").
//
// A status-only authorise shows the stored invoice, and Xero authorises what
// is stored when the POST lands. The facts bind the fields they show and the
// version item binds `UpdatedDateUTC`, but that relies on every edit bumping
// it (unverified live, E-S7). The fingerprint binds the rest directly: a
// SHA-256 over a canonical JSON (keys sorted at every depth, array order
// kept) of the stored invoice record, shown in the approval Display so
// `displayDigest` covers it. On replay the hook reads and recomputes it, so
// any content change asks for a fresh approval even if `UpdatedDateUTC` did
// not move. After the approved authorise the provider reads the invoice once
// more and compares (post-write check, invoice-approve.ts).
//
// Field rule: every field Xero returns counts (a denylist, so a field this
// module has never heard of is included: "when in doubt, include"), except
// the ones below, which move without a content edit of this invoice:
//
// - `Status`, `UpdatedDateUTC`, `UpdatedDateUTCString`: the authorise itself
//   changes them (live check 2026-12-04: Xero returns the version twice, and
//   the string form moves on every write). The status
//   is checked separately (post-write check) and the version is its own item.
// - `AmountDue`, `AmountPaid`, `AmountCredited`, `FullyPaidOnDate`,
//   `Payments`, `Prepayments`, `Overpayments`, `CreditNotes`: settlement
//   state, derived from payments and allocations (read-only in the spec).
//   None can be set by an invoice edit; a payment made right after the
//   authorise would otherwise look like a content change.
// - `SentToContact`: delivery state (emailing the invoice sets it).
// - `HasErrors`, `ValidationErrors`, `Warnings`, `StatusAttributeString`:
//   per-response validation metadata, not stored content.
// - `InvoiceAddresses`: the address snapshot Xero may set on a sales invoice
//   when it authorises; not seen live yet (review S2). Print detail only, so an
//   address-only edit is not bound. `CurrencyRate` was excluded with it until
//   the live check (2026-12-04) showed the authorise leaves it unchanged; it
//   is bound again.
// - `Contact`: only `ContactID` and `Name` count. The embedded contact is the
//   contact record (its `Balances`, `UpdatedDateUTC`, addresses, ...), which
//   moves when this or any other invoice of the contact changes status, or
//   the contact is edited; which contact the invoice names is content.
//
// The hash is computed by codemode from the read, never taken from request
// text. 32 hex characters (128 bits) are shown: a party that controls two
// versions of an invoice cannot find a pair sharing that prefix (a 64-bit
// prefix would be within reach of a birthday search).

/** Top-level invoice fields left out of the fingerprint (see above). */
export const FINGERPRINT_EXCLUDED: ReadonlySet<string> = new Set([
  "Status",
  "UpdatedDateUTC",
  "UpdatedDateUTCString",
  "AmountDue",
  "AmountPaid",
  "AmountCredited",
  "FullyPaidOnDate",
  "Payments",
  "Prepayments",
  "Overpayments",
  "CreditNotes",
  "SentToContact",
  "HasErrors",
  "ValidationErrors",
  "Warnings",
  "StatusAttributeString",
  "InvoiceAddresses",
]);

/** Contact fields that count: which contact the invoice names. */
const CONTACT_FIELDS = ["ContactID", "Name"] as const;

/** Hex characters of the fingerprint shown in the approval Display. */
export const FINGERPRINT_SHOWN_HEX = 32;

/** JSON with object keys sorted (UTF-16 order) at every depth, array order
 *  kept, `undefined` handled as `JSON.stringify` does. Built as text, so a
 *  `__proto__` key is an ordinary key. */
export function canonicalJson(v: unknown): string {
  if (Array.isArray(v)) {
    return `[${v.map((x) => (x === undefined ? "null" : canonicalJson(x))).join(",")}]`;
  }
  if (v !== null && typeof v === "object") {
    const rec = v as Record<string, unknown>;
    const parts: string[] = [];
    for (const k of Object.keys(rec).sort()) {
      if (rec[k] === undefined) continue;
      parts.push(`${JSON.stringify(k)}:${canonicalJson(rec[k])}`);
    }
    return `{${parts.join(",")}}`;
  }
  return JSON.stringify(v) ?? "null";
}

/** The fingerprinted view of a stored invoice record (excluded fields
 *  dropped, the contact reduced to its reference). */
function contentOf(inv: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of Object.keys(inv)) {
    if (FINGERPRINT_EXCLUDED.has(k)) continue;
    let v = inv[k];
    if (k === "Contact" && v !== null && typeof v === "object" && !Array.isArray(v)) {
      const c = v as Record<string, unknown>;
      const ref: Record<string, unknown> = {};
      for (const f of CONTACT_FIELDS) if (Object.hasOwn(c, f)) ref[f] = c[f];
      v = ref;
    }
    Object.defineProperty(out, k, { value: v, enumerable: true, writable: true, configurable: true });
  }
  return out;
}

/** SHA-256 (64 lowercase hex) of the invoice's canonical content. */
export async function invoiceFingerprint(inv: Readonly<Record<string, unknown>>): Promise<string> {
  const bytes = new TextEncoder().encode(canonicalJson(contentOf(inv)));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}
