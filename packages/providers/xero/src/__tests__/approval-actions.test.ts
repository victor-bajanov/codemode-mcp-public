// packages/providers/xero/src/__tests__/approval-actions.test.ts
//
// The action sentence Papers Please shows for each Xero operation that can
// reach an approval. Without `approval.describe` the sentence falls back to the
// raw spec summary ("Sends a copy of a specific invoice to related contact via
// email"), which reads as API documentation, not as the thing being approved.
// The battery's approvalProblems check covers length and cleanliness; this
// pins the wording (describe wins over the spec summary; see
// packages/scaffold/src/approval/describe.ts).

import { describe, expect, it } from "vitest";
import { xeroProvider } from "../index";

const EXPECTED: Record<string, string> = {
  "xero.accounting.emailInvoice": "Email a Xero invoice to its contact",
  "xero.accounting.createBatchPayment": "Create a Xero batch payment",
  "xero.payroll.au.createEmployee": "Create a Xero payroll employee",
  "xero.payroll.au.updateEmployee": "Update a Xero payroll employee",
  "xero.payroll.au.createPayRun": "Create a Xero pay run",
  "xero.payroll.au.updatePayRun": "Update a Xero pay run",
  "xero.accounting.createContacts": "Change a Xero contact's payment or contact details",
  "xero.accounting.updateOrCreateContacts": "Change a Xero contact's payment or contact details",
  "xero.accounting.updateInvoice": "Approve (authorise) a Xero invoice",
  "xero.accounting.createPayment": "Record a payment against a Xero invoice",
  "xero.accounting.createPayments": "Record payments against Xero invoices",
};

describe("xero approval action sentences", () => {
  for (const [id, sentence] of Object.entries(EXPECTED)) {
    it(`${id}: "${sentence}"`, () => {
      const entry = xeroProvider.surfaceReview[id];
      expect(entry, id).toBeDefined();
      expect(entry!.approval?.describe).toBe(sentence);
    });
  }

  it("every static elicit entry has its own sentence", () => {
    const elicit = Object.entries(xeroProvider.surfaceReview)
      .filter(([, e]) => e.decision === "elicit")
      .map(([id]) => id)
      .sort();
    expect(elicit.filter((id) => !(id in EXPECTED))).toEqual([]);
  });
});
