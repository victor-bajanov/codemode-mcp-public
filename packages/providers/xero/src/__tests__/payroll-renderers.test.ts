// Unit tests for the per-op payroll approval renderers (card C4, plan §2.4).
// employeeChange (createEmployee / updateEmployee) and payRunChange
// (createPayRun / updatePayRun) read only the request: there are no upstream
// reads (plan §6 F2), so "changed fields" means fields written, and a pay
// run's employee count and total are never shown.

import { describe, it, expect } from "vitest";
import type { ElicitRendererInput } from "@local/shared";
import { employeeChange, payRunChange } from "../payroll-renderers";

function input(partial: Partial<ElicitRendererInput> & { operationId: string }): ElicitRendererInput {
  return { method: "POST", path: "/", pathParams: {}, body: undefined, ...partial };
}

const CREATE_EMPLOYEE = "xero.payroll.au.createEmployee";
const UPDATE_EMPLOYEE = "xero.payroll.au.updateEmployee";
const CREATE_PAY_RUN = "xero.payroll.au.createPayRun";
const UPDATE_PAY_RUN = "xero.payroll.au.updatePayRun";

describe("payroll-renderers: employeeChange", () => {
  // A first item that fills every fact; the wrapper shape adds a decoy key
  // (unexpectedKeys) and both shapes spell one key twice (ambiguousKeys).
  const employee = {
    FirstName: "Ada",
    LastName: "Lovelace",
    Email: "ada@x.example",
    BankAccounts: [{ BSB: "062000", AccountNumber: "13371337" }],
    TaxDeclaration: {},
    bankAccounts: [],
  };

  // Test 1: for create and update, with each body shape, the facts come in
  // §2.4's order.
  for (const [op, pathParams] of [
    [CREATE_EMPLOYEE, {}],
    [UPDATE_EMPLOYEE, { EmployeeID: "emp-1" }],
  ] as const) {
    it(`${op}: array body gives facts in §2.4 order`, () => {
      const out = employeeChange(input({ operationId: op, pathParams, body: [employee] }));
      const expected = [
        ...("EmployeeID" in pathParams ? ["employeeId"] : []),
        "employees",
        "sensitiveFields",
        "ambiguousKeys",
        "name",
        "email",
        "fields",
      ];
      expect(Object.keys(out.facts)).toEqual(expected);
      expect(out.headline).toBe(`Confirm Xero employee mutation (${op})`);
    });

    it(`${op}: Employees wrapper body gives facts in §2.4 order`, () => {
      const out = employeeChange(input({
        operationId: op,
        pathParams,
        body: { Employees: [employee], Extra: true },
      }));
      const expected = [
        ...("EmployeeID" in pathParams ? ["employeeId"] : []),
        "employees",
        "sensitiveFields",
        "unexpectedKeys",
        "ambiguousKeys",
        "name",
        "email",
        "fields",
      ];
      expect(Object.keys(out.facts)).toEqual(expected);
      expect(out.facts).toMatchObject({
        employees: 1,
        sensitiveFields: "BankAccounts, TaxDeclaration",
        unexpectedKeys: "Extra",
        ambiguousKeys: "BankAccounts",
        name: "Ada Lovelace",
        email: "ada@x.example",
        fields: "BankAccounts, TaxDeclaration, bankAccounts, FirstName, LastName, Email",
      });
    });
  }

  it("takes employeeId from the path, never from the body", () => {
    const out = employeeChange(input({
      operationId: UPDATE_EMPLOYEE,
      pathParams: { EmployeeID: "PATH-ID" },
      body: [{ EmployeeID: "BODY-DECOY", FirstName: "Ada" }],
    }));
    expect(out.facts.employeeId).toBe("PATH-ID");
  });

  // Test 2: name joins First and Last; with only one present it is that one.
  it("name joins FirstName and LastName with a space", () => {
    const out = employeeChange(input({ operationId: CREATE_EMPLOYEE, body: [{ firstname: "Ada", LASTNAME: "Lovelace" }] }));
    expect(out.facts.name).toBe("Ada Lovelace");
  });

  it("name is FirstName alone when LastName is absent", () => {
    const out = employeeChange(input({ operationId: CREATE_EMPLOYEE, body: [{ FirstName: "Ada" }] }));
    expect(out.facts.name).toBe("Ada");
  });

  it("name is LastName alone when FirstName is absent", () => {
    const out = employeeChange(input({ operationId: CREATE_EMPLOYEE, body: [{ LastName: "Lovelace" }] }));
    expect(out.facts.name).toBe("Lovelace");
  });

  it("name is omitted when neither is a string, and only the first item is named", () => {
    const none = employeeChange(input({ operationId: CREATE_EMPLOYEE, body: [{ FirstName: 7, Email: "a@x.example" }] }));
    expect(none.facts).not.toHaveProperty("name");
    const two = employeeChange(input({
      operationId: CREATE_EMPLOYEE,
      body: [{ FirstName: "Ada" }, { FirstName: "Bob", LastName: "Second" }],
    }));
    expect(two.facts).toMatchObject({ employees: 2, name: "Ada" });
  });

  it("an ambiguous FirstName is not shown and is listed under ambiguousKeys", () => {
    const out = employeeChange(input({
      operationId: CREATE_EMPLOYEE,
      body: [{ FirstName: "Ada", firstName: "Eve", LastName: "Lovelace" }],
    }));
    expect(out.facts.name).toBe("Lovelace");
    expect(out.facts.ambiguousKeys).toBe("FirstName");
  });

  // Test 3: sensitiveFields lists canonical names only.
  it("sensitiveFields lists the canonical names, never request text", () => {
    const out = employeeChange(input({
      operationId: UPDATE_EMPLOYEE,
      body: [{ "x, BankAccounts": 1, bankaccounts: [], payTEMPLATE: {}, FirstName: "Ada" }],
    }));
    expect(out.facts.sensitiveFields).toBe("BankAccounts, PayTemplate");
    expect(String(out.facts.sensitiveFields)).not.toContain("x,");
    expect(String(out.facts.sensitiveFields)).not.toContain("bankaccounts");
  });

  it("a body key that only mentions BankAccounts does not make it sensitive", () => {
    const out = employeeChange(input({
      operationId: UPDATE_EMPLOYEE,
      body: [{ "x, BankAccounts": 1, FirstName: "Ada" }],
    }));
    expect(out.facts).not.toHaveProperty("sensitiveFields");
  });

  it("sensitiveFields keeps the fixed canonical order", () => {
    const out = employeeChange(input({
      operationId: UPDATE_EMPLOYEE,
      body: [{ PayTemplate: {}, SuperMemberships: [], TaxDeclaration: {}, BankAccounts: [] }],
    }));
    expect(out.facts.sensitiveFields).toBe("BankAccounts, TaxDeclaration, SuperMemberships, PayTemplate");
  });

  it("a sensitive field spelt twice is listed under ambiguousKeys by its canonical name", () => {
    const out = employeeChange(input({
      operationId: UPDATE_EMPLOYEE,
      body: [{ BankAccounts: [{ AccountNumber: "1" }], BANKACCOUNTS: [{ AccountNumber: "2" }] }],
    }));
    expect(out.facts.sensitiveFields).toBe("BankAccounts");
    expect(out.facts.ambiguousKeys).toBe("BankAccounts");
  });

  it("no sensitive field gives no sensitiveFields fact", () => {
    const out = employeeChange(input({ operationId: CREATE_EMPLOYEE, body: [{ FirstName: "Ada" }] }));
    expect(out.facts).not.toHaveProperty("sensitiveFields");
  });

  // Test 4: unexpectedKeys and ambiguousKeys precede name.
  it("unexpectedKeys and ambiguousKeys come before name", () => {
    const out = employeeChange(input({
      operationId: CREATE_EMPLOYEE,
      body: { Employees: [{ FirstName: "Ada", Email: "a@x.example", email: "b@x.example" }], Decoy: 1 },
    }));
    const keys = Object.keys(out.facts);
    expect(keys.indexOf("unexpectedKeys")).toBeGreaterThan(-1);
    expect(keys.indexOf("ambiguousKeys")).toBeGreaterThan(-1);
    expect(keys.indexOf("unexpectedKeys")).toBeLessThan(keys.indexOf("name"));
    expect(keys.indexOf("ambiguousKeys")).toBeLessThan(keys.indexOf("name"));
    expect(out.facts.ambiguousKeys).toBe("Email");
    expect(out.facts).not.toHaveProperty("email");
  });

  it("no body yields employees: 0 only", () => {
    expect(employeeChange(input({ operationId: CREATE_EMPLOYEE })).facts).toEqual({ employees: 0 });
  });

  // Test 5: always ≤ 8 facts, even with an inspector summary supplied.
  it("never returns more than 8 facts", () => {
    const out = employeeChange(input({
      operationId: UPDATE_EMPLOYEE,
      pathParams: { EmployeeID: "emp-1" },
      body: { Employees: [employee], Extra: true },
      inspectorSummary: { a: 1, b: 2, c: 3 },
    }));
    expect(Object.keys(out.facts).length).toBeLessThanOrEqual(8);
    expect(Object.keys(out.facts)).toHaveLength(8);
  });
});

describe("payroll-renderers: payRunChange", () => {
  const run = {
    PayRunStatus: "DRAFT",
    PayRunPeriodStartDate: "2026-11-01",
    PayRunPeriodEndDate: "2026-11-30",
    PaymentDate: "2026-12-01",
    PayrollCalendarID: "cal-1",
  };

  for (const [op, pathParams] of [
    [CREATE_PAY_RUN, {}],
    [UPDATE_PAY_RUN, { PayRunID: "run-1" }],
  ] as const) {
    it(`${op}: facts come in §2.4 order`, () => {
      const out = payRunChange(input({
        operationId: op,
        pathParams,
        body: { PayRuns: [{ ...run, payrunstatus: "POSTED" }], Extra: 1 },
      }));
      expect(Object.keys(out.facts)).toEqual([
        ...("PayRunID" in pathParams ? ["payRunId"] : []),
        "payRuns",
        "unexpectedKeys",
        "ambiguousKeys",
        "period",
        "paymentDate",
        "calendar",
      ]);
      expect(out.headline).toBe(`Confirm Xero financial op (${op})`);
    });
  }

  // Test 6: paymentDate and calendar lists; no total or employees key.
  it("shows paymentDate and calendar lists and no total or employees", () => {
    const out = payRunChange(input({
      operationId: CREATE_PAY_RUN,
      body: [
        run,
        { ...run, PaymentDate: "2026-12-02", PayrollCalendarID: "cal-2" },
        { ...run, PaymentDate: "2026-12-03", PayrollCalendarID: "cal-1" },
        { ...run, PaymentDate: "2026-12-04", PayrollCalendarID: "cal-3" },
        { ...run, PaymentDate: "2026-12-05", PayrollCalendarID: "cal-4" },
      ],
    }));
    expect(out.facts).toEqual({
      payRuns: 5,
      status: "DRAFT",
      period: "2026-11-01 to 2026-11-30",
      paymentDate: "2026-12-01, 2026-12-02, 2026-12-03 (+2)",
      calendar: "cal-1, cal-2, cal-3 (+1)",
    });
    expect(out.facts).not.toHaveProperty("total");
    expect(out.facts).not.toHaveProperty("employees");
  });

  it("takes payRunId from the path, never from the body", () => {
    const out = payRunChange(input({
      operationId: UPDATE_PAY_RUN,
      pathParams: { PayRunID: "PATH-ID" },
      body: [{ PayRunID: "BODY-DECOY" }],
    }));
    expect(out.facts.payRunId).toBe("PATH-ID");
    expect(JSON.stringify(out.facts)).not.toContain("BODY-DECOY");
  });

  it("no body yields payRuns: 0 only", () => {
    expect(payRunChange(input({ operationId: CREATE_PAY_RUN })).facts).toEqual({ payRuns: 0 });
  });

  it("never returns more than 8 facts", () => {
    const out = payRunChange(input({
      operationId: UPDATE_PAY_RUN,
      pathParams: { PayRunID: "run-1" },
      body: { PayRuns: [{ ...run, PaymentDate: "a", paymentdate: "b" }], Extra: 1 },
      inspectorSummary: { a: 1, b: 2, c: 3 },
    }));
    expect(Object.keys(out.facts).length).toBeLessThanOrEqual(8);
  });
});

// --- adjudicated fixes (reports/C4-xac-adj.md) ------------------------------

const CANONICAL = new Set(["BankAccounts", "TaxDeclaration", "SuperMemberships", "PayTemplate"]);

describe("payroll-renderers: sensitiveFields over every item (R1)", () => {
  it("(a) a sensitive field on the second item is listed", () => {
    const out = employeeChange(input({ operationId: CREATE_EMPLOYEE, body: [{ FirstName: "A" }, { BankAccounts: [{}] }] }));
    expect(out.facts.sensitiveFields).toBe("BankAccounts");
  });

  it("(b) a non-record first item does not hide a later sensitive field", () => {
    const out = employeeChange(input({ operationId: CREATE_EMPLOYEE, body: [null, { TaxDeclaration: {} }] }));
    expect(out.facts.sensitiveFields).toBe("TaxDeclaration");
  });

  it("(c) different sensitive fields across items are all listed, in canonical order", () => {
    const out = employeeChange(input({
      operationId: CREATE_EMPLOYEE,
      body: [{ PayTemplate: {} }, { superMemberships: [], BankAccounts: [] }],
    }));
    expect(out.facts.sensitiveFields).toBe("BankAccounts, SuperMemberships, PayTemplate");
  });

  it("(d) name, email and fields still come from the first item only", () => {
    const out = employeeChange(input({
      operationId: CREATE_EMPLOYEE,
      body: [{ FirstName: "Ada" }, { FirstName: "Second", Email: "second@x.example", BankAccounts: [] }],
    }));
    expect(out.facts).toMatchObject({ name: "Ada", fields: "FirstName" });
    expect(out.facts).not.toHaveProperty("email");
    expect(JSON.stringify(out.facts)).not.toContain("Second");
    expect(JSON.stringify(out.facts)).not.toContain("second@x.example");
  });

  it("a sensitive field spelt twice on a later item is flagged ambiguous", () => {
    const out = employeeChange(input({
      operationId: CREATE_EMPLOYEE,
      body: [{ FirstName: "Ada" }, { PayTemplate: {}, paytemplate: {} }],
    }));
    expect(out.facts.ambiguousKeys).toBe("PayTemplate");
  });
});

describe("payroll-renderers: wrapper-less record body (R2)", () => {
  it("(a) a flat employee body lists its sensitive keys, with employees: 0", () => {
    const out = employeeChange(input({
      operationId: UPDATE_EMPLOYEE,
      body: { FirstName: "A", LastName: "B", Email: "e", BankAccounts: [{}] },
    }));
    expect(out.facts).toMatchObject({ employees: 0, sensitiveFields: "BankAccounts" });
    expect(out.facts).not.toHaveProperty("name");
    expect(out.facts).not.toHaveProperty("email");
    expect(out.facts).not.toHaveProperty("fields");
  });

  it("(b) a sensitive key beside the Employees wrapper is listed too", () => {
    const out = employeeChange(input({
      operationId: CREATE_EMPLOYEE,
      body: { Employees: [{ FirstName: "A" }], PayTemplate: {} },
    }));
    expect(out.facts).toMatchObject({ employees: 1, sensitiveFields: "PayTemplate", unexpectedKeys: "PayTemplate" });
  });
});

describe("payroll-renderers: pay run order and maximum (R3, R4)", () => {
  it("updatePayRun with every fact present gives exactly the §2.4 order, 8 facts", () => {
    const out = payRunChange(input({
      operationId: UPDATE_PAY_RUN,
      pathParams: { PayRunID: "run-1" },
      body: {
        PayRuns: [
          { PayRunStatus: "DRAFT", PayRunPeriodStartDate: "2026-11-01", PayRunPeriodEndDate: "2026-11-30", PaymentDate: "2026-12-01", PayrollCalendarID: "cal-1" },
          { PayrollCalendarID: "cal-2", payrollcalendarid: "cal-3" },
        ],
        Extra: 1,
      },
    }));
    expect(Object.keys(out.facts)).toEqual([
      "payRunId", "payRuns", "unexpectedKeys", "ambiguousKeys", "status", "period", "paymentDate", "calendar",
    ]);
    expect(Object.keys(out.facts)).toHaveLength(8);
  });
});

// `toContractDisplay` is not exported from `@local/scaffold`'s entry point;
// import it by path at run time (as email-invoice.test.ts does).
type ToContractDisplay = (parts: {
  operationId: string;
  headline: string;
  method: string;
  path: string;
  facts: Readonly<Record<string, string | number | boolean>>;
  items?: readonly string[];
}) => { facts: Record<string, string | number | boolean> };
const DISPLAY_MODULE = "../../../../scaffold/src/approval/display.ts";
const { toContractDisplay } = (await import(/* @vite-ignore */ DISPLAY_MODULE)) as { toContractDisplay: ToContractDisplay };

const HOSTILE = [
  "Ada‮evil",
  "zero​width",
  "line\nbreak",
  'quote"d',
  "x".repeat(500),
  '‮"\n​' + "y".repeat(500),
];

describe("payroll-renderers: hostile text through toContractDisplay (R5)", () => {
  for (const [i, s] of HOSTILE.entries()) {
    for (const shape of ["array", "wrapper"] as const) {
      it(`employeeChange, hostile #${i}, ${shape} body`, () => {
        const emp = { FirstName: s, LastName: s, Email: s, [`${s}, BankAccounts`]: 1, BankAccounts: [] };
        const body = shape === "array" ? [emp] : { Employees: [emp], [s]: 1 };
        const out = employeeChange(input({ operationId: UPDATE_EMPLOYEE, pathParams: { EmployeeID: s }, body }));
        const display = toContractDisplay({
          operationId: UPDATE_EMPLOYEE, headline: out.headline, method: "POST", path: "/Employees/x", facts: out.facts,
        });
        expect(Object.keys(display.facts).length).toBeLessThanOrEqual(8);
        const sf = out.facts.sensitiveFields;
        if (sf !== undefined) for (const n of String(sf).split(", ")) expect(CANONICAL.has(n)).toBe(true);
      });
    }

    it(`payRunChange, hostile #${i}`, () => {
      const out = payRunChange(input({
        operationId: UPDATE_PAY_RUN,
        pathParams: { PayRunID: s },
        body: { PayRuns: [{ PayRunStatus: s, PayrollCalendarID: s, PaymentDate: s }], [s]: 1 },
      }));
      const display = toContractDisplay({
        operationId: UPDATE_PAY_RUN, headline: out.headline, method: "POST", path: "/PayRuns/x", facts: out.facts,
      });
      expect(Object.keys(display.facts).length).toBeLessThanOrEqual(8);
    });
  }
});

describe("payroll-renderers: a record-valued wrapper is one item (P-R adj R1-C4)", () => {
  it("(a) Employees holding one object counts it, names it and lists its sensitive fields", () => {
    const out = employeeChange(input({
      operationId: CREATE_EMPLOYEE,
      body: { Employees: { FirstName: "X", LastName: "Y", BankAccounts: [{}] } },
    }));
    expect(out.facts).toMatchObject({ employees: 1, sensitiveFields: "BankAccounts", name: "X Y" });
    expect(String(out.facts.fields).startsWith("BankAccounts")).toBe(true);
  });

  it("(b) PayRuns holding one object counts it and shows its status and payment date", () => {
    const out = payRunChange(input({
      operationId: CREATE_PAY_RUN,
      body: { PayRuns: { PayRunStatus: "DRAFT", PaymentDate: "2026-12-01" } },
    }));
    expect(out.facts).toMatchObject({ payRuns: 1, status: "DRAFT", paymentDate: "2026-12-01" });
  });

  for (const v of ["a string", 42] as const) {
    it(`(c) a ${typeof v} wrapper value still counts 0`, () => {
      expect(employeeChange(input({ operationId: CREATE_EMPLOYEE, body: { Employees: v } })).facts.employees).toBe(0);
      expect(payRunChange(input({ operationId: CREATE_PAY_RUN, body: { PayRuns: v } })).facts.payRuns).toBe(0);
    });
  }
});
