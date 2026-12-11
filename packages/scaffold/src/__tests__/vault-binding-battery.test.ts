// Card B (browser provider plan §2.2): the wrangler VAULT binding check every
// app with a VAULT binding runs (`vaultBindingProblems`), and the combined
// APPROVALS + VAULT check (`serviceBindingProblems`).

import { describe, it, expect } from "vitest";
import { APPROVAL_CONTRACT, VAULT_CONTRACT } from "@papers-please/contract";
import { approvalsBindingProblems, serviceBindingProblems, vaultBindingProblems } from "../testing";

const opts = { provider: "browser" };

const approvals = (service: string, deployment: string, tenant: string) => ({
  binding: "APPROVALS",
  service,
  entrypoint: "ProviderApi",
  props: { contract: APPROVAL_CONTRACT, deployment, provider: "browser", tenant },
});
const vault = (service: string, deployment: string, tenant: string) => ({
  binding: "VAULT",
  service,
  entrypoint: "ConsumerApi",
  props: { contract: VAULT_CONTRACT, deployment, provider: "browser", tenant },
});

/** A correct dev + prod config (the browser app's shape, plan Card J). */
function good(): any {
  return {
    name: "browser",
    vars: { DEPLOYMENT_NAME: "browser" },
    services: [approvals("approvals", "browser", "acme"), vault("vault", "browser", "acme")],
    env: {
      dev: {
        name: "browser-dev",
        vars: { DEPLOYMENT_NAME: "browser-dev" },
        services: [approvals("approvals-dev", "browser-dev", "acme-dev"), vault("vault-dev", "browser-dev", "acme-dev")],
      },
    },
  };
}

const devVault = (c: any) => c.env.dev.services[1];
const topVault = (c: any) => c.services[1];

describe("vaultBindingProblems", () => {
  it("passes on a correct dev + prod config", () => {
    expect(vaultBindingProblems(good(), opts)).toEqual([]);
    expect(approvalsBindingProblems(good(), opts)).toEqual([]);
    expect(serviceBindingProblems(good(), opts)).toEqual([]);
  });

  it("is vacuous for a config with no VAULT (the gmail and xero shape)", () => {
    const c = good();
    c.services = [c.services[0]];
    c.env.dev.services = [c.env.dev.services[0]];
    expect(vaultBindingProblems(c, opts)).toEqual([]);
    expect(vaultBindingProblems({ vars: { DEPLOYMENT_NAME: "x" } }, opts)).toEqual([]);
  });

  const mutations: Array<[string, (c: any) => void, RegExp]> = [
    ["wrong entrypoint (dev)", (c) => { devVault(c).entrypoint = "ProviderApi"; }, /env\.dev: VAULT entrypoint must be "ConsumerApi"/],
    ["wrong entrypoint (top)", (c) => { topVault(c).entrypoint = "VaultApi"; }, /top level: VAULT entrypoint/],
    ["no entrypoint", (c) => { delete devVault(c).entrypoint; }, /env\.dev: VAULT entrypoint/],
    ["vault in dev", (c) => { devVault(c).service = "vault"; }, /env\.dev: VAULT must target vault-dev/],
    ["vault-dev in prod", (c) => { topVault(c).service = "vault-dev"; }, /top level: VAULT targets vault-dev outside env\.dev/],
    ["another Worker in prod", (c) => { topVault(c).service = "vault-staging"; }, /top level: VAULT must target vault outside env\.dev/],
    ["tenant without -dev in dev", (c) => { devVault(c).props.tenant = "acme"; c.env.dev.services[0].props.tenant = "acme"; }, /env\.dev: VAULT props\.tenant must end in -dev/],
    ["-dev tenant in prod", (c) => { topVault(c).props.tenant = "acme-dev"; c.services[0].props.tenant = "acme-dev"; }, /top level: VAULT props\.tenant ends in -dev outside env\.dev/],
    ["tenant missing", (c) => { delete devVault(c).props.tenant; }, /env\.dev: VAULT props\.tenant is missing/],
    ["deployment ≠ DEPLOYMENT_NAME", (c) => { devVault(c).props.deployment = "browser"; }, /env\.dev: VAULT props\.deployment must equal vars\.DEPLOYMENT_NAME/],
    ["provider mismatch", (c) => { topVault(c).props.provider = "xero"; }, /top level: VAULT props\.provider must be "browser"/],
    ["contract ≠ VAULT_CONTRACT", (c) => { devVault(c).props.contract = APPROVAL_CONTRACT; }, /env\.dev: VAULT props\.contract must be 2/],
    ["contract as a string", (c) => { devVault(c).props.contract = String(VAULT_CONTRACT); }, /env\.dev: VAULT props\.contract/],
    ["tenant ≠ APPROVALS tenant", (c) => { devVault(c).props.tenant = "other-dev"; }, /env\.dev: VAULT props\.tenant must equal the APPROVALS props\.tenant/],
    ["VAULT without APPROVALS", (c) => { c.env.dev.services = [devVault(c)]; }, /env\.dev: VAULT without APPROVALS/],
    ["no props", (c) => { delete topVault(c).props; }, /top level: VAULT has no props/],
    ["two VAULT bindings", (c) => { c.services.push(structuredClone(topVault(c))); }, /top level: more than one VAULT binding/],
  ];

  it.each(mutations)("reports %s", (_name, mutate, re) => {
    const c = good();
    mutate(c);
    const p = vaultBindingProblems(c, opts);
    expect(p).toContainEqual(expect.stringMatching(re));
  });

  it("names no tenant slug in its messages", () => {
    for (const [, mutate] of mutations) {
      const c = JSON.parse(JSON.stringify(good()).replaceAll("acme", "secretco"));
      mutate(c);
      for (const m of vaultBindingProblems(c, opts)) expect(m).not.toContain("secretco");
    }
  });

  it("serviceBindingProblems reports both checks, each message once", () => {
    const c = good();
    c.env.dev.services = [devVault(c)];
    const p = serviceBindingProblems(c, opts);
    expect(p.filter((m) => m === "env.dev: VAULT without APPROVALS")).toHaveLength(1);
    const c2 = good();
    c2.services[0].entrypoint = "X";
    devVault(c2).props.contract = 1;
    const p2 = serviceBindingProblems(c2, opts);
    expect(p2).toContainEqual(expect.stringMatching(/top level: APPROVALS entrypoint/));
    expect(p2).toContainEqual(expect.stringMatching(/env\.dev: VAULT props\.contract/));
  });
});

describe("fix round 1: binding battery", () => {
  it("7a: two APPROVALS bindings plus a correct VAULT do not produce the tenant message", () => {
    const c = good();
    c.env.dev.services.push(structuredClone(c.env.dev.services[0]));
    expect(vaultBindingProblems(c, opts)).toEqual([]);
    expect(approvalsBindingProblems(c, opts)).toContainEqual(expect.stringMatching(/env\.dev: more than one APPROVALS/));
  });

  it.each([["environment", "dev"], ["remote", true]])("7b: a VAULT entry with %s reports an unexpected key, without quoting it", (k, v) => {
    const c = good();
    topVault(c)[k] = v;
    const p = vaultBindingProblems(c, opts);
    expect(p).toContain("top level: VAULT has an unexpected key");
    for (const m of p) expect(m).not.toContain(k);
  });

  it("7b: an APPROVALS entry with environment reports an unexpected key", () => {
    const c = good();
    c.env.dev.services[0].environment = "dev";
    const p = approvalsBindingProblems(c, opts);
    expect(p).toContain("env.dev: APPROVALS has an unexpected key");
    for (const m of p) expect(m).not.toContain("environment");
  });

  it("7c: services that is not an array is reported", () => {
    const c = good();
    c.services = { VAULT: topVault(c) };
    expect(vaultBindingProblems(c, opts)).toContain("top level: services must be an array");
  });

  it("the correct dev + prod config still has no problems", () => {
    expect(serviceBindingProblems(good(), opts)).toEqual([]);
  });
});
