// Card H: never-elicitable names stay refused by the transport whatever the surface review
// says (plan §2.5 item 1; E-adj deferred rev-e 3).
import { describe, expect, it, vi } from "vitest";
import type { SurfaceReview } from "@local/shared";
import { handleUpstreamRequest } from "@local/scaffold";
import type { BrowserProps } from "../oauth";
import { browserProvider } from "../index";
import { NEVER_ELICITABLE } from "../cdp/policy";
import { BROWSER_TEXTS } from "../texts";
import { createBrowserTransport } from "../transport";
import { ACCOUNT, TOKEN, fakeUpgrade } from "./fake-browser-run";

const NAMES = [...NEVER_ELICITABLE].sort();

describe("NEVER_ELICITABLE in the provider's surface review", () => {
  it("includes the DevTools pair", () => {
    expect(NAMES).toContain("Target.openDevTools");
    expect(NAMES).toContain("Target.getDevToolsTarget");
  });

  it.each(NAMES)("%s is deny with reasoning, no inspect and no approval", (name) => {
    const e = browserProvider.surfaceReview[`cdp.${name}`];
    expect(e?.decision).toBe("deny");
    expect(e?.reasoning).toBeTruthy();
    expect(e?.inspect).toBeUndefined();
    expect(e?.inspectUpstream).toBeUndefined();
    expect(e?.approval).toBeUndefined();
  });
});

describe("through the real request handler, the transport refuses each name even with a mutated review", () => {
  // H-adj fix 13: the review is mutated to allow (no gate needed) or elicit
  // (an elicitation-capable client accepts the in-band form), so the request
  // handler itself sends the call to the transport; the transport's refusal
  // by name is what stops it.
  for (const mutation of ["allow", "elicit"] as const) {
    it.each(NAMES)(`%s with the review mutated to ${mutation}`, async (name) => {
      const mutated: SurfaceReview = {
        ...browserProvider.surfaceReview,
        [`cdp.${name}`]: { decision: mutation, ...(mutation === "elicit" ? { category: "capability_escalation" as const } : {}) },
      };
      const provider = { ...browserProvider, surfaceReview: mutated };
      const up = fakeUpgrade();
      const transport = createBrowserTransport(
        { env: {}, gate: undefined, caller: () => null, waitUntil: () => {}, audit: () => {} },
        { fetch: up.fetch },
      );
      vi.spyOn(console, "log").mockImplementation(() => {});
      const elicitInput = vi.fn(async () => ({ action: "accept", content: { confirm: true } }));
      const call = (path: string) =>
        handleUpstreamRequest<BrowserProps>({
          ctx: { method: "POST", path, body: {} },
          spec: provider.spec,
          surfaceReview: provider.surfaceReview,
          apiBaseUrl: provider.apiBaseUrl,
          deploymentName: "test-dep",
          props: { refreshToken: "RT-1", userId: "test-user", accountId: ACCOUNT },
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          server: { server: { getClientCapabilities: () => ({ elicitation: {} }), elicitInput } } as any,
          env: {},
          audit: {},
          oauth: {
            refreshTokenAccessor: (p) => p.refreshToken,
            userIdAccessor: (p) => p.userId,
            broker: { getOrRefreshAccessToken: async () => TOKEN },
          },
          requestHeaders: provider.requestHeaders!,
          upstreamTransport: transport,
        });
      // An allowed command opens the browser first, so the refusal cannot hide behind "not connected".
      const first = (await call("/cdp/Page.enable")) as { status?: number };
      expect(first.status).toBe(200);
      const before = up.sockets[0]!.methods().filter((m) => m === name).length;
      const r = (await call(`/cdp/${name}`)) as { status?: number; errors?: Array<{ message?: string }> };
      expect(r.status).toBe(403);
      expect(JSON.stringify(r)).toContain(BROWSER_TEXTS.CDP_METHOD_NOT_FOUND);
      expect(up.sockets[0]!.methods().filter((m) => m === name).length).toBe(before);
      expect(before).toBe(name === "Fetch.enable" ? 1 : 0);
      vi.restoreAllMocks();
    });
  }
});
