// Card H: provider assembly and the shared surface-review battery (plan card H item 5; F-adj wiring).
import { describe, expect, it } from "vitest";
import { providerSurfaceReviewTests } from "@local/scaffold/testing";
import { browserProvider, hostOpSurfaceReview } from "../index";
import { cdpSurfaceReview } from "../surface-review";
import { credentialSurfaceReview } from "../credentials/surface";
import {
  browserAudit,
  browserCompleteAuthHook,
  browserOAuth,
  browserRequestHeaders,
  browserTokenRotation,
} from "../oauth";
import { BROWSER_API_BASE_URL, createBrowserTransport } from "../transport";
import spec from "../spec.json";

providerSurfaceReviewTests(browserProvider);

describe("browser provider assembly", () => {
  it("names and base URL", () => {
    expect(browserProvider.name).toBe("browser");
    expect(browserProvider.displayName).toBe("Browser");
    expect(browserProvider.apiBaseUrl).toBe("https://cdp.browser.invalid");
    expect(BROWSER_API_BASE_URL).toBe(browserProvider.apiBaseUrl);
  });

  it("wires all five card-F exports by identity", () => {
    expect(browserProvider.oauth).toBe(browserOAuth);
    expect(browserProvider.tokenRotation).toBe(browserTokenRotation);
    expect(browserProvider.tokenRotation).toBe("rotating");
    expect(browserProvider.completeAuthHook).toBe(browserCompleteAuthHook);
    expect(browserProvider.requestHeaders).toBe(browserRequestHeaders);
    expect(browserProvider.audit).toBe(browserAudit);
  });

  it("serves the generated spec and the transport", () => {
    expect(browserProvider.spec).toBe(spec);
    expect(browserProvider.createTransport).toBe(createBrowserTransport);
  });

  it("merges the CDP, credential and host-op reviews", () => {
    expect(browserProvider.surfaceReview).toEqual({ ...cdpSurfaceReview, ...credentialSurfaceReview, ...hostOpSurfaceReview });
    for (const id of Object.keys(credentialSurfaceReview)) expect(browserProvider.surfaceReview[id]).toBe(credentialSurfaceReview[id]);
    expect(browserProvider.surfaceReview["credentials.release"]?.decision).toBe("elicit");
  });

  it("host ops are plain allow", () => {
    expect(Object.keys(hostOpSurfaceReview).sort()).toEqual(["browser.close", "browser.status", "events.poll"]);
    for (const e of Object.values(hostOpSurfaceReview)) expect(e).toEqual({ decision: "allow" });
  });

  it("every spec operation has a review entry and nothing else does", () => {
    const ids: string[] = [];
    for (const item of Object.values((spec as { paths: Record<string, Record<string, { operationId?: string }>> }).paths)) {
      for (const op of Object.values(item)) if (typeof op.operationId === "string") ids.push(op.operationId);
    }
    expect(Object.keys(browserProvider.surfaceReview).sort()).toEqual(ids.sort());
  });

  it("the execute hint documents the credential flow, event polling, read-only access and screenshots", () => {
    const h = browserProvider.executeHint ?? "";
    expect(h).toContain("GET /credentials/");
    expect(h).toContain("POST /credentials/");
    expect(h).toContain("await_approval");
    expect(h).toContain("own execute");
    expect(h).toContain("POST /events/poll");
    expect(h).toContain("GET and HEAD");
    expect(h.toLowerCase()).toContain("screenshots");
    expect(h).toContain("[redacted]");
    // H-adj fix 2, verbatim.
    expect(h).toContain(
      "`GET /browser/status` reports whether a browser is open and which hosts hold a credential. The browser closes after 4 minutes without a CDP command or event poll, 60 minutes after it opened, with `POST /browser/close`, or when a credential ends; closing drops every credential.",
    );
    // G-adj H-G2, verbatim.
    for (const line of [
      "Use https:// URLs for the granted host; other schemes and ports to it are blocked while a credential is live.",
      // Card S: the scope follows the Public Suffix List.
      "While a credential is live, the granted host and every host sharing its registrable domain per the Public Suffix List (for app.example.com, any *.example.com; example.com.au covers only *.example.com.au; separate sites on shared hosting such as *.github.io are not included) accept only GET and HEAD over https on the default port.",
      // Header-only cookies (owner decision 2026-12-08).
      "3. Drive the browser against `https://<host>/`. Access is read-only: the stored credential is added only to GET and HEAD requests to that host, never to WebSocket connections; credential cookies never enter the browser's cookie jar.",
      // Card D (E-C1 option d): no other site's page loads while a credential is live.
      "While a credential is live, the browser loads pages (top-level, iframes, popups, redirects) only from the granted site (the registrable domain, e.g. any *.example.com, or the exact host for a public suffix); any other page fails with net::ERR_BLOCKED_BY_CLIENT, and `GET /browser/status` then lists `pageSites` with a `note`. A release closes every page not on the granted site, blank pages included, and opens a fresh about:blank if none is left, so attach to your pages again afterwards; it fails with OFF_SITE_PAGES_OPEN only if a worker from another site will not stop. No request to the granted host, page loads included, gets the credential while a page or worker from another site is open: it is refused and such pages (and blank ones) are closed, except a tab navigating itself back to the granted site while it is the only one off it. If a page from another site or a new blank page opens while a release runs, the browser is closed (OFF_SITE_PAGE_DURING_RELEASE); start again. `POST /browser/close` ends the credential.",
      "Cross-origin fetch or XHR requests from other hosts do not get the credential.",
    ]) {
      expect(h).toContain(line);
    }
    expect(h).not.toContain("not added to requests another site starts");
    expect(h).not.toContain("may carry it");
    expect(h).not.toContain("about:blank is fine");
    expect(h).not.toContain("other than page loads");
    expect(h).not.toContain("every *.com.au");
    expect(h).not.toContain("Credential cookies are set");
    expect(h).not.toContain("default browser context");
  });
});
