import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { analyticsEnabled, GOOGLE_ADS_ID, GTM_ID, PAGEVIEW_ENDPOINT } from "../src/lib/analytics";

describe("analytics", () => {
  it("loads only on the public hostname", () => {
    expect(analyticsEnabled("extensionshield.com")).toBe(true);
    for (const host of ["web-production-d762b842.up.railway.app", "localhost", "127.0.0.1", "preview-origin.invalid", "www.extensionshield.com", "extensionshield.com.evil.example"]) {
      expect(analyticsEnabled(host), host).toBe(false);
    }
  });

  it("uses the current site's container, Ads tag and page-view endpoint", () => {
    expect(GTM_ID).toMatch(/^GTM-[A-Z0-9]+$/);
    expect(GOOGLE_ADS_ID).toMatch(/^AW-\d+$/);
    expect(PAGEVIEW_ENDPOINT).toBe("/api/telemetry/pageview");
  });

  it("is mounted once, in the root layout", () => {
    const layout = readFileSync(new URL("../app/layout.tsx", import.meta.url), "utf8");
    expect(layout.match(/<Analytics \/>/g)?.length).toBe(1);
  });
});
