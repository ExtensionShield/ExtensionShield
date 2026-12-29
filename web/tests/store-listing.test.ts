import { describe, expect, it } from "vitest";
import homepage from "@/content/fixtures/homepage.json";
import { EXTENSION_LISTING as L } from "@/lib/site";

describe("the extension's store listing on the homepage", () => {
  it("points at the ExtensionShield listing and its reviews", () => {
    expect(L.url).toBe("https://chromewebstore.google.com/detail/extension-shield/lgfembekgpcfapeemgalpeefnlikpobd");
    expect(L.reviewsUrl).toBe(`${L.url}/reviews`);
  });

  it("quotes reviews with an initial for the family name, never more than were given", () => {
    expect(homepage.ratings).toBeGreaterThanOrEqual(homepage.reviews.length);
    for (const r of homepage.reviews) expect(r.name).toMatch(/^\S+ [A-Z]\.$/);
  });
});
