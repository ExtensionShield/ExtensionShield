import { describe, expect, it } from "vitest";
import { EXTENSION_LISTING as L } from "@/components/home/store-listing";

describe("the extension's store listing on the homepage", () => {
  it("points at the ExtensionShield listing and its reviews", () => {
    expect(L.url).toBe("https://chromewebstore.google.com/detail/extension-shield/lgfembekgpcfapeemgalpeefnlikpobd");
    expect(L.reviewsUrl).toBe(`${L.url}/reviews`);
  });

  it("has a rating on the store's scale and a dated read", () => {
    expect(L.rating).toBeGreaterThanOrEqual(1);
    expect(L.rating).toBeLessThanOrEqual(5);
    expect(L.ratings).toBeGreaterThanOrEqual(L.reviews.length);
    expect(L.checked).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });

  it("quotes dated reviews with an initial for the family name", () => {
    for (const r of L.reviews) {
      expect(r.name).toMatch(/^\S+ [A-Z]\.$/);
      expect(r.date <= L.checked).toBe(true);
      expect(r.stars).toBeGreaterThanOrEqual(1);
      expect(r.stars).toBeLessThanOrEqual(5);
      expect(r.text.length).toBeGreaterThan(0);
    }
  });
});
