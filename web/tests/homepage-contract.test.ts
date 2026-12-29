import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseHomepageContent } from "@/content/contract";
import homepage from "@/content/fixtures/homepage.json";

const clone = () => JSON.parse(JSON.stringify(homepage));

/** The homepage fields Drupal defines, by contract key (EditorialModel::HOME). */
const drupalHomeKeys = () => {
  const php = readFileSync(new URL("../drupal/extension_shield_pilot/src/EditorialModel.php", import.meta.url), "utf8");
  const block = php.match(/const HOME = \[\n([\s\S]*?)\n {2}\];/)?.[1] ?? "";
  return [...block.matchAll(/^ {4}'([A-Za-z]+)' =>/gm)].map((m) => m[1]!);
};

describe("homepage contract", () => {
  it("accepts the approved fixture: the illustration note, the FAQ and the Learn more links", () => {
    const home = parseHomepageContent(homepage);
    expect(home.heroNote).toBe("Illustration, not a real scan.");
    expect(home.faq.length).toBeGreaterThan(0);
    expect(home.featured.length).toBeGreaterThan(0);
  });

  it("holds only what the finished homepage shows", () => {
    expect(Object.keys(homepage).sort()).toEqual(
      [...drupalHomeKeys(), "collection", "contractVersion", "status", "title"].sort(),
    );
  });

  it("ignores fields a not-yet-updated Drupal still sends", () => {
    const d = clone();
    d.heroSteps = ["one", "two"];
    d.sections = [{ id: "live-reports" }];
    expect(parseHomepageContent(d)).toEqual(parseHomepageContent(homepage));
  });

  it("requires the note and at least one Learn more link, each a site path", () => {
    for (const key of drupalHomeKeys()) {
      const d = clone();
      delete d[key];
      expect(() => parseHomepageContent(d), key).toThrow(new RegExp(key));
    }
    const none = clone();
    none.featured = [];
    expect(() => parseHomepageContent(none)).toThrow(/featured/);
    const offsite = clone();
    offsite.featured[0].href = "https://example.com/";
    expect(() => parseHomepageContent(offsite)).toThrow(/featured\[0\]\.href/);
  });

  it("refuses text the page's design can't show", () => {
    const wrong: [string, (d: ReturnType<typeof clone>) => void][] = [
      ["steps", (d) => d.steps.pop()],
      ["steps\\[1\\]\\.title", (d) => { delete d.steps[1].title; }],
      ["rating", (d) => { d.rating = "5.4"; }],
      ["rating", (d) => { d.rating = "good"; }],
      ["ratings", (d) => { d.ratings = 0; }],
      ["reviews", (d) => { d.reviews = []; }],
      ["reviews\\[0\\]\\.stars", (d) => { d.reviews[0].stars = 6; }],
      ["reviews\\[0\\]\\.date", (d) => { d.reviews[0].date = "last week"; }],
      ["betaLink\\.href", (d) => { d.betaLink.href = "//example.com"; }],
      ["managerSource\\.url", (d) => { d.managerSource.url = "javascript:alert(1)"; }],
      ["manager\\.heading", (d) => { d.manager.heading = " "; }],
    ];
    for (const [where, change] of wrong) {
      const d = clone();
      change(d);
      expect(() => parseHomepageContent(d), where).toThrow(new RegExp(where));
    }
  });

  it("asks Drupal editors for exactly the fields the contract reads", () => {
    const always = ["contractVersion", "status", "collection", "title"];
    expect(drupalHomeKeys()).toHaveLength(19);
    expect(drupalHomeKeys().sort()).toEqual(Object.keys(parseHomepageContent(homepage)).filter((k) => !always.includes(k)).sort());
  });

  it("keeps the product claims inside what a scan does", () => {
    const copy = JSON.stringify(homepage).toLowerCase();
    for (const banned of ["calibrated", "/100", "stop theft", "stops theft", "real time", "real-time", "blocks theft", "protects you", "stops"]) {
      expect(copy, banned).not.toContain(banned);
    }
  });
});
