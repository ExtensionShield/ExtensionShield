import { describe, expect, it } from "vitest";
import { linksOf, menuOf, MENUS, pageLabel } from "@/components/siteMenu";

describe("site menu", () => {
  it("lists each page once, and starts each menu with one of its own links", () => {
    const hrefs = MENUS.flatMap(linksOf).map((l) => l.href);
    expect(new Set(hrefs).size).toBe(hrefs.length);
    for (const m of MENUS) expect(linksOf(m).map((l) => l.href)).toContain(m.start);
  });

  it.each([
    ["/scan", "Product"],
    ["/scan/upload", "Product"],
    ["/scan/progress/abc", "Product"],
    ["/scan/results/abc", "Product"],
    ["/extension-governance", "Product"],
    ["/free-extension-scanner", "Product"],
    ["/research", "Research"],
    ["/research/methodology", "Research"],
    ["/research/case-studies/a-study", "Research"],
    ["/is-this-chrome-extension-safe", "Learn"],
    ["/glossary", "Learn"],
    ["/guides/a-guide", "Learn"],
    ["/open-source/programs", "Community"],
    ["/gsoc/ideas", "Community"],
    ["/challenge/nexus-spring-2026", "Community"],
    ["/careers/apply", "About"],
    ["/privacy-policy", "About"],
    ["/terms", "About"],
  ])("%s belongs to %s", (path, label) => {
    expect(menuOf(path)?.label).toBe(label);
  });

  it.each(["/", "/scan/history", "/settings", "/auth/sign-in", "/scanner"])("%s belongs to no menu", (path) => {
    expect(menuOf(path)).toBeUndefined();
  });

  it("gives a page its menu name", () => {
    expect(pageLabel("/research")).toBe("Articles");
    expect(() => pageLabel("/nowhere")).toThrow();
  });
});
