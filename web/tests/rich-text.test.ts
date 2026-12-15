import { describe, expect, it } from "vitest";
import { parsePublishedPage } from "@/content/contract";
import { isRichHref, parseRichText } from "@/content/rich-text";
import about from "@/content/fixtures/pages/about.json";
import privacy from "@/content/fixtures/pages/privacy-policy.json";

const p = (...children: unknown[]) => [{ tag: "p", children }];
const link = (href: string) => p({ tag: "a", href, children: ["x"] });

describe("formatted text", () => {
  it("accepts links, emphasis, code and lists", () => {
    const content = [
      { tag: "p", children: ["Read ", { tag: "a", href: "/contribute", children: ["how to help"] }, ", or ", { tag: "strong", children: [{ tag: "em", children: ["write"] }] }, { tag: "br" }, { tag: "code", children: ["npm test"] }] },
      { tag: "ol", children: [{ tag: "li", children: [{ tag: "a", href: "mailto:privacy@extensionshield.com", children: ["Email"] }] }] },
      { tag: "ul", children: [{ tag: "li", children: [{ tag: "a", href: "https://github.com/ExtensionShield", children: ["GitHub"] }] }] },
    ];
    expect(parseRichText(content, "t")).toEqual(content);
  });

  it.each([
    "javascript:alert(1)",
    "JavaScript:alert(1)",
    " javascript:alert(1)",
    "java\tscript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "//evil.example/path",
    "/\\evil.example",
    "mailto:not-an-address",
    "https://",
    "ftp://example.com/file",
  ])("rejects the link %j", (href) => {
    expect(isRichHref(href)).toBe(false);
    expect(() => parseRichText(link(href), "t")).toThrow(/links must be/);
  });

  it.each(["script", "img", "iframe", "style", "div", "span", "h2", "table"])("rejects <%s>", (tag) => {
    expect(() => parseRichText(p({ tag, children: ["x"] }), "t")).toThrow(/not allowed/);
    expect(() => parseRichText([{ tag, children: ["x"] }], "t")).toThrow(/paragraph or a list/);
  });

  it("drops attributes it does not know, so event handlers never reach the page", () => {
    const parsed = parseRichText(p({ tag: "a", href: "/about", onclick: "alert(1)", style: "x", children: ["About"] }), "t");
    expect(parsed).toEqual(p({ tag: "a", href: "/about", children: ["About"] }));
  });

  it("rejects HTML passed as a string node only as text, never as markup", () => {
    // A string is text: React escapes it. The parser keeps it as it is.
    expect(parseRichText(p("<img src=x onerror=alert(1)>"), "t")).toEqual(p("<img src=x onerror=alert(1)>"));
  });

  it("rejects empty and malformed structures", () => {
    expect(() => parseRichText([], "t")).toThrow();
    expect(() => parseRichText(p(), "t")).toThrow();
    expect(() => parseRichText(p(""), "t")).toThrow();
    expect(() => parseRichText([{ tag: "ul", children: [{ tag: "p", children: ["x"] }] }], "t")).toThrow(/list items/);
    expect(() => parseRichText(p({ tag: "strong", children: [] }), "t")).toThrow();
  });

  it("fails the whole page through the contract, not just the block", () => {
    const bad = structuredClone(privacy);
    bad.sections[0]!.blocks = [{ type: "rich", content: link("javascript:alert(document.cookie)") } as never];
    expect(() => parsePublishedPage(bad)).toThrow(/content contract: sections\[0\]\.blocks\[0\]/);
  });

  it("keeps the links on About and the privacy contacts", () => {
    const hrefs = (page: unknown) => JSON.stringify(page).match(/"href":"[^"]+"/g) ?? [];
    expect(hrefs(parsePublishedPage(about))).toContain('"href":"https://cherker.in/"');
    expect(hrefs(parsePublishedPage(privacy))).toEqual(expect.arrayContaining(['"href":"mailto:privacy@extensionshield.com"', '"href":"mailto:support@extensionshield.com"']));
  });
});

describe("page images", () => {
  const withImage = (image: unknown) => ({ ...about, image });
  it("accepts committed and Drupal-served images with alt text and a size", () => {
    expect(parsePublishedPage(about).image).toEqual({ src: "/_web/img/stanzin-norzang.webp", alt: expect.any(String), width: 660, height: 880 });
    const media = { src: "/_web/media/0b0d8f8e-3a46-4c55-9d40-3c0b1a7a9f10/portrait.webp", alt: "Portrait", width: 600, height: 800 };
    expect(parsePublishedPage(withImage(media)).image).toEqual(media);
  });
  it.each([
    { src: "https://evil.example/x.webp", alt: "a", width: 1, height: 1 },
    { src: "/system/files/pilot/x.webp", alt: "a", width: 1, height: 1 },
    { src: "/_web/img/x.svg", alt: "a", width: 1, height: 1 },
    { src: "/_web/img/x.webp", alt: "", width: 1, height: 1 },
    { src: "/_web/img/x.webp", alt: "a", width: 0, height: 1 },
  ])("rejects %j", (image) => {
    expect(() => parsePublishedPage(withImage(image))).toThrow(/content contract: image/);
  });
});
