import { describe, expect, it } from "vitest";
import { ContractError, parsePublishedContent } from "@/content/contract";
import fixture from "@/content/fixtures/articles/audit-crx-zip-before-release.json";

const clone = () => JSON.parse(JSON.stringify(fixture));

describe("published-content contract", () => {
  it("accepts the approved fixture", () => {
    const c = parsePublishedContent(fixture);
    expect(c.path).toBe("/guides/audit-crx-zip-before-release");
    expect(c.sections.length).toBeGreaterThan(0);
  });

  it("rejects anything that is not published", () => {
    const d = clone();
    d.status = "draft";
    expect(() => parsePublishedContent(d)).toThrow(ContractError);
  });

  it("rejects a path that does not match the slug", () => {
    const d = clone();
    d.path = "/blog/audit-crx-zip-before-release";
    expect(() => parsePublishedContent(d)).toThrow(/path/);
  });

  it("rejects unknown block types instead of rendering them", () => {
    const d = clone();
    d.sections[0].blocks.push({ type: "html", html: "<script>alert(1)</script>" });
    expect(() => parsePublishedContent(d)).toThrow(/unsupported block type/);
  });

  it("rejects non-http source URLs", () => {
    const d = clone();
    d.sources[0].url = "javascript:alert(1)";
    expect(() => parsePublishedContent(d)).toThrow(/http/);
  });

  it("rejects protocol-relative internal links", () => {
    const d = clone();
    for (const href of ["//evil.example/", "/\n/evil.example/"]) {
      d.internalLinks[0].href = href;
      expect(() => parsePublishedContent(d)).toThrow(/same-site/);
    }
  });

  it("rejects duplicate section anchors", () => {
    const d = clone();
    d.sections[1].id = d.sections[0].id;
    expect(() => parsePublishedContent(d)).toThrow(/duplicate anchor/);
  });

  it("serves research under /research and rejects a research path for a guide", () => {
    const d = clone();
    d.collection = "research";
    expect(() => parsePublishedContent(d)).toThrow(/path/);
    d.path = `/research/${d.slug}`;
    expect(parsePublishedContent(d).path).toBe("/research/audit-crx-zip-before-release");
    d.collection = "blog";
    expect(() => parsePublishedContent(d)).toThrow(/collection/);
  });

  it("rejects an unknown contract version", () => {
    const d = clone();
    d.contractVersion = 2;
    expect(() => parsePublishedContent(d)).toThrow(/contractVersion/);
  });
});
