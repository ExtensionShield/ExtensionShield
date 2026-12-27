import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { NeedsReviewNote } from "@/components/report/NeedsReviewNote";
import { METHODOLOGY } from "@/content/methodology";
import { NEEDS_REVIEW_NOTE, VERDICTS_HREF } from "@/content/verdict-notice";

const note = (verdict: string | null) => renderToStaticMarkup(createElement(NeedsReviewNote, { verdict }));

describe("the Needs review explanation", () => {
  it("is shown beside a Needs review verdict and links to the methodology", () => {
    expect(note("NEEDS_REVIEW")).toContain(NEEDS_REVIEW_NOTE.lead);
    expect(note("NEEDS_REVIEW")).toContain(`href="${VERDICTS_HREF}"`);
  });

  it.each(["ALLOW", "BLOCK", null])("is not shown for %s", (verdict) => {
    expect(note(verdict)).toBe("");
  });

  it("links to a section the methodology page has", () => {
    const [path, id] = VERDICTS_HREF.split("#");
    expect(path).toBe(METHODOLOGY.path);
    expect(METHODOLOGY.sections.map((s) => s.id)).toContain(id);
  });
});
