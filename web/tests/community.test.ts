import { describe, expect, it, vi } from "vitest";

vi.mock("server-only", () => ({}));
import { queueHref, queuePage } from "@/components/community/ReviewQueue";

describe("review queue pages", () => {
  it("reads ?page= as a whole page number within the queue, else page 1", () => {
    expect(queuePage(undefined, 60)).toBe(1);
    expect(queuePage("3", 60)).toBe(3);
    expect(queuePage("6", 60)).toBe(6);
    expect(queuePage("7", 60)).toBe(6);
    expect(queuePage("2", 0)).toBe(1);
    for (const raw of ["0", "-1", "1.5", "2e1", "abc", "", "01", "9999", ["2", "3"]]) {
      expect(queuePage(raw, 60), String(raw)).toBe(1);
    }
  });

  it("links page 1 without a page number", () => {
    expect(queueHref()).toBe("/community?tab=queue");
    expect(queueHref(1)).toBe("/community?tab=queue");
    expect(queueHref(4)).toBe("/community?tab=queue&page=4");
  });
});
