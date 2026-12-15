import { describe, expect, it } from "vitest";
import { extensionIdFrom } from "@/lib/extension-id";

const id = "abcdefghijklmnopabcdefghijklmnop";

describe("extensionIdFrom", () => {
  it("reads a bare ID and current or older store links", () => {
    for (const value of [
      id,
      ` ${id} `,
      `https://chromewebstore.google.com/detail/example-extension/${id}`,
      `https://chromewebstore.google.com/detail/${id}`,
      `chromewebstore.google.com/detail/example-extension/${id}?hl=en`,
      `https://chrome.google.com/webstore/detail/example-extension/${id}/`,
    ]) expect(extensionIdFrom(value)).toBe(id);
  });

  it("treats an empty field as empty", () => {
    expect(extensionIdFrom("  ")).toBeNull();
  });

  it("rejects other hosts, paths and malformed IDs", () => {
    for (const value of [
      "abcdefghijklmnopabcdefghijklmno",
      "abcdefghijklmnopabcdefghijklmnoq",
      `https://example.com/detail/x/${id}`,
      `https://chrome.google.com/detail/x/${id}`,
      `https://chromewebstore.google.com/webstore/detail/x/${id}`,
      `https://chromewebstore.google.com/category/${id}`,
      "not a link",
    ]) expect(extensionIdFrom(value)).toBeUndefined();
  });
});
