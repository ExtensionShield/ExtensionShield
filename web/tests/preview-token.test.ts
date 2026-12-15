import { describe, expect, it } from "vitest";
import { parsePreview } from "../src/content/contract";
import { signPreviewToken, verifyPreviewToken } from "../src/content/preview-token";
import honey from "../src/content/fixtures/articles/honey.json";
import openSource from "../src/content/fixtures/pages/open-source.json";

const SECRET = "x".repeat(40);
const now = 1_800_000_000;

describe("preview tokens", () => {
  const good = signPreviewToken({ nid: 13, vid: 42, exp: now + 600 }, SECRET);

  it("accepts a fresh token signed with the shared secret", () => {
    expect(verifyPreviewToken(good, SECRET, now)).toEqual({ nid: 13, vid: 42, exp: now + 600 });
  });

  it("rejects expired, far-future, tampered, wrong-secret and malformed tokens", () => {
    expect(verifyPreviewToken(good, SECRET, now + 601)).toBeNull();
    expect(verifyPreviewToken(signPreviewToken({ nid: 1, vid: 1, exp: now + 3600 }, SECRET), SECRET, now)).toBeNull();
    const [body, mac] = good.split(".");
    const forged = Buffer.from(JSON.stringify({ nid: 13, vid: 99, exp: now + 600 })).toString("base64url");
    expect(verifyPreviewToken(`${forged}.${mac}`, SECRET, now)).toBeNull();
    expect(verifyPreviewToken(`${body}.${mac}x`, SECRET, now)).toBeNull();
    expect(verifyPreviewToken(good, "y".repeat(40), now)).toBeNull();
    for (const bad of ["", "abc", "a.b.c", `${body}.`, "x".repeat(600)]) expect(verifyPreviewToken(bad, SECRET, now)).toBeNull();
  });

  it("refuses to work without a long enough secret", () => {
    expect(verifyPreviewToken(good, undefined, now)).toBeNull();
    expect(verifyPreviewToken(signPreviewToken({ nid: 1, vid: 1, exp: now + 60 }, "short"), "short", now)).toBeNull();
  });

  it("matches the PHP format (base64url JSON, base64url HMAC-SHA256)", () => {
    const [body] = good.split(".");
    expect(JSON.parse(Buffer.from(body!, "base64url").toString())).toEqual({ nid: 13, vid: 42, exp: now + 600 });
    expect(good).toMatch(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);
  });
});

describe("preview payload", () => {
  it("validates the content with the published rules", () => {
    const p = parsePreview({ kind: "article", path: honey.path, revisionId: "7", moderationState: "draft", content: honey });
    expect(p.kind).toBe("article");
    expect(p.moderationState).toBe("draft");
    expect(parsePreview({ kind: "page", path: openSource.path, revisionId: "8", moderationState: null, content: openSource }).path).toBe("/open-source");
  });

  it("rejects a mismatched path, unknown kind or bad revision", () => {
    expect(() => parsePreview({ kind: "article", path: "/guides/other", revisionId: "7", content: honey })).toThrow();
    expect(() => parsePreview({ kind: "video", path: "/", revisionId: "7", content: {} })).toThrow();
    expect(() => parsePreview({ kind: "page", path: openSource.path, revisionId: "x", content: openSource })).toThrow();
    expect(() => parsePreview({ kind: "homepage", path: "/x", revisionId: "1", content: {} })).toThrow();
  });
});
