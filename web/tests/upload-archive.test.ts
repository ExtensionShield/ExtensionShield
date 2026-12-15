import JSZip from "jszip";
import { describe, expect, it } from "vitest";
import {
  archiveFiles,
  buildTree,
  exportName,
  exportZip,
  folderPaths,
  formatFileSize,
  freeName,
  isSupportedBuild,
  normalizeZipPath,
  pickInitialFile,
  sampleWorkspace,
  zipPayload,
  type ArchiveFile,
} from "@/upload/archive";

const u32 = (n: number) => [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];

async function zipWith(files: Record<string, string>): Promise<Uint8Array> {
  const zip = new JSZip();
  for (const [path, text] of Object.entries(files)) zip.file(path, text);
  return zip.generateAsync({ type: "uint8array" });
}

describe("CRX and ZIP payloads", () => {
  it("passes a ZIP through", async () => {
    const zip = await zipWith({ "manifest.json": "{}" });
    expect(zipPayload(zip.buffer as ArrayBuffer, "a.zip").archiveKind).toBe("ZIP");
  });

  it("finds the ZIP after a CRX3 header", async () => {
    const zip = await zipWith({ "manifest.json": '{"name":"x"}' });
    const header = new Uint8Array([0x43, 0x72, 0x32, 0x34, ...u32(3), ...u32(5), 1, 2, 3, 4, 5]);
    const crx = new Uint8Array([...header, ...zip]);
    const { archiveKind, buffer } = zipPayload(crx.buffer, "a.crx");
    expect(archiveKind).toBe("CRX v3");
    const files = archiveFiles(await JSZip.loadAsync(buffer));
    expect(files.map((f) => f.path)).toEqual(["manifest.json"]);
  });

  it("finds the ZIP after a CRX2 header", async () => {
    const zip = await zipWith({ "a.js": "1" });
    const header = new Uint8Array([0x43, 0x72, 0x32, 0x34, ...u32(2), ...u32(2), ...u32(3), 9, 9, 8, 8, 8]);
    const { archiveKind, buffer } = zipPayload(new Uint8Array([...header, ...zip]).buffer, "a.crx");
    expect(archiveKind).toBe("CRX v2");
    expect(new Uint8Array(buffer).slice(0, 4)).toEqual(new Uint8Array([0x50, 0x4b, 0x03, 0x04]));
  });

  it("falls back to scanning for the ZIP, and refuses a CRX without one", async () => {
    const zip = await zipWith({ "a.js": "1" });
    const bogus = new Uint8Array([0x43, 0x72, 0x32, 0x34, ...u32(3), ...u32(999999), ...zip]);
    expect(zipPayload(bogus.buffer, "a.crx").archiveKind).toBe("CRX v3");
    const empty = new Uint8Array([0x43, 0x72, 0x32, 0x34, ...u32(3), ...u32(999999)]);
    expect(() => zipPayload(empty.buffer, "a.crx")).toThrow(/embedded ZIP payload could not be located/);
  });
});

describe("files", () => {
  it("lists files, skips folders and __MACOSX, and marks text files", async () => {
    const zip = await JSZip.loadAsync(await zipWith({ "b/x.js": "1", "a.png": "x", "__MACOSX/a": "x", "LICENSE": "MIT", "/c//d.json": "{}" }));
    const files = archiveFiles(zip);
    expect(files.map((f) => [f.path, f.isText])).toEqual([
      ["a.png", false],
      ["b/x.js", true],
      ["c/d.json", true],
      ["LICENSE", true],
    ]);
  });

  it("builds a sorted tree, folders first", () => {
    const f = (path: string): ArchiveFile => ({ path, zipPath: path, extension: "", size: 1, isText: true, source: "archive" });
    const tree = buildTree([f("z.js"), f("a/b/c.js"), f("a/a.js"), f("m.js")]);
    expect(tree.children.map((c) => c.name)).toEqual(["a", "m.js", "z.js"]);
    expect(folderPaths(tree)).toEqual({ a: true, "a/b": true });
  });

  it("opens manifest.json first", () => {
    expect(pickInitialFile(sampleWorkspace().files)?.path).toBe("manifest.json");
  });

  it("names new files and exports", () => {
    const files = [{ path: "new_file.js" }, { path: "new_file_2.js" }] as ArchiveFile[];
    expect(freeName(files)).toBe("new_file_3.js");
    expect(exportName("My Build.CRX")).toBe("My Build-edited.zip");
    expect(normalizeZipPath("\\a\\\\b")).toBe("a/b");
    expect(formatFileSize(0)).toBe("0 KB");
    expect(formatFileSize(1536)).toBe("2 KB");
    expect(formatFileSize(5 * 1024 * 1024)).toBe("5.0 MB");
  });

  it("accepts CRX and ZIP up to 25 MB only", () => {
    expect(isSupportedBuild({ name: "a.crx", size: 1 })).toBe(true);
    expect(isSupportedBuild({ name: "a.ZIP", size: 25 * 1024 * 1024 })).toBe(true);
    expect(isSupportedBuild({ name: "a.zip", size: 25 * 1024 * 1024 + 1 })).toBe(false);
    expect(isSupportedBuild({ name: "a.tar", size: 1 })).toBe(false);
  });

  it("exports edited files and keeps the rest", async () => {
    const zip = await JSZip.loadAsync(await zipWith({ "a.js": "old", "b.js": "keep" }));
    const files = archiveFiles(zip);
    const workspace = { id: "x", fileName: "x.zip", fileSize: 1, archiveKind: "ZIP", files, tree: buildTree(files) };
    const out = await JSZip.loadAsync(await (await exportZip(workspace, zip, { "a.js": "new" })).arrayBuffer());
    expect(await out.file("a.js")!.async("string")).toBe("new");
    expect(await out.file("b.js")!.async("string")).toBe("keep");
  });
});
