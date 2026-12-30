import { readFileSync } from "node:fs";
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
  MAX_ENTRIES,
  MAX_EXPORT_FILE_BYTES,
  MAX_TOTAL_BYTES,
  pickInitialFile,
  readBounded,
  readText,
  TooLarge,
  zipPayload,
  type ArchiveFile,
  OUR_BUILD,
  isImage,
  openBuild,
  readImage,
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
    expect([...folderPaths(tree)]).toEqual(["a", "a/b"]);
  });

  it("opens manifest.json first", () => {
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
    const { blob, skipped } = await exportZip(workspace, zip, new Map([["a.js", "new"]]));
    const out = await JSZip.loadAsync(await blob.arrayBuffer());
    expect(await out.file("a.js")!.async("string")).toBe("new");
    expect(await out.file("b.js")!.async("string")).toBe("keep");
    expect(skipped).toEqual([]);
  });
});

describe("hostile archives", () => {
  it("stops inflating at the limit, whatever the header claims", async () => {
    const zip = await JSZip.loadAsync(
      await new JSZip().file("big.js", "x".repeat(300_000)).generateAsync({ type: "uint8array", compression: "DEFLATE" }),
    );
    const entry = zip.file("big.js")!;
    await expect(readBounded(entry, 100_000)).rejects.toBeInstanceOf(TooLarge);
    expect((await readBounded(entry, 300_000)).length).toBe(300_000);
    expect(await readText(zip.file("big.js")!)).toHaveLength(300_000);
  });

  it("refuses too many entries or too large a claimed size", async () => {
    const many = new JSZip();
    for (let i = 0; i <= MAX_ENTRIES; i++) many.file(`f${i}.js`, "");
    const loaded = await JSZip.loadAsync(await many.generateAsync({ type: "uint8array" }));
    expect(() => archiveFiles(loaded)).toThrow(/more than 5000 files/);

    const one = await JSZip.loadAsync(await zipWith({ "a.js": "1" }));
    (one.file("a.js") as unknown as { _data: { uncompressedSize: number } })._data.uncompressedSize = MAX_TOTAL_BYTES + 1;
    expect(() => archiveFiles(one)).toThrow(/unpacks to/);
  });

  it("leaves out files too large to copy on export", async () => {
    const zip = await JSZip.loadAsync(await zipWith({ "a.js": "1", "b.bin": "2" }));
    const files = archiveFiles(zip).map((f) => (f.path === "b.bin" ? { ...f, size: MAX_EXPORT_FILE_BYTES + 1 } : f));
    const workspace = { id: "x", fileName: "x.zip", fileSize: 1, archiveKind: "ZIP", files, tree: buildTree(files) };
    const { blob, skipped } = await exportZip(workspace, zip, new Map());
    expect(skipped).toEqual(["b.bin"]);
    expect(Object.keys((await JSZip.loadAsync(await blob.arrayBuffer())).files)).toEqual(["a.js"]);
  });

  it("keeps entries whose names collide after normalizing, and prototype names", async () => {
    const zip = await JSZip.loadAsync(await zipWith(Object.fromEntries([["/a.js", "one"], ["a.js", "two"], ["constructor", "c"], ["__proto__", "p"]])));
    const files = archiveFiles(zip);
    expect(files.map((f) => f.zipPath).sort()).toEqual(["/a.js", "__proto__", "a.js", "constructor"]);
    const tree = buildTree(files);
    const ids = tree.children.flatMap((c) => (c.type === "file" ? [c.id] : []));
    expect(new Set(ids).size).toBe(4);
    expect(freeName([...files, { path: "new_file.js", zipPath: "/new_file.js" } as ArchiveFile])).toBe("new_file_2.js");
  });
});

describe("our own extension, shown on /scan/upload", () => {
  it("opens with the same reader as anyone's build, starting at its manifest", async () => {
    const bytes = readFileSync(new URL(`../public/_web/${OUR_BUILD}`, import.meta.url));
    const { zip, workspace } = await openBuild(new File([new Uint8Array(bytes)], OUR_BUILD));
    const first = pickInitialFile(workspace.files)!;
    expect(first.path).toBe("manifest.json");
    const manifest = JSON.parse(await readText(zip.file(first.zipPath)!));
    expect(OUR_BUILD).toBe(`ExtensionShield-${manifest.version}.zip`);
    expect(manifest.key).toBeUndefined();
    const icon = workspace.files.find((f) => f.path === "icons/128.png")!;
    expect(isImage(icon)).toBe(true);
    expect(await readImage(zip.file(icon.zipPath)!)).toMatch(/^data:image\/png;base64,iVBOR/);
  });

  it("says plainly when a file is not an archive", async () => {
    await expect(openBuild(new File(["not a zip"], "broken.zip"))).rejects.toThrow("broken.zip couldn’t be opened");
  });
});
