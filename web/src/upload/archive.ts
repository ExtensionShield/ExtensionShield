/**
 * Opening a CRX or ZIP in the browser: nothing here leaves the device. Ported
 * from the current site's /scan/upload (frontend/src/pages/scanner).
 */
import JSZip from "jszip";

export const ACCEPTED_TYPES = [".crx", ".zip"];
export const MAX_UPLOAD_MB = 25;
const MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024;
const MAX_TEXT_BYTES = 2 * 1024 * 1024;
/** Limits that keep a hostile archive (a zip bomb) from exhausting the tab. */
export const MAX_ENTRIES = 5000;
export const MAX_TOTAL_BYTES = 200 * 1024 * 1024;
export const MAX_EXPORT_FILE_BYTES = 25 * 1024 * 1024;

const TEXT_EXTENSIONS = new Set([
  "bat", "cjs", "conf", "css", "csv", "html", "htm", "ini", "js", "json", "jsx", "less", "log", "mjs", "md", "scss",
  "svg", "ts", "tsx", "txt", "vue", "xml", "yaml", "yml",
]);
const TEXT_NAMES = new Set(["changelog", "license", "notice", "readme"]);

export interface ArchiveFile {
  /** Display path, normalized. Two entries can share one, so state is keyed by zipPath. */
  path: string;
  /** The entry's name in the archive: unique, and the key for all per-file state. */
  zipPath: string;
  extension: string;
  size: number;
  isText: boolean;
  source: "archive" | "created";
}

export type TreeNode =
  | { type: "folder"; name: string; path: string; children: TreeNode[] }
  | { type: "file"; name: string; path: string; id: string; file: ArchiveFile };
export type FolderNode = Extract<TreeNode, { type: "folder" }>;

export interface Workspace {
  id: string;
  fileName: string;
  fileSize: number;
  archiveKind: string;
  files: ArchiveFile[];
  tree: FolderNode;
}

export function formatFileSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 KB";
  const mb = bytes / (1024 * 1024);
  if (mb >= 1) return `${mb.toFixed(mb >= 10 ? 0 : 1)} MB`;
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

export const fileName = (path: string) => path.split("/").filter(Boolean).pop() || path;

export function fileExtension(path: string): string {
  const name = fileName(path).toLowerCase();
  const dot = name.lastIndexOf(".");
  return dot <= 0 ? "" : name.slice(dot + 1);
}

export const isTextFile = (path: string, size: number) =>
  size <= MAX_TEXT_BYTES && (TEXT_EXTENSIONS.has(fileExtension(path)) || TEXT_NAMES.has(fileName(path).toLowerCase()));

export const isSupportedBuild = (file: { name: string; size: number }) =>
  ACCEPTED_TYPES.includes(`.${fileExtension(file.name)}`) && file.size <= MAX_UPLOAD_BYTES;

export const normalizeZipPath = (path: string) =>
  String(path || "").replace(/\\/g, "/").replace(/^\/+/, "").replace(/\/+/g, "/");

const u32 = (b: Uint8Array, o: number) =>
  ((b[o] ?? 0) | ((b[o + 1] ?? 0) << 8) | ((b[o + 2] ?? 0) << 16) | ((b[o + 3] ?? 0) << 24)) >>> 0;

function findZipOffset(bytes: Uint8Array): number {
  for (let i = 0; i < bytes.length - 3; i++) {
    if (bytes[i] === 0x50 && bytes[i + 1] === 0x4b && bytes[i + 2] === 0x03 && bytes[i + 3] === 0x04) return i;
  }
  return -1;
}

/** The ZIP inside a CRX (v2 or v3 header), or the ZIP itself. */
export function zipPayload(buffer: ArrayBuffer, name: string): { archiveKind: string; buffer: ArrayBuffer } {
  const bytes = new Uint8Array(buffer);
  const isCrx = bytes[0] === 0x43 && bytes[1] === 0x72 && bytes[2] === 0x32 && bytes[3] === 0x34;
  if (!isCrx) return { archiveKind: "ZIP", buffer };
  const version = bytes.length >= 8 ? u32(bytes, 4) : 0;
  let offset = -1;
  if (version === 2 && bytes.length >= 16) offset = 16 + u32(bytes, 8) + u32(bytes, 12);
  else if (version === 3 && bytes.length >= 12) offset = 12 + u32(bytes, 8);
  if (offset < 0 || offset >= bytes.length) offset = findZipOffset(bytes);
  if (offset < 0 || offset >= bytes.length) {
    throw new Error(`${name} is a CRX file, but its embedded ZIP payload could not be located.`);
  }
  return { archiveKind: `CRX v${version || "unknown"}`, buffer: buffer.slice(offset) };
}

export const sortFiles = (files: ArchiveFile[]) =>
  [...files].sort((a, b) => a.path.localeCompare(b.path, undefined, { sensitivity: "base" }));

export function buildTree(files: ArchiveFile[]): FolderNode {
  const root: FolderNode = { type: "folder", name: "extension", path: "", children: [] };
  const folders = new Map<string, FolderNode>([["", root]]);
  for (const file of files) {
    const parts = file.path.split("/").filter(Boolean);
    let parent = root;
    let parentPath = "";
    for (const part of parts.slice(0, -1)) {
      const path = parentPath ? `${parentPath}/${part}` : part;
      let folder = folders.get(path);
      if (!folder) {
        folder = { type: "folder", name: part, path, children: [] };
        folders.set(path, folder);
        parent.children.push(folder);
      }
      parent = folder;
      parentPath = path;
    }
    parent.children.push({ type: "file", name: fileName(file.path), path: file.path, id: file.zipPath, file });
  }
  const sort = (node: FolderNode) => {
    node.children.sort((a, b) =>
      a.type !== b.type ? (a.type === "folder" ? -1 : 1) : a.name.localeCompare(b.name, undefined, { sensitivity: "base" }),
    );
    for (const child of node.children) if (child.type === "folder") sort(child);
  };
  sort(root);
  return root;
}

export function folderPaths(node: FolderNode, into = new Set<string>()): Set<string> {
  for (const child of node.children) {
    if (child.type === "folder") {
      into.add(child.path);
      folderPaths(child, into);
    }
  }
  return into;
}

export const pickInitialFile = (files: ArchiveFile[]) =>
  files.find((f) => f.path.toLowerCase().endsWith("manifest.json")) ||
  files.find((f) => fileName(f.path).toLowerCase() === "service_worker.js") ||
  files.find((f) => f.isText) ||
  files[0] ||
  null;

/** The size an entry claims once inflated (JSZip keeps it on an internal field). It can lie. */
function claimedSize(entry: JSZip.JSZipObject): number {
  const data = (entry as unknown as { _data?: { uncompressedSize?: number; compressedSize?: number } })._data;
  const size = data?.uncompressedSize ?? data?.compressedSize ?? 0;
  return Number.isFinite(size) && size > 0 ? size : 0;
}

export function archiveFiles(zip: JSZip): ArchiveFile[] {
  const entries = Object.values(zip.files).filter((entry) => !entry.dir);
  if (entries.length > MAX_ENTRIES) {
    throw new Error(`This archive has ${entries.length} files. Builds with more than ${MAX_ENTRIES} files can't be opened here.`);
  }
  const total = entries.reduce((n, entry) => n + claimedSize(entry), 0);
  if (total > MAX_TOTAL_BYTES) {
    throw new Error(`This archive unpacks to ${formatFileSize(total)}. Builds over ${formatFileSize(MAX_TOTAL_BYTES)} can't be opened here.`);
  }
  return sortFiles(
    entries
      .map((entry) => {
        const path = normalizeZipPath(entry.name);
        const size = claimedSize(entry);
        return { path, zipPath: entry.name, extension: fileExtension(path), size, isText: isTextFile(path, size), source: "archive" as const };
      })
      .filter((f) => f.path && !f.path.startsWith("__MACOSX/")),
  );
}

export class TooLarge extends Error {
  override name = "TooLarge";
}

/**
 * Inflate an entry, but stop as soon as it passes max bytes: the size in the
 * header can't be trusted, so this is what stops a zip bomb.
 */
export function readBounded(entry: JSZip.JSZipObject, max: number): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const chunks: Uint8Array[] = [];
    let total = 0;
    let settled = false;
    const stream = (entry as unknown as { internalStream(type: "uint8array"): JSZip.JSZipStreamHelper<Uint8Array> }).internalStream("uint8array");
    stream
      .on("data", (chunk) => {
        if (settled) return;
        total += chunk.length;
        if (total > max) {
          settled = true;
          stream.pause();
          reject(new TooLarge(`${entry.name} is larger than ${formatFileSize(max)} once unpacked.`));
          return;
        }
        chunks.push(chunk);
      })
      .on("error", (error) => {
        if (settled) return;
        settled = true;
        reject(error);
      })
      .on("end", () => {
        if (settled) return;
        settled = true;
        const out = new Uint8Array(total);
        let at = 0;
        for (const chunk of chunks) {
          out.set(chunk, at);
          at += chunk.length;
        }
        resolve(out);
      })
      .resume();
  });
}

const IMAGES: Record<string, string> = { png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp", ico: "image/x-icon" };
export const isImage = (file: ArchiveFile) => !file.isText && file.extension in IMAGES && file.size <= MAX_TEXT_BYTES;

/** A picture as a data: address, which the page's strict policy allows. */
export async function readImage(entry: JSZip.JSZipObject): Promise<string> {
  const bytes = await readBounded(entry, MAX_TEXT_BYTES);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 8192) binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return `data:${IMAGES[fileExtension(entry.name)]};base64,${btoa(binary)}`;
}

/** A text file's contents, read with the same limit as the editor. */
export async function readText(entry: JSZip.JSZipObject): Promise<string> {
  return new TextDecoder("utf-8").decode(await readBounded(entry, MAX_TEXT_BYTES));
}

export async function openBuild(file: File): Promise<{ zip: JSZip; workspace: Workspace }> {
  const { archiveKind, buffer } = zipPayload(await file.arrayBuffer(), file.name);
  const zip = await JSZip.loadAsync(buffer).catch(() => {
    throw new Error(`${file.name} couldn’t be opened. It may be damaged, or not a CRX or ZIP.`);
  });
  const files = archiveFiles(zip);
  if (!files.length) throw new Error("No files were found in this archive.");
  return {
    zip,
    workspace: { id: `${file.name}-${file.size}-${file.lastModified}`, fileName: file.name, fileSize: file.size, archiveKind, files, tree: buildTree(files) },
  };
}

export const newTextFile = (path: string): ArchiveFile => ({
  path,
  zipPath: path,
  extension: fileExtension(path),
  size: 0,
  isText: true,
  source: "created",
});

/** A new file name that is not taken: new_file.js, new_file_2.js, ... */
export function freeName(files: ArchiveFile[]): string {
  const taken = new Set(files.flatMap((f) => [f.path, f.zipPath]));
  let name = "new_file.js";
  for (let i = 2; taken.has(name); i++) name = `new_file_${i}.js`;
  return name;
}

/**
 * The archive with edited and new files, as a ZIP. Untouched files are copied
 * with the same limits as opening: any file over MAX_EXPORT_FILE_BYTES once
 * unpacked is left out and listed in skipped.
 */
export async function exportZip(
  workspace: Workspace,
  zip: JSZip | null,
  contents: ReadonlyMap<string, string>,
): Promise<{ blob: Blob; skipped: string[] }> {
  const out = new JSZip();
  const skipped: string[] = [];
  let total = 0;
  for (const file of workspace.files) {
    const text = contents.get(file.zipPath);
    if (text !== undefined) {
      out.file(file.zipPath, text);
      continue;
    }
    const entry = zip?.file(file.zipPath);
    if (!entry) continue;
    if (file.size > MAX_EXPORT_FILE_BYTES) {
      skipped.push(file.path);
      continue;
    }
    try {
      const bytes = await readBounded(entry, Math.min(MAX_EXPORT_FILE_BYTES, MAX_TOTAL_BYTES - total));
      total += bytes.length;
      out.file(file.zipPath, bytes);
    } catch (error) {
      if (!(error instanceof TooLarge)) throw error;
      skipped.push(file.path);
    }
  }
  return { blob: await out.generateAsync({ type: "blob" }), skipped };
}

export const exportName = (name: string) => name.replace(/\.(crx|zip)$/i, "") + "-edited.zip";

/**
 * Our own extension, exactly as submitted to the Chrome Web Store, to look
 * around in. For a new version: put its package in public/_web, change the name
 * here and delete the old file.
 */
export const OUR_BUILD = "ExtensionShield-1.2.0.zip";

export async function fetchOurBuild(): Promise<File> {
  const res = await fetch(`/_web/${OUR_BUILD}`);
  if (!res.ok) throw new Error("Our extension didn’t load. Please try again.");
  return new File([await res.arrayBuffer()], OUR_BUILD, { type: "application/zip", lastModified: 0 });
}
