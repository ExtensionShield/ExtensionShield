"use client";

import type JSZip from "jszip";
import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type DragEvent } from "react";
import { browserClient } from "@/auth/browser";
import {
  ACCEPTED_TYPES,
  buildTree,
  exportName,
  exportZip,
  formatFileSize,
  freeName,
  isSupportedBuild,
  MAX_UPLOAD_MB,
  newTextFile,
  openBuild,
  pickInitialFile,
  readText,
  sampleContents,
  sampleWorkspace,
  sortFiles,
  TooLarge,
  type ArchiveFile,
  type TreeNode,
  type Workspace,
} from "@/upload/archive";
import { CodeEditor } from "./CodeEditor";
import s from "./Upload.module.css";

// Per-file state is keyed by the entry's zipPath in a Map or Set, never a plain
// object: an archive can hold a file called "constructor" or "__proto__".
const withKey = <T,>(map: ReadonlyMap<string, T>, key: string, value: T) => new Map(map).set(key, value);
const withItem = (set: ReadonlySet<string>, key: string) => new Set(set).add(key);
const without = (set: ReadonlySet<string>, key: string) => {
  const next = new Set(set);
  next.delete(key);
  return next;
};

const SIGN_IN = "/auth/sign-in?next=%2Fscan%2Fupload";

const typeLabel = (file: ArchiveFile | null) =>
  !file ? "No file selected" : !file.isText ? "Binary" : file.source === "created" ? "New file" : file.extension ? file.extension.toUpperCase() : "Text";

function Tree({
  node,
  depth,
  collapsed,
  selected,
  dirty,
  onToggle,
  onSelect,
}: {
  node: TreeNode;
  depth: number;
  collapsed: ReadonlySet<string>;
  selected: string;
  dirty: ReadonlySet<string>;
  onToggle: (path: string) => void;
  onSelect: (path: string) => void;
}) {
  if (node.type === "folder") {
    const open = !collapsed.has(node.path);
    return (
      <>
        <button
          type="button"
          className={s.row}
          style={{ paddingLeft: `${0.5 + depth * 0.9}rem` }}
          aria-expanded={open}
          onClick={() => onToggle(node.path)}
          title={node.path}
        >
          <span className={s.chevron} data-open={open || undefined} aria-hidden="true">›</span>
          <span>{node.name}/</span>
        </button>
        {open &&
          node.children.map((child) => (
            <Tree
              key={child.type === "file" ? child.id : `${child.path}/`}
              node={child}
              depth={depth + 1}
              collapsed={collapsed}
              selected={selected}
              dirty={dirty}
              onToggle={onToggle}
              onSelect={onSelect}
            />
          ))}
      </>
    );
  }
  return (
    <button
      type="button"
      className={s.row}
      data-active={node.id === selected || undefined}
      aria-current={node.id === selected ? "true" : undefined}
      style={{ paddingLeft: `${1.4 + depth * 0.9}rem` }}
      onClick={() => onSelect(node.id)}
      title={node.path}
    >
      <span>{node.name}</span>
      {dirty.has(node.id) && <span className={s.dirtyDot} aria-label="Edited" />}
    </button>
  );
}

/**
 * Open a CRX or ZIP and read or edit its files, all in this browser: nothing
 * is uploaded. Signed-out visitors see a sample extension, read-only.
 */
export function UploadWorkspace() {
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const zipRef = useRef<JSZip | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const [workspace, setWorkspace] = useState<Workspace | null>(null);
  /** The selected file's zipPath. */
  const [selected, setSelected] = useState("");
  const [collapsed, setCollapsed] = useState<ReadonlySet<string>>(new Set());
  const [contents, setContents] = useState<ReadonlyMap<string, string>>(new Map());
  const [dirty, setDirty] = useState<ReadonlySet<string>>(new Set());
  const [saved, setSaved] = useState<ReadonlySet<string>>(new Set());
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [fileErrors, setFileErrors] = useState<ReadonlyMap<string, string>>(new Map());
  const [parsing, setParsing] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [dragging, setDragging] = useState(false);

  useEffect(() => {
    let live = true;
    const settle = (yes: boolean) => {
      if (!live) return;
      setSignedIn(yes);
      if (yes) return;
      // Signed out: the sample extension, read-only.
      const sample = sampleWorkspace();
      setWorkspace(sample);
      setContents(sampleContents());
      setSelected(pickInitialFile(sample.files)?.zipPath ?? "");
    };
    const supabase = browserClient();
    (supabase ? supabase.auth.getSession() : Promise.resolve(null)).then(
      (res) => settle(Boolean(res?.data.session)),
      () => settle(false),
    );
    return () => {
      live = false;
    };
  }, []);

  const file = useMemo(() => workspace?.files.find((f) => f.zipPath === selected) ?? null, [selected, workspace]);
  const fileError = file ? (fileErrors.get(file.zipPath) ?? "") : "";
  const loadingFile = Boolean(file?.isText && !contents.has(file.zipPath) && !fileError);
  const editable = signedIn === true;
  const edited = dirty.size;
  const modified = edited > 0 || saved.size > 0;

  const clear = useCallback(() => {
    zipRef.current = null;
    setWorkspace(null);
    setSelected("");
    setCollapsed(new Set());
    setContents(new Map());
    setDirty(new Set());
    setSaved(new Set());
    setError("");
    setNotice("");
    setFileErrors(new Map());
  }, []);

  const open = useCallback(async (picked: File | undefined) => {
    if (!picked) return;
    if (!isSupportedBuild(picked)) return setError(`Upload a CRX or ZIP file up to ${MAX_UPLOAD_MB} MB.`);
    setParsing(true);
    setError("");
    setNotice("");
    setFileErrors(new Map());
    try {
      const { zip, workspace: next } = await openBuild(picked);
      zipRef.current = zip;
      setWorkspace(next);
      setCollapsed(new Set());
      setContents(new Map());
      setDirty(new Set());
      setSaved(new Set());
      setSelected(pickInitialFile(next.files)?.zipPath ?? "");
    } catch (e) {
      clear();
      setError(e instanceof Error ? e.message : "Could not parse this archive.");
    } finally {
      setParsing(false);
    }
  }, [clear]);

  // Read the selected text file from the archive the first time it is opened.
  useEffect(() => {
    if (!loadingFile || !file) return;
    const { zipPath } = file;
    let cancelled = false;
    const entry = zipRef.current?.file(zipPath);
    (entry ? readText(entry) : Promise.resolve("")).then(
      (text) => !cancelled && setContents((c) => withKey(c, zipPath, text)),
      (e: unknown) =>
        !cancelled &&
        setFileErrors((m) => withKey(m, zipPath, e instanceof TooLarge ? e.message : "This file could not be read as text.")),
    );
    return () => {
      cancelled = true;
    };
  }, [loadingFile, file]);

  const edit = (next: string) => {
    if (!selected || !editable) return;
    setContents((c) => (c.get(selected) === next ? c : withKey(c, selected, next)));
    setDirty((d) => (d.has(selected) ? d : withItem(d, selected)));
  };

  const save = () => {
    if (!selected || !dirty.has(selected)) return;
    setDirty((d) => without(d, selected));
    setSaved((v) => withItem(v, selected));
  };

  const download = async () => {
    if (!workspace) return;
    setExporting(true);
    setError("");
    setNotice("");
    try {
      const { blob, skipped } = await exportZip(workspace, zipRef.current, contents);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = exportName(workspace.fileName);
      document.body.appendChild(link);
      link.click();
      link.remove();
      // Some browsers start the download after click() returns.
      setTimeout(() => URL.revokeObjectURL(url), 60_000);
      if (skipped.length) {
        setNotice(`Exported without ${skipped.length} file${skipped.length === 1 ? "" : "s"} too large to copy: ${skipped.slice(0, 3).join(", ")}${skipped.length > 3 ? ", …" : ""}`);
      }
    } catch (e) {
      setError(e instanceof Error && e.message ? `The ZIP could not be exported: ${e.message}` : "The ZIP could not be exported.");
    } finally {
      setExporting(false);
    }
  };

  const create = () => {
    if (!workspace || !editable) return;
    const path = freeName(workspace.files);
    const added = newTextFile(path);
    setWorkspace((w) => {
      if (!w) return w;
      const files = sortFiles([...w.files, added]);
      return { ...w, files, tree: buildTree(files) };
    });
    setContents((c) => withKey(c, path, ""));
    setDirty((d) => withItem(d, path));
    setSelected(path);
  };

  const dragProps = editable
    ? {
        onDragEnter: (e: DragEvent) => {
          e.preventDefault();
          setDragging(true);
        },
        onDragOver: (e: DragEvent) => e.preventDefault(),
        onDragLeave: (e: DragEvent) => {
          e.preventDefault();
          if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setDragging(false);
        },
        onDrop: (e: DragEvent) => {
          e.preventDefault();
          setDragging(false);
          void open(e.dataTransfer?.files?.[0]);
        },
      }
    : {};

  const sample = signedIn === false;

  return (
    <>
      <section className={s.hero} data-dragging={dragging || undefined} aria-label="Extension archive inspector" {...dragProps}>
        <div>
          <h1 className={s.title}>{sample ? "Sign in to open a private CRX or ZIP build" : "Open a private CRX or ZIP build"}</h1>
          <p className={s.lead}>
            {sample
              ? "Opening an archive keeps its files on your device. Below is a sample extension to show how it works."
              : "Choose a build to inspect its files in this browser. Nothing is uploaded."}
          </p>
        </div>
        <div className={s.actions}>
          {sample ? (
            <a className={s.primary} href={SIGN_IN}>
              Sign in to open a build
            </a>
          ) : (
            <>
              <input
                ref={input}
                type="file"
                accept={ACCEPTED_TYPES.join(",")}
                className="visually-hidden"
                tabIndex={-1}
                aria-hidden="true"
                onChange={(e) => {
                  void open(e.target.files?.[0]);
                  e.target.value = "";
                }}
                disabled={parsing || signedIn === null}
              />
              <button type="button" className={s.primary} onClick={() => input.current?.click()} disabled={parsing || signedIn === null}>
                {parsing ? "Opening build…" : workspace ? "Replace build" : "Choose CRX or ZIP"}
              </button>
              {workspace && (
                <button type="button" className={s.ghost} onClick={clear}>
                  Clear
                </button>
              )}
            </>
          )}
        </div>
        {error && (
          <p className={s.error} role="alert">
            {error}
          </p>
        )}
        {notice && (
          <p className={s.notice} role="status">
            {notice}
          </p>
        )}
      </section>

      {signedIn !== null && (
        <section className={s.workspace} aria-label="Build files">
          <div className={s.topbar}>
            <div>
              <span className={s.eyebrow}>{sample ? "Sample" : "File workspace"}</span>
              <strong>{workspace?.fileName ?? "No build loaded"}</strong>
            </div>
            <div className={s.meta}>
              {workspace
                ? `${workspace.archiveKind} · ${workspace.files.length} files · ${formatFileSize(workspace.fileSize)}`
                : "Drop a CRX or ZIP to begin"}
              {edited > 0 && <span>{edited} edited</span>}
              {modified && (
                <button type="button" className={s.small} onClick={download} disabled={exporting}>
                  {exporting ? "Exporting…" : "Export ZIP"}
                </button>
              )}
            </div>
          </div>

          {workspace ? (
            <div className={s.body}>
              <aside className={s.explorer} aria-label="Files">
                <div className={s.explorerHead}>
                  <span>Files</span>
                  {editable && (
                    <button type="button" className={s.small} onClick={create}>
                      New file
                    </button>
                  )}
                </div>
                <div className={s.tree}>
                  {workspace.tree.children.map((node) => (
                    <Tree
                      key={node.type === "file" ? node.id : `${node.path}/`}
                      node={node}
                      depth={0}
                      collapsed={collapsed}
                      selected={selected}
                      dirty={dirty}
                      onToggle={(path) => setCollapsed((c) => (c.has(path) ? without(c, path) : withItem(c, path)))}
                      onSelect={setSelected}
                    />
                  ))}
                </div>
              </aside>

              <div className={s.editor}>
                <div className={s.editorHead}>
                  <span className={s.crumbs}>
                    {(file?.path || "Select a file").split("/").filter(Boolean).map((part, i, all) => (
                      <Fragment key={`${part}-${i}`}>
                        {i > 0 && <span aria-hidden="true"> / </span>}
                        <span data-last={i === all.length - 1 || undefined}>{part}</span>
                      </Fragment>
                    ))}
                  </span>
                  <span className={s.chips}>
                    {file && dirty.has(file.zipPath) && (
                      <>
                        <span className={s.chip} data-tone="review">Edited</span>
                        <button type="button" className={s.small} onClick={save}>
                          Save
                        </button>
                      </>
                    )}
                    {file && saved.has(file.zipPath) && !dirty.has(file.zipPath) && <span className={s.chip} data-tone="allow">Saved</span>}
                    <span className={s.chip}>{typeLabel(file)}</span>
                    {file?.isText && <span className={s.chip}>{editable ? "Editable" : "Read-only"}</span>}
                  </span>
                </div>
                {file?.isText ? (
                  <CodeEditor
                    value={contents.get(file.zipPath) ?? ""}
                    onChange={edit}
                    readOnly={!editable || loadingFile}
                    label={`Contents of ${file.path}`}
                  />
                ) : file ? (
                  <div className={s.empty}>
                    <h2>Binary file</h2>
                    <p>{file.path} is not shown here. Text files can be opened and edited.</p>
                    <span>{formatFileSize(file.size)}</span>
                  </div>
                ) : (
                  <div className={s.empty}>
                    <h2>Select a file</h2>
                    <p>Choose a file from the list to inspect its contents.</p>
                  </div>
                )}
                {(loadingFile || fileError) && (
                  <p className={s.status} role={fileError ? "alert" : "status"}>
                    {fileError || "Loading file…"}
                  </p>
                )}
              </div>
            </div>
          ) : (
            <button type="button" className={s.dropzone} data-dragging={dragging || undefined} onClick={() => input.current?.click()} {...dragProps}>
              <strong>{parsing ? "Opening archive" : "Drop a CRX or ZIP here"}</strong>
              <span>or choose a file to inspect the extension&rsquo;s source tree</span>
            </button>
          )}
        </section>
      )}
    </>
  );
}
