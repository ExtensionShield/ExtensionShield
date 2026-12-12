import React, { useCallback, useEffect, useState } from "react";
import { Copy, Download, Loader2 } from "lucide-react";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "./ui/dialog";
import { Button } from "./ui/button";
import { Textarea } from "./ui/textarea";

// Label and icon by file extension.
const KINDS = {
  js: ["JavaScript", "📄"],
  json: ["JSON", "⚙️"],
  html: ["HTML", "🌐"],
  css: ["CSS", "🎨"],
  png: ["Image", "🖼️"],
  jpg: ["Image", "🖼️"],
  jpeg: ["Image", "🖼️"],
  gif: ["Image", "🖼️"],
  xml: ["XML", "📋"],
  txt: ["Text", "📝"],
};

function kindOf(name) {
  const extension = name.split(".").pop()?.toLowerCase();
  return KINDS[extension] || ["File", "📁"];
}

function sizeLabel(bytes) {
  return bytes ? `${(bytes / 1024).toFixed(1)} KB` : "Unknown size";
}

function saveAsFile(text, name) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const link = Object.assign(document.createElement("a"), { href: url, download: name });
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

/**
 * Shows one file from a scanned extension as read-only text, with copy and download.
 * `onGetFileContent(extensionId, path)` returns the file's text.
 */
export default function FileViewerModal({ isOpen, onClose, file, extensionId, onGetFileContent }) {
  const [text, setText] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [copied, setCopied] = useState(false);

  const load = useCallback(async () => {
    if (!file || !extensionId) return;
    setLoading(true);
    setError(null);
    try {
      setText(await onGetFileContent(extensionId, file.path));
    } catch (err) {
      setError(err.message || "Failed to load file content");
    } finally {
      setLoading(false);
    }
  }, [file, extensionId, onGetFileContent]);

  useEffect(() => {
    if (isOpen && file && extensionId) load();
    // Reload only when a different file is opened.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isOpen, file, extensionId]);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard access can be refused; nothing to show.
    }
  };

  if (!file) return null;
  const [kind, icon] = kindOf(file.name);
  const download = () => saveAsFile(text, file.name);

  return (
    <Dialog open={isOpen} onOpenChange={onClose}>
      <DialogContent className="sm:max-w-[700px] max-h-[80vh]">
        <DialogHeader>
          <div className="flex items-start gap-3">
            <span className="text-2xl" aria-hidden="true">{icon}</span>
            <div className="flex-1">
              <DialogTitle>{file.name}</DialogTitle>
              <DialogDescription>{kind} • {sizeLabel(file.size)}</DialogDescription>
            </div>
          </div>
        </DialogHeader>

        <div className="space-y-4">
          {loading && (
            <div className="flex items-center justify-center py-8">
              <Loader2 className="h-8 w-8 animate-spin text-primary" />
              <span className="ml-2">Loading file content...</span>
            </div>
          )}

          {error && (
            <div className="flex flex-col items-center justify-center py-8 space-y-3">
              <p className="text-destructive">{error}</p>
              <Button onClick={load} size="sm">Try again</Button>
            </div>
          )}

          {!loading && !error && text && (
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium">Contents</span>
                <div className="flex gap-2">
                  <Button variant="ghost" size="sm" onClick={copy}>
                    <Copy className="h-4 w-4 mr-2" />
                    {copied ? "Copied" : "Copy"}
                  </Button>
                  <Button variant="ghost" size="sm" onClick={download}>
                    <Download className="h-4 w-4 mr-2" />
                    Download
                  </Button>
                </div>
              </div>
              <Textarea value={text} readOnly className="font-mono text-xs min-h-[400px]" />
              {copied && <div className="text-sm text-green-500">Copied to the clipboard.</div>}
            </div>
          )}
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={onClose}>Close</Button>
          {text && (
            <Button onClick={download}>
              <Download className="h-4 w-4 mr-2" />
              Download file
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
