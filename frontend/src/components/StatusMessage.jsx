import React from "react";
import { AlertTriangle, CheckCircle, Info, Loader2, X, XCircle } from "lucide-react";
import { cn } from "../lib/utils";

// Icon and colours per message kind; unknown kinds look like "info".
const KINDS = {
  success: { Icon: CheckCircle, tone: "bg-green-500/10 text-green-500 border-green-500/20" },
  error: { Icon: XCircle, tone: "bg-red-500/10 text-red-500 border-red-500/20" },
  warning: { Icon: AlertTriangle, tone: "bg-yellow-500/10 text-yellow-500 border-yellow-500/20" },
  loading: { Icon: Loader2, tone: "bg-blue-500/10 text-blue-500 border-blue-500/20", spin: true },
  info: { Icon: Info, tone: "bg-blue-500/10 text-blue-500 border-blue-500/20" },
};

/** A one-line banner. Shows a dismiss button when `onDismiss` is given and it is not `persistent`. */
export default function StatusMessage({ type = "info", message, onDismiss, persistent = false, className = "" }) {
  if (!message) return null;
  const { Icon, tone, spin } = KINDS[type] || KINDS.info;
  return (
    <div className={cn("flex items-center justify-between gap-3 rounded-lg border p-4", tone, className)}>
      <div className="flex items-center gap-3">
        <Icon className={cn("h-5 w-5", spin && "animate-spin")} />
        <span className="text-sm font-medium">{message}</span>
      </div>
      {onDismiss && !persistent && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss"
          className="rounded-md p-1 hover:bg-background/10 transition-colors"
        >
          <X className="h-4 w-4" />
        </button>
      )}
    </div>
  );
}
