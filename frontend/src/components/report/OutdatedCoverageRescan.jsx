import React, { useEffect, useRef, useState } from "react";
import { Button } from "../ui/button";
import StatusMessage from "../StatusMessage";
import realScanService from "../../services/realScanService";

const POLL_INTERVAL_MS = 2500;
const MAX_WAIT_MS = 10 * 60 * 1000;

export default function OutdatedCoverageRescan({ extensionId, onUpdated }) {
  const activeRequest = useRef(null);
  const [phase, setPhase] = useState("idle");
  const [error, setError] = useState("");
  const busy = phase !== "idle";

  useEffect(() => () => { activeRequest.current = null; }, [extensionId]);

  const rescan = async () => {
    if (activeRequest.current) return;
    const request = {};
    activeRequest.current = request;
    const isActive = () => activeRequest.current === request;
    setPhase("starting");
    setError("");

    try {
      const url = `https://chromewebstore.google.com/detail/_/${extensionId}`;
      const result = await realScanService.triggerScan(url, { refreshCoverage: true });
      if (!isActive()) return;

      if (!result?.already_scanned) {
        if (!result?.attempt_id) throw new Error("The server did not return a rescan attempt.");
        setPhase("running");

        const deadline = Date.now() + MAX_WAIT_MS;
        while (isActive()) {
          let attempt;
          try {
            attempt = await realScanService.getScanAttemptStatus(extensionId, result.attempt_id);
          } catch (err) {
            // The backend may be restarting. Keep polling this same saved attempt.
            if (err.status && err.status < 500) throw err;
          }
          if (!isActive()) return;
          if (attempt?.status === "completed") break;
          if (attempt?.status === "failed") throw new Error(attempt.error || "The rescan failed.");
          if (Date.now() >= deadline) throw new Error("The rescan is taking longer than expected. Check again later.");
          await new Promise((resolve) => setTimeout(resolve, POLL_INTERVAL_MS));
        }
      }

      if (!isActive()) return;
      const updated = await realScanService.getRealScanResults(extensionId, { fresh: true });
      if (!isActive()) return;
      if (!updated) throw new Error("Could not load the updated report.");
      onUpdated(updated);
    } catch (err) {
      if (isActive()) setError(err.message || "Could not rescan the extension.");
    } finally {
      if (isActive()) {
        activeRequest.current = null;
        setPhase("idle");
      }
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
      <div role="status">
        <StatusMessage
          type={busy ? "loading" : "info"}
          message={phase === "running" ? "Rescan in progress. This is the previous report."
            : phase === "starting" ? "Requesting a rescan."
            : "Rescan needed to check code with the current inventory."}
        />
      </div>
      {error && <div role="alert"><StatusMessage type="error" message={error} /></div>}
      <Button variant="outline" onClick={rescan} disabled={busy} style={{ alignSelf: "flex-start" }}>
        {busy ? "Rescanning…" : "Rescan now"}
      </Button>
    </div>
  );
}
