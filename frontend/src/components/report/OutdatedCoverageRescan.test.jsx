import React from "react";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import OutdatedCoverageRescan from "./OutdatedCoverageRescan";

const extensionId = "a".repeat(32);
const attemptId = "b".repeat(32);

function response(body, status = 200) {
  return { ok: status < 400, status, json: async () => body };
}

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it("keeps polling the same saved attempt through a restart and loads the updated report", async () => {
  vi.useFakeTimers();
  const updated = { extension_id: extensionId, code_coverage: { status: "complete" } };
  const fetch = vi.fn()
    .mockResolvedValueOnce(response({ status: "running", attempt_id: attemptId }))
    .mockResolvedValueOnce(response({ detail: "Restarting" }, 503))
    .mockResolvedValueOnce(response({ status: "running", scanned: false }))
    .mockResolvedValueOnce(response({ status: "completed", scanned: true }))
    .mockResolvedValueOnce(response(updated));
  vi.stubGlobal("fetch", fetch);
  const onUpdated = vi.fn();
  render(<OutdatedCoverageRescan extensionId={extensionId} onUpdated={onUpdated} />);

  await act(async () => fireEvent.click(screen.getByRole("button", { name: "Rescan now" })));
  expect(screen.getByRole("status")).toHaveTextContent("Rescan in progress");
  expect(screen.getByRole("button", { name: "Rescanning…" })).toBeDisabled();
  expect(onUpdated).not.toHaveBeenCalled();
  expect(JSON.parse(fetch.mock.calls[0][1].body)).toEqual({
    url: `https://chromewebstore.google.com/detail/_/${extensionId}`,
    refresh_coverage: true,
  });
  expect(fetch.mock.calls[1][0]).toContain(`/api/scan/status/${extensionId}?attempt_id=${attemptId}`);

  await act(async () => vi.advanceTimersByTimeAsync(5000));
  expect(fetch.mock.calls[2][0]).toBe(fetch.mock.calls[1][0]);
  expect(fetch.mock.calls[3][0]).toBe(fetch.mock.calls[1][0]);
  expect(fetch.mock.calls[4][0]).toContain(`/api/scan/results/${extensionId}`);
  expect(fetch.mock.calls[4][1]).toMatchObject({ cache: "no-store" });
  expect(onUpdated).toHaveBeenCalledWith(updated);
});

it("shows a failed attempt while leaving the previous report in place", async () => {
  const fetch = vi.fn()
    .mockResolvedValueOnce(response({ status: "running", attempt_id: attemptId }))
    .mockResolvedValueOnce(response({ status: "failed", scanned: false, error: "Download failed" }));
  vi.stubGlobal("fetch", fetch);
  const onUpdated = vi.fn();
  render(<OutdatedCoverageRescan extensionId={extensionId} onUpdated={onUpdated} />);

  fireEvent.click(screen.getByRole("button", { name: "Rescan now" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Download failed");
  expect(screen.getByRole("button", { name: "Rescan now" })).toBeEnabled();
  expect(onUpdated).not.toHaveBeenCalled();
  expect(fetch).toHaveBeenCalledTimes(2);
});
