import { getScanResultsUrl } from "../utils/constants";
import { buildFetchError, fetchJson } from "./requestHelpers";

// Shown instead of provider or network errors, which mean nothing to a visitor.
const SERVICE_UNAVAILABLE_MESSAGE =
  "ExtensionShield is temporarily unavailable. We're working to restore service and will be back shortly. Please try again in a few minutes.";
const SERVICE_DOWN = Object.freeze({
  scanned: false,
  status: "failed",
  error: SERVICE_UNAVAILABLE_MESSAGE,
  error_code: 503,
});

const USER_ID_KEY = "extensionshield_user_id";
const ADMIN_TOKEN_KEY = "es_rescan_admin_token";
const LIMITS_CACHE_MS = 60 * 1000;

function mentionsAny(text, words) {
  return typeof text === "string" && words.some((word) => text.includes(word));
}

function anonymousId() {
  if (globalThis.crypto && typeof globalThis.crypto.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  return `anon-${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

/** Runs `load(key)` once per key at a time; callers asking meanwhile share the answer. */
function shareInFlight(pending, key, load) {
  if (pending.has(key)) return pending.get(key);
  const promise = load(key);
  pending.set(key, promise);
  const forget = () => pending.delete(key);
  promise.then(forget, forget);
  return promise;
}

/**
 * The website's client for the scan API: starting scans, polling their status and
 * reading results. Set VITE_API_URL (for example http://localhost:8007) to use an
 * API on another origin; by default requests go to the same origin.
 */
class RealScanService {
  constructor() {
    this.baseURL = import.meta.env.VITE_API_URL || "";
    this.accessToken = null;
    this._pendingStatus = new Map();
    this._pendingResults = new Map();
  }

  /** A stable anonymous id for this browser; a fresh one each call if storage is blocked. */
  getOrCreateUserId() {
    try {
      let id = localStorage.getItem(USER_ID_KEY);
      if (!id) {
        id = anonymousId();
        localStorage.setItem(USER_ID_KEY, id);
      }
      return id;
    } catch {
      return `anon-${Date.now()}-${Math.random().toString(16).slice(2)}`;
    }
  }

  setAccessToken(token) {
    this.accessToken = token || null;
  }

  getAuthHeaders() {
    return this.accessToken ? { Authorization: `Bearer ${this.accessToken}` } : {};
  }

  getRequestHeaders() {
    return { "X-User-Id": this.getOrCreateUserId(), ...this.getAuthHeaders() };
  }

  /**
   * Token for forced rescans, set by an admin in the browser console with
   * localStorage.setItem("es_rescan_admin_token", "..."). The server checks it
   * against RESCAN_ADMIN_TOKEN, so holding a value grants nothing by itself.
   */
  getAdminRescanToken() {
    try {
      return (localStorage.getItem(ADMIN_TOKEN_KEY) || "").trim();
    } catch {
      return "";
    }
  }

  /** The 32-letter id in a Chrome Web Store detail URL, or null. */
  extractExtensionId(url) {
    const found = url.match(/\/detail\/(?:[^/]+\/)?([a-z]{32})/);
    return found ? found[1] : null;
  }

  /** Deep-scan allowance for this visitor, cached for a minute. */
  async getDeepScanLimitStatus() {
    if (this._limits && Date.now() - this._limitsAt < LIMITS_CACHE_MS) return this._limits;
    const { response, body } = await fetchJson(`${this.baseURL}/api/limits/deep-scan`, {
      method: "GET",
      headers: this.getRequestHeaders(),
    });
    if (!response.ok) throw buildFetchError(response, body, "Failed to fetch deep-scan limit status");
    this._limits = body;
    this._limitsAt = Date.now();
    return body;
  }

  /** Whether results for the extension can be read now. */
  async hasCachedResults(extensionId) {
    try {
      const url = getScanResultsUrl(extensionId);
      if (!url) return false;
      const response = await fetch(url, { method: "GET", headers: this.getRequestHeaders() });
      return response.ok;
    } catch {
      return false;
    }
  }

  /**
   * Start a scan of a store URL. `force` asks for a fresh deep scan instead of a
   * stored result; the server honours it only in development or with the admin token.
   */
  async triggerScan(url, { force = false, historyRefresh = false, refreshCoverage = false } = {}) {
    const headers = { "Content-Type": "application/json", ...this.getRequestHeaders() };
    const adminToken = force ? this.getAdminRescanToken() : "";
    if (adminToken) headers["X-Admin-Rescan-Token"] = adminToken;
    const payload = {
      url,
      ...(force && { force: true }),
      ...(historyRefresh && { history_refresh: true }),
      ...(refreshCoverage && { refresh_coverage: true }),
    };
    const { response, body } = await fetchJson(`${this.baseURL}/api/scan/trigger`, {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
    });
    if (!response.ok) throw buildFetchError(response, body, "Failed to trigger scan");
    return body;
  }

  /** Status of one scan attempt (a rescan started with triggerScan). */
  async getScanAttemptStatus(extensionId, attemptId) {
    const query = new URLSearchParams({ attempt_id: attemptId });
    const url = `${this.baseURL}/api/scan/status/${encodeURIComponent(extensionId)}?${query}`;
    const { response, body } = await fetchJson(url, { cache: "no-store" });
    if (!response.ok || !body) throw buildFetchError(response, body, "Could not check rescan status.");
    return body;
  }

  /**
   * The stored report as the API returns it, or null when there is none.
   * Concurrent calls share one request unless `fresh` asks to bypass the cache.
   */
  async getRealScanResults(extensionId, { fresh = false } = {}) {
    if (fresh) return this._readResults(extensionId, { cache: "no-store" });
    return shareInFlight(this._pendingResults, extensionId, (id) => this._readResults(id));
  }

  async _readResults(extensionId, options) {
    const url = getScanResultsUrl(extensionId);
    if (!url) return null;
    const { response, body } = await fetchJson(url, { ...options, headers: this.getRequestHeaders() });
    if (response.ok) return body;
    if (response.status === 404) return null;
    throw buildFetchError(response, body, "Failed to fetch scan results");
  }

  /**
   * Progress of the extension's scan. Never throws: provider, auth and network
   * failures come back as a failed status with a message fit for visitors.
   */
  async checkScanStatus(extensionId) {
    return shareInFlight(this._pendingStatus, extensionId, (id) => this._readStatus(id));
  }

  async _readStatus(extensionId) {
    try {
      const { response, body } = await fetchJson(`${this.baseURL}/api/scan/status/${extensionId}`);
      const data = body || {};
      if (response.ok) {
        const providerDown =
          data.error &&
          (data.error_code === 401 ||
            data.error_code === 503 ||
            mentionsAny(data.error, ["API key", "SERVICE_UNAVAILABLE", "temporarily unavailable"]));
        return providerDown ? { ...SERVICE_DOWN } : data;
      }
      return response.status === 401 || response.status === 503 ? { ...SERVICE_DOWN } : { scanned: false };
    } catch (error) {
      const message = error?.message;
      const unreachable = mentionsAny(message, ["fetch", "network"]);
      const refused =
        error?.status === 401 || error?.status === 503 || mentionsAny(message, ["401", "API key", "SERVICE_UNAVAILABLE"]);
      if (unreachable || refused) return { ...SERVICE_DOWN };
      return { scanned: false, status: "error", error: message };
    }
  }

  /** Text of one file from the scanned package. */
  async getFileContent(extensionId, filePath) {
    const path = filePath.split("/").map(encodeURIComponent).join("/");
    const response = await fetch(`${this.baseURL}/api/scan/file/${extensionId}/${path}`);
    if (!response.ok) {
      const problem = await response.json().catch(() => ({}));
      throw new Error(problem.detail || "Failed to fetch file content");
    }
    const result = await response.json();
    return result.content || "File content not available";
  }
}

export default new RealScanService();
