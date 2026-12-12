import { getScanResultsUrl } from "../utils/constants";
import { buildFetchError, fetchJson } from "./requestHelpers";

const EMPTY_STATISTICS = Object.freeze({
  total_scans: 0,
  high_risk_extensions: 0,
  total_files_analyzed: 0,
  total_vulnerabilities: 0,
  avg_security_score: null,
  risk_distribution: { high: 0, medium: 0, low: 0 },
});
const NO_RISK = Object.freeze({ high: 0, medium: 0, low: 0 });

/** The server answers 501 with this detail when scan history is switched off. */
function historyIsOff(status, detail) {
  return (
    status === 501 &&
    detail !== null &&
    typeof detail === "object" &&
    detail.error === "not_implemented" &&
    detail.feature === "history"
  );
}

function listFrom(body, key) {
  if (Array.isArray(body)) return body;
  return Array.isArray(body?.[key]) ? body[key] : [];
}

/** Running count of high-risk scans, one point per scan. */
function highRiskSeries(scans) {
  let seen = 0;
  return scans.map((scan) => {
    if ((scan.risk_level || "").toLowerCase() === "high") seen += 1;
    return seen;
  });
}

/**
 * Reads stored scans from the API: statistics, history, recent scans and single
 * reports. Read failures return empty values so a page can still render.
 * Set VITE_API_URL to use an API on another origin.
 */
class DatabaseService {
  constructor() {
    this.baseURL = import.meta.env.VITE_API_URL || "";
    this.API_BASE_URL = `${this.baseURL}/api`;
    this.accessToken = null;
    this.historyUnavailable = false;
  }

  setAccessToken(token) {
    this.accessToken = token || null;
  }

  _authHeaders(token = this.accessToken) {
    return token ? { Authorization: `Bearer ${token}` } : {};
  }

  async getStatistics() {
    try {
      const { response, body } = await fetchJson(`${this.API_BASE_URL}/statistics`);
      if (!response.ok) throw buildFetchError(response, body, "Failed to fetch statistics");
      return body;
    } catch {
      return { ...EMPTY_STATISTICS, risk_distribution: { ...NO_RISK } };
    }
  }

  /**
   * The signed-in user's scans; [] when signed out, on error, or once history is
   * found to be off. Pass `accessToken` to use a token other than the stored one.
   */
  async getScanHistory(limit = 50, accessToken = undefined) {
    if (this.historyUnavailable) return [];
    try {
      const { response, body } = await fetchJson(`${this.API_BASE_URL}/history?limit=${limit}`, {
        headers: this._authHeaders(accessToken),
      });
      if (response.ok) return listFrom(body || {}, "history");
      if (response.status === 401) return [];
      if (historyIsOff(response.status, body?.detail)) {
        this.historyUnavailable = true;
        return [];
      }
      throw buildFetchError(response, body, "Failed to fetch scan history");
    } catch (error) {
      if (historyIsOff(error?.status, error?.detail)) this.historyUnavailable = true;
      return [];
    }
  }

  /** Latest public scans, optionally filtered by extension name or id on the server. */
  async getRecentScans(limit = 10, search = "") {
    const query = search && search.trim() ? `&search=${encodeURIComponent(search.trim())}` : "";
    try {
      const { response, body } = await fetchJson(`${this.API_BASE_URL}/recent?limit=${limit}${query}`);
      if (!response.ok) throw buildFetchError(response, body, "Failed to fetch recent scans");
      return listFrom(body, "recent");
    } catch {
      return [];
    }
  }

  /** The stored report as the API returns it, or null when there is none or it cannot be read. */
  async getScanResult(extensionId) {
    try {
      const url = getScanResultsUrl(extensionId);
      if (!url) return null;
      const { response, body } = await fetchJson(url, { headers: this._authHeaders() });
      if (response.ok) return body;
      if (response.status === 404) return null;
      throw buildFetchError(response, body, "Failed to fetch scan result");
    } catch {
      return null;
    }
  }

  /**
   * Totals for the dashboard tiles plus short series of the latest scans (oldest
   * first). History is read only when signed in, so signed-out visitors cause no 401s.
   */
  async getDashboardMetrics() {
    const stats = await this.getStatistics();
    const history = this.accessToken ? await this.getScanHistory(20, this.accessToken) : [];
    const source = this.historyUnavailable ? await this.getRecentScans(20) : history;
    const scans = source.slice(0, 7).reverse();
    const average = stats.avg_security_score ?? null;

    if (scans.length === 0) {
      return {
        totalScans: { value: 0, sparkline: [0] },
        highRisk: { value: 0, sparkline: [0] },
        totalFiles: { value: 0, sparkline: [0] },
        totalVulnerabilities: { value: 0, sparkline: [0] },
        avgSecurityScore: average,
        riskDistribution: { ...NO_RISK },
      };
    }

    return {
      totalScans: { value: stats.total_scans || 0, sparkline: scans.map((_, index) => index + 1) },
      highRisk: { value: stats.high_risk_extensions || 0, sparkline: highRiskSeries(scans) },
      totalFiles: { value: stats.total_files_analyzed || 0, sparkline: scans.map((scan) => scan.total_files || 0) },
      totalVulnerabilities: {
        value: stats.total_vulnerabilities || 0,
        sparkline: scans.map((scan) => scan.total_findings || 0),
      },
      avgSecurityScore: average,
      riskDistribution: stats.risk_distribution || { ...NO_RISK },
    };
  }
}

export default new DatabaseService();
