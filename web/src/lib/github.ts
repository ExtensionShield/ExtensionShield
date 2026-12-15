import "server-only";

export const GITHUB_REPO = "ExtensionShield/ExtensionShield";

/** Maintainer accounts left off the public contributor leaderboard (as on the current site). */
const EXCLUDE = new Set(["stanfordy", "stanzin7"]);

export interface Contributor {
  login: string;
  profileUrl: string;
  contributions: number;
}

/**
 * Top human contributors from the public GitHub API, fetched on the server and
 * cached for an hour, so visitors never call GitHub and the anonymous rate limit
 * (60 requests an hour) is never reached. Returns null when GitHub is unavailable.
 */
export async function topContributors(limit = 10): Promise<Contributor[] | null> {
  try {
    const response = await fetch(`https://api.github.com/repos/${GITHUB_REPO}/contributors?per_page=100`, {
      headers: { accept: "application/vnd.github+json", "user-agent": "extensionshield-web" },
      next: { revalidate: 3600, tags: ["github-contributors"] },
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) return null;
    const raw: unknown = await response.json();
    if (!Array.isArray(raw)) return null;
    return raw
      .filter(
        (c): c is { login: string; type: string; html_url: string; contributions: number } =>
          !!c && typeof c.login === "string" && c.type === "User" && !/\[bot\]$/i.test(c.login) &&
          !EXCLUDE.has(c.login.toLowerCase()) && typeof c.html_url === "string" &&
          c.html_url.startsWith("https://github.com/") && Number.isInteger(c.contributions),
      )
      .slice(0, limit)
      .map((c) => ({ login: c.login, profileUrl: c.html_url, contributions: c.contributions }));
  } catch {
    return null;
  }
}

/**
 * The repository's star count for the header, from the public GitHub API on
 * the server, cached for an hour like the contributor list. Null when GitHub
 * is unavailable, and the header then shows the link without a count.
 */
export async function repoStars(): Promise<number | null> {
  try {
    const response = await fetch(`https://api.github.com/repos/${GITHUB_REPO}`, {
      headers: { accept: "application/vnd.github+json", "user-agent": "extensionshield-web" },
      next: { revalidate: 3600, tags: ["github-repo"] },
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) return null;
    const stars = ((await response.json()) as { stargazers_count?: unknown }).stargazers_count;
    return Number.isInteger(stars) && (stars as number) >= 0 ? (stars as number) : null;
  } catch {
    return null;
  }
}
