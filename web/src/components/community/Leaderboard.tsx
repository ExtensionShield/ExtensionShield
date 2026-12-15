import { GITHUB_REPO, topContributors } from "@/lib/github";
import styles from "./Leaderboard.module.css";

/** Code contributors, live from the public repository (cached server-side for an hour). */
export async function Leaderboard() {
  const contributors = await topContributors();
  const repoUrl = `https://github.com/${GITHUB_REPO}`;
  return (
    <section id="contributors" className={styles.board} aria-labelledby="contributors-title">
      <div className={styles.head}>
        <h2 id="contributors-title">Code contributors</h2>
        <p>Ranked by commits to the public repository. Updated hourly.</p>
      </div>
      {contributors && contributors.length > 0 ? (
        <ol className={styles.list}>
          {contributors.map((c, i) => (
            <li key={c.login}>
              <span className={styles.rank} aria-hidden="true">{i + 1}</span>
              <span className={styles.initial} aria-hidden="true">{c.login.charAt(0).toUpperCase()}</span>
              <a href={c.profileUrl} target="_blank" rel="noopener noreferrer" className={styles.login}>
                {c.login}
                <span className="visually-hidden"> on GitHub (opens in a new tab)</span>
              </a>
              <span className={styles.count}>
                {c.contributions} {c.contributions === 1 ? "commit" : "commits"}
              </span>
            </li>
          ))}
        </ol>
      ) : (
        <p className={styles.empty}>
          The contributor list is unavailable right now.{" "}
          <a href={`${repoUrl}/graphs/contributors`} target="_blank" rel="noopener noreferrer">
            See contributors on GitHub
          </a>
          .
        </p>
      )}
      <p className={styles.cta}>
        <a className="button" href={`${repoUrl}/issues`} target="_blank" rel="noopener noreferrer">
          Find an issue to work on <span aria-hidden="true">↗</span>
        </a>
      </p>
    </section>
  );
}
