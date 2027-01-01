import type { Metadata } from "next";
import { signedIn } from "@/auth/session";
import { ContributorSwitch } from "@/components/account/ContributorSwitch";
import a from "@/components/account/Account.module.css";
import { PageTop } from "@/components/PageTop";
import styles from "@/components/pages/PageLayout.module.css";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "Settings | ExtensionShield",
  description: "Account and community settings.",
  robots: { index: false, follow: false },
};

const SIGN_IN = "/auth/sign-in?next=%2Fsettings";

/** Account details and the community contributor opt-in. */
export default async function SettingsPage() {
  const session = await signedIn();
  if (!session) {
    return (
      <PageTop kicker="Settings" title="Your account.">
        <p className={styles.intro}>
          Sign in to manage your account and join the contributor program: appear on the community leaderboard and help review flagged findings.
        </p>
        <a className={a.button} href={SIGN_IN}>
          Sign in
        </a>
      </PageTop>
    );
  }
  return (
    <>
      <PageTop kicker="Settings" title="Your account." />
      <div className={`${styles.single} ${styles.body}`}>
        <div className={a.card}>
          <dl style={{ margin: 0 }}>
            <div className={a.row}>
              <dt>Signed in as</dt>
              <dd>{session.user.email ?? "your account"}</dd>
            </div>
            <div className={a.row}>
              <dt>Account status</dt>
              <dd>Active</dd>
            </div>
            <div className={a.row}>
              <dt>Plan</dt>
              <dd>Free (Beta)</dd>
            </div>
          </dl>
          <ContributorSwitch initial={session.user.user_metadata?.is_contributor === true} />
        </div>
        <form className={a.signOut} method="post" action="/auth/sign-out">
          <button type="submit">Sign out</button>
        </form>
      </div>
    </>
  );
}
