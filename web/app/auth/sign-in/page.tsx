import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { authErrorMessage, safeReturnPath } from "@/auth/config";
import { currentUser } from "@/auth/server";
import { SignInPanel } from "@/components/auth/SignInPanel";
import { WelcomePicture } from "@/components/auth/WelcomePicture";
import styles from "./page.module.css";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "Sign in | ExtensionShield",
  robots: { index: false, follow: false },
};

type Props = { searchParams: Promise<{ next?: string; authError?: string }> };

export default async function SignInPage({ searchParams }: Props) {
  const { next, authError } = await searchParams;
  const returnTo = safeReturnPath(next);
  if (await currentUser()) redirect(returnTo);
  return (
    <div className={styles.page}>
      <div className={styles.card}>
        <div className={styles.picture}><WelcomePicture /></div>
        <h1 className={styles.title}>Welcome to ExtensionShield</h1>
        <p className={styles.lead}>Stay secure and keep your scans in one place.</p>
        <SignInPanel next={returnTo} initialError={authErrorMessage(authError)} />
      </div>
    </div>
  );
}
