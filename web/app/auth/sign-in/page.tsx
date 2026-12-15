import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { authErrorMessage, safeReturnPath } from "@/auth/config";
import { currentUser } from "@/auth/server";
import { SignInPanel } from "@/components/auth/SignInPanel";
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
        <h1 className={styles.title}>Sign in to ExtensionShield</h1>
        <p className={styles.lead}>Keep your scan history, upload a CRX or ZIP, and take part in the community.</p>
        <SignInPanel next={returnTo} initialError={authErrorMessage(authError)} />
      </div>
    </div>
  );
}
