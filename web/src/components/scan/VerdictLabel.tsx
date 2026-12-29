import type { RecentScan } from "@/scan/server";
import s from "./VerdictLabel.module.css";

const TONE = { ALLOW: "allow", NEEDS_REVIEW: "review", BLOCK: "block" } as const;

/** A verdict as a small label, in the same shape and colors as in our extension. */
export function VerdictLabel({ verdict, label }: { verdict: RecentScan["verdict"]; label: string }) {
  return <span className={s.label} data-tone={TONE[verdict]}>{label}</span>;
}
