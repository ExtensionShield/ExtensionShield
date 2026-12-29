import type { ReactNode } from "react";
import s from "./ScanFrame.module.css";

/** The corners of our Scan icon. They sit just outside the box they are in. */
export const ScanCorners = () => <span className={s.corners} aria-hidden="true"><i /><i /><i /><i /></span>;

/** A running scan, inside the scan corners. */
export function ScanFrame({ children }: { children: ReactNode }) {
  return (
    <div className={s.frame}>
      <ScanCorners />
      {children}
    </div>
  );
}
