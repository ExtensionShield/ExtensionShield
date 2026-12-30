import type { ReactNode } from "react";
import styles from "./PageLayout.module.css";

/** A drawn example with its caption, on a page to read. */
export function Picture({ title, text, children }: { title: string; text: string; children: ReactNode }) {
  return (
    <figure className={styles.picture}>
      {children}
      <figcaption>
        <strong>{title}</strong>
        {text}
      </figcaption>
    </figure>
  );
}
