"use client";

import { useEffect, useState } from "react";
import styles from "./PageTop.module.css";

/** The page's sections beside the text on wide screens, with the one being read marked. */
export function SideToc({ sections }: { sections: { id: string; heading: string }[] }) {
  const [current, setCurrent] = useState("");

  useEffect(() => {
    const heads = sections.map((s) => document.getElementById(s.id)).filter((el) => el !== null);
    // The last section whose top has passed the upper third of the window.
    const update = () => setCurrent(heads.findLast((el) => el.getBoundingClientRect().top < window.innerHeight / 3)?.id ?? "");
    const observer = new IntersectionObserver(update, { rootMargin: "0px 0px -66% 0px" });
    heads.forEach((el) => observer.observe(el));
    return () => observer.disconnect();
  }, [sections]);

  return (
    <nav className={styles.side} aria-label="On this page">
      <p>On this page</p>
      <ol>
        {sections.map((s) => (
          <li key={s.id}>
            <a href={`#${s.id}`} aria-current={s.id === current ? "true" : undefined}>{s.heading}</a>
          </li>
        ))}
      </ol>
    </nav>
  );
}
