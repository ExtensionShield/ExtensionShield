import { Icon, type IconName } from "./report/Icons";
import styles from "./PageArt.module.css";

/** What comes before a page's subject, the subject itself, and what comes after it. */
export type Trio = [IconName, IconName, IconName];

/** Three icons on one line: the drawing of a menu, a page top or an article. Decorative. */
export function PageArt({ icons, className }: { icons: Trio; className?: string }) {
  return (
    <span className={className ? `${styles.art} ${className}` : styles.art} aria-hidden="true">
      {icons.map((name, i) => (
        <span key={i}><Icon name={name} /></span>
      ))}
    </span>
  );
}
