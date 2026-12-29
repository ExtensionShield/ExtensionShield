import { ArticleIndex, indexMetadata, type IndexCopy } from "@/components/articles/ArticleIndex";
import { Icon, type IconName } from "@/components/report/Icons";
import styles from "@/components/articles/ArticleIndex.module.css";

// The former Vite /research page (frontend/src/pages/research/ResearchPage.jsx, since removed), word for word.
const copy: IndexCopy = {
  title: "Extension Threat Research & Case Studies",
  description:
    "In-depth security research on Chrome extension threats, malware analysis, and case studies of deceptive extensions like Honey.",
  eyebrow: "Research Hub",
  heading: "Extension Security Research",
  intro: "In-depth analysis, case studies, and the method behind ExtensionShield's verdicts.",
  listHeading: "Published findings",
};

const MORE: { href: string; icon: IconName; title: string; text: string; link: string }[] = [
  {
    href: "/research/case-studies",
    icon: "scroll",
    title: "Case Studies",
    text: "Sourced write-ups of deceptive extensions, including the Honey affiliate controversy and fake ad blockers.",
    link: "Explore case studies",
  },
  {
    href: "/research/methodology",
    icon: "list",
    title: "How We Decide",
    text: "How findings from static analysis, permissions and the store listing are graded by evidence and turned into a verdict.",
    link: "Learn our approach",
  },
  {
    href: "/open-source",
    icon: "code",
    title: "Open Source",
    text: "ExtensionShield is open source. Contribute rules, report issues, or join our GSoC program.",
    link: "Get involved",
  },
];

export const metadata = indexMetadata("research", copy);

export default function ResearchIndexPage() {
  return (
    <ArticleIndex collection="research" copy={copy} firstFinding>
      <section className={styles.more} aria-label="More research">
        <ul className="a-cards">
          {MORE.map((m) => (
            <li key={m.href}>
              <a className="a-card a-card-link" href={m.href}>
                <span className={styles.moreHead}>
                  <Icon name={m.icon} size={20} />
                  <strong className="a-card-title">{m.title}</strong>
                </span>
                <span className="a-card-text">{m.text}</span>
                <span className="a-card-text">
                  {m.link} <span aria-hidden="true">→</span>
                </span>
              </a>
            </li>
          ))}
        </ul>
      </section>
    </ArticleIndex>
  );
}
