import type { HomepageContent } from "@/content/contract";
import { EXTENSION_LISTING as L } from "@/lib/site";
import { SectionHead } from "./SectionHead";
import x from "./Section.module.css";
import s from "./Reviews.module.css";

const month = (iso: string) =>
  new Intl.DateTimeFormat("en-US", { month: "short", year: "numeric", timeZone: "UTC" }).format(new Date(`${iso}T00:00:00Z`));

/** Five stars, filled to the rating. */
function Stars({ value }: { value: number }) {
  return (
    <span className={s.stars} aria-hidden="true">
      <span className={s.starsOff}>★★★★★</span>
      <span className={s.starsOn} style={{ inlineSize: `${(value / 5) * 100}%` }}>★★★★★</span>
    </span>
  );
}

/** What people wrote about our extension on the Chrome Web Store, its rating, and the way to add it. */
export function Reviews({ intro, rating, ratings, reviews }: { intro: HomepageContent["reviewsIntro"] } & Pick<HomepageContent, "rating" | "ratings" | "reviews">) {
  return (
    <section id="reviews" className={s.band} aria-labelledby="reviews-heading">
      <div className={s.inner}>
        <header className={s.intro}>
          <SectionHead id="reviews-heading" intro={intro} />
          <a className={s.rating} href={L.reviewsUrl} rel="noopener noreferrer">
            <strong>{rating.toFixed(1)}</strong>
            <Stars value={rating} />
            <span>out of 5 from {ratings} ratings on the Chrome Web Store</span>
          </a>
        </header>

        <div className={s.stage}>
          {reviews.map((r) => (
            <figure key={r.name} className={s.review}>
              <Stars value={r.stars} />
              <span className={x.srOnly}>{r.stars} out of 5 stars.</span>
              <blockquote><p>{r.text}</p></blockquote>
              <figcaption>
                <strong>{r.name}</strong>
                <span>Chrome Web Store review, {month(r.date)}</span>
              </figcaption>
            </figure>
          ))}
        </div>

        <div className={s.actions}>
          <a className={`button ${s.add}`} href={L.url} rel="noopener noreferrer">Add to Chrome, free <span aria-hidden="true">↗</span></a>
          <a className={s.scan} href="/scan">Scan an extension <span className={s.first}>first </span><span aria-hidden="true">→</span></a>
        </div>
      </div>
    </section>
  );
}
