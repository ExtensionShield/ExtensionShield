import { EXTENSION_LISTING as L } from "./store-listing";
import { ExtensionPopup } from "./ExtensionPopup";
import x from "./Section.module.css";
import s from "./ExtensionBand.module.css";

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

/**
 * The ExtensionShield extension: an illustration of its popup between what
 * people wrote about it on the Chrome Web Store, then the store link with the
 * listing's rating, and the date the reviews were read.
 */
export function ExtensionBand() {
  return (
    <section id="chrome-extension" className={s.band} aria-labelledby="extension-heading">
      <div className={s.inner}>
        <header className={s.intro}>
          <h2 id="extension-heading" className={x.kicker}>Chrome extension</h2>
        </header>

        <div className={s.stage}>
          {L.reviews.map((r, i) => (
            <figure key={r.name} className={s.review} data-slot={i}>
              <Stars value={r.stars} />
              <span className={x.srOnly}>{r.stars} out of 5 stars.</span>
              <blockquote><p>{r.text}</p></blockquote>
              <figcaption>
                <strong>{r.name}</strong>
                <span>Chrome Web Store review, {month(r.date)}</span>
              </figcaption>
            </figure>
          ))}
          <div className={s.art}>
            <ExtensionPopup />
            <p className={x.srOnly}>
              Illustration: the extension lists four made-up installed extensions with their verdicts, and the one that was blocked is
              switched off.
            </p>
          </div>
        </div>

        <div className={s.actions}>
          <a className="button" href={L.url} rel="noopener noreferrer">Add to Chrome, free <span aria-hidden="true">↗</span></a>
          <a className={s.rating} href={L.reviewsUrl} rel="noopener noreferrer">
            <Stars value={L.rating} />
            <span><strong>{L.rating.toFixed(1)}</strong> out of 5 from {L.ratings} ratings</span>
          </a>
        </div>

        <p className={s.source}>
          Reviews and rating from the <a href={L.reviewsUrl} rel="noopener noreferrer">Chrome Web Store listing</a>, as of {month(L.checked)}. Longer reviews end at a full sentence. Extensions in the illustration are made up.
        </p>
      </div>
    </section>
  );
}
