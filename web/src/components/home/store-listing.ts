/**
 * The ExtensionShield extension's own Chrome Web Store listing, copied by hand
 * on the date in `checked`. The page prints that date, so the figures never
 * read as live. Reviews are quoted word for word from the listing's English
 * reviews, five stars each, shortened only at a sentence end; reviewers are
 * named as the listing names them, with the family name cut to an initial.
 */
export const EXTENSION_LISTING = {
  url: "https://chromewebstore.google.com/detail/extension-shield/lgfembekgpcfapeemgalpeefnlikpobd",
  reviewsUrl: "https://chromewebstore.google.com/detail/extension-shield/lgfembekgpcfapeemgalpeefnlikpobd/reviews",
  rating: 4.3,
  ratings: 11,
  checked: "2026-12-15",
  reviews: [
    {
      name: "Rojan D.",
      date: "2026-04-09",
      stars: 5,
      text: "Really liking this so far. I use a bunch of free extensions and didn’t realize how many were kinda sketchy. I ended up deleting almost half of them.",
    },
    {
      name: "Shravan D.",
      date: "2026-03-04",
      stars: 5,
      text: "This extension is a must if you are someone like me who installs a lot of extensions mindlessly and risk their personal data.",
    },
    { name: "Fitim P.", date: "2026-03-04", stars: 5, text: "find it very useful, thanks!" },
  ],
} as const;
