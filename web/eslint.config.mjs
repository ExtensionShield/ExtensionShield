import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const config = [
  ...nextVitals,
  ...nextTs,
  { ignores: [".next/**", "node_modules/**", "next-env.d.ts"] },
  {
    // During the migration most public paths ("/", "/guides", "/scan", ...)
    // are served by the existing Vite site, not this app. Plain <a> links do a
    // full navigation, which works across both origins; next/link would try
    // client-side routing or prefetch inside Next.js and hit a 404.
    rules: { "@next/next/no-html-link-for-pages": "off" },
  },
];

export default config;
