import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Page not found | ExtensionShield",
  robots: { index: false, follow: true },
};

export default function NotFound() {
  return (
    <div className="container narrow">
      <h1>Page not found</h1>
      <p>
        <a href="/guides">Browse all guides</a> or <a href="/scan">scan an extension</a>.
      </p>
    </div>
  );
}
