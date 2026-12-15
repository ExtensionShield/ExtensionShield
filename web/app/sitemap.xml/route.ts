import { SECTIONS, sitemapIndex, xmlResponse, type SectionName } from "@/lib/sitemap";

export const dynamic = "force-dynamic";

export async function GET() {
  const names = Object.keys(SECTIONS) as SectionName[];
  const sections = await Promise.all(
    names.map(async (name) => {
      const entries = await SECTIONS[name]();
      return { name, lastmod: entries.map((e) => e.lastmod).filter(Boolean).sort().at(-1) };
    }),
  );
  return xmlResponse(sitemapIndex(sections));
}
