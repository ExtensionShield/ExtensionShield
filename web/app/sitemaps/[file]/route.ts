import { SECTIONS, isSection, urlset, xmlResponse } from "@/lib/sitemap";

export const dynamic = "force-dynamic";

export async function GET(_request: Request, { params }: { params: Promise<{ file: string }> }) {
  const name = /^([a-z]+)\.xml$/.exec((await params).file)?.[1];
  if (!name || !isSection(name)) return new Response(null, { status: 404 });
  return xmlResponse(urlset(await SECTIONS[name]()));
}
