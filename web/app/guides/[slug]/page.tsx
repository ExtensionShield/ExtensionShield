import { ArticleView, articleMetadata, articleStaticParams } from "@/components/articles/ArticleRoute";

type Params = { slug: string };

export const dynamicParams = true;

// Only the fixture has a build-time slug list. Drupal needs an on-demand
// route, including a fresh lookup on each request to a previously missing slug.
export const generateStaticParams = process.env.CONTENT_SOURCE === "drupal"
  ? undefined
  : (): Promise<Params[]> => articleStaticParams("guide");

export async function generateMetadata({ params }: { params: Promise<Params> }) {
  return articleMetadata("guide", (await params).slug);
}

export default async function GuidePage({ params }: { params: Promise<Params> }) {
  return <ArticleView collection="guide" slug={(await params).slug} />;
}
