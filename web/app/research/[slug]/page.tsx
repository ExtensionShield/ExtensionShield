import { ArticleView, articleMetadata, articleStaticParams } from "@/components/articles/ArticleRoute";

type Params = { slug: string };

export const dynamicParams = true;

// Only the fixture has a build-time slug list. Drupal needs an on-demand
// route, including a fresh lookup on each request to a previously missing slug.
export const generateStaticParams = process.env.CONTENT_SOURCE === "drupal"
  ? undefined
  : (): Promise<Params[]> => articleStaticParams("research");

export async function generateMetadata({ params }: { params: Promise<Params> }) {
  return articleMetadata("research", (await params).slug);
}

export default async function ResearchArticlePage({ params }: { params: Promise<Params> }) {
  return <ArticleView collection="research" slug={(await params).slug} />;
}
