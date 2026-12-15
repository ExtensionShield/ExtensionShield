import { revalidatePath, revalidateTag } from "next/cache";
import { collectionIndexPath, collectionPath } from "@/content/contract";
import { drupalTags } from "@/content/drupal";
import { verifyPublishEvent } from "@/content/publish-event";
import { getContentSource } from "@/content/source";

export async function POST(request: Request) {
  const secret = process.env.DRUPAL_PUBLISH_SECRET;
  if (process.env.CONTENT_SOURCE !== "drupal" || !secret || secret.length < 32) {
    return new Response(null, { status: 404 });
  }

  const event = await verifyPublishEvent(request, secret);
  if (event.status !== 200) return new Response(null, { status: event.status });

  // Each delivery reads the current default revision. Repeated and out-of-order
  // events can invalidate the same paths without restoring an older revision.
  const paths = event.collection === "homepage"
    ? ["/"]
    : event.collection === "page"
      ? [event.path]
      : [collectionPath(event.collection, event.slug), collectionIndexPath(event.collection)];
  const tags = event.collection === "homepage"
    ? [drupalTags.homepage]
    : event.collection === "page"
      ? [drupalTags.page(event.path), drupalTags.pages]
      : [drupalTags.article(event.collection, event.slug), drupalTags.collection(event.collection)];
  // Expire the cached reads now, then read the new revision into the cache.
  // If Drupal cannot answer, the 502 makes Drupal deliver the event again.
  for (const tag of tags) revalidateTag(tag, { expire: 0 });
  try {
    const source = getContentSource();
    if (event.collection === "homepage") {
      await source.getHomepage();
    } else if (event.collection === "page") {
      await source.getPage(event.path);
    } else {
      await source.getArticle(event.collection, event.slug);
    }
  } catch (error) {
    console.error("Drupal publish refresh failed", error);
    return new Response(null, { status: 502 });
  }
  for (const path of paths) revalidatePath(path);
  return new Response(null, { status: 204 });
}
