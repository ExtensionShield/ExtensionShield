import { revalidatePath } from "next/cache";
import { collectionPath } from "@/content/contract";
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
  // events can invalidate the same path without restoring an older revision.
  try {
    await getContentSource().getGuide(event.slug);
  } catch (error) {
    console.error("Drupal publish refresh failed", error);
    return new Response(null, { status: 502 });
  }
  revalidatePath(collectionPath("guide", event.slug));
  return new Response(null, { status: 204 });
}
