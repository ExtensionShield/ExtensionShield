import type { Metadata } from "next";
import { ApplyForm } from "@/components/careers/ApplyForm";
import { loadPage, PageBody, pageMetadata } from "@/components/pages/PageRoute";
import { PreviewBanner } from "@/components/preview/PreviewBanner";
import type { Block, Card } from "@/content/contract";
import { getContentSource } from "@/content/source";

const PATH = "/careers/apply";

// ?role= picks the role shown above the form.
export const dynamic = "force-dynamic";

export async function generateMetadata(): Promise<Metadata> {
  return { ...(await pageMetadata(PATH)), robots: { index: false, follow: true } };
}

/** Department, location and type, as the role's card on /careers lists them. */
async function roleChips(): Promise<Map<string, string[]>> {
  const careers = await getContentSource().getPage("/careers");
  const cards = (careers?.sections ?? []).flatMap((s) => s.blocks).flatMap((b): Card[] => (b.type === "cards" ? b.items : []));
  const chips = new Map<string, string[]>();
  for (const card of cards) {
    const role = card.href ? new URL(card.href, "https://extensionshield.com").searchParams.get("role") : null;
    if (role && card.chips?.length) chips.set(role, card.chips);
  }
  return chips;
}

/**
 * The application form. Each role's description is a section of the page in
 * Drupal, keyed by the role id that /careers links with (?role=...).
 */
export default async function CareersApplyPage({ searchParams }: { searchParams: Promise<{ role?: string | string[] }> }) {
  const [page, chips, { role: raw }] = await Promise.all([loadPage(PATH), roleChips(), searchParams]);
  const roles = page.sections.map((s) => ({ id: s.id, title: s.heading }));
  const role = typeof raw === "string" ? page.sections.find((s) => s.id === raw) : undefined;
  const sections = role
    ? [{ ...role, blocks: [...(chips.has(role.id) ? [{ type: "p", text: chips.get(role.id)!.join(" · ") } as Block] : []), ...role.blocks] }]
    : [];
  return (
    <>
      <PreviewBanner path={PATH} />
      <PageBody page={{ ...page, sections }}>
        <ApplyForm roles={roles} initialRole={role?.id ?? ""} />
      </PageBody>
    </>
  );
}
