import { permanentRedirect } from "next/navigation";

/** The current site's progress URL. Progress is shown on the report page itself. */
export default async function ScanProgressPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  permanentRedirect(`/scan/results/${encodeURIComponent(id)}`);
}
