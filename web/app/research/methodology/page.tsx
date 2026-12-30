import { PageBody, metadataFor } from "@/components/pages/PageRoute";
import { ScanPipeline } from "@/components/home/ScanPipeline";
import { METHODOLOGY } from "@/content/methodology";

export const metadata = metadataFor(METHODOLOGY);

export default function MethodologyPage() {
  return <PageBody page={METHODOLOGY} picture={<ScanPipeline showcase={null} />} />;
}
