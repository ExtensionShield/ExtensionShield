import { PageBody, metadataFor } from "@/components/pages/PageRoute";
import { METHODOLOGY } from "@/content/methodology";

export const metadata = metadataFor(METHODOLOGY);

export default function MethodologyPage() {
  return <PageBody page={METHODOLOGY} />;
}
