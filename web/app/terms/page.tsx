import { PageView, pageMetadata } from "@/components/pages/PageRoute";

const PATH = "/terms";

export const generateMetadata = () => pageMetadata(PATH);

export default function TermsPage() {
  return <PageView path={PATH} />;
}
