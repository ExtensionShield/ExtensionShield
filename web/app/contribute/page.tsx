import { PageView, pageMetadata } from "@/components/pages/PageRoute";

const PATH = "/contribute";

export const generateMetadata = () => pageMetadata(PATH);

export default function ContributePage() {
  return <PageView path={PATH} />;
}
