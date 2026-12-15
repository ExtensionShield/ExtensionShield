import { PageView, pageMetadata } from "@/components/pages/PageRoute";

const PATH = "/gsoc/ideas";

export const generateMetadata = () => pageMetadata(PATH);

export default function GsocIdeasPage() {
  return <PageView path={PATH} />;
}
