import { PageView, pageMetadata } from "@/components/pages/PageRoute";
import { CREDITS } from "@/content/credits";

const PATH = "/open-source";

export const generateMetadata = () => pageMetadata(PATH);

export default function OpenSourcePage() {
  return <PageView path={PATH} extraSections={[CREDITS]} />;
}
