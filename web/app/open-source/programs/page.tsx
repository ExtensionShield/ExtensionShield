import { PageView, pageMetadata } from "@/components/pages/PageRoute";

const PATH = "/open-source/programs";

export const generateMetadata = () => pageMetadata(PATH);

export default function ProgramsPage() {
  return <PageView path={PATH} />;
}
