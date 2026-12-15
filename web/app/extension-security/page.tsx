import { PageView, pageMetadata } from "@/components/pages/PageRoute";

const PATH = "/extension-security";

export const generateMetadata = () => pageMetadata(PATH);

export default function ExtensionSecurityPage() {
  return <PageView path={PATH} />;
}
