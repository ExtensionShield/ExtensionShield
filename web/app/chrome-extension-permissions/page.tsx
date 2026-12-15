import { PageView, pageMetadata } from "@/components/pages/PageRoute";

const PATH = "/chrome-extension-permissions";

export const generateMetadata = () => pageMetadata(PATH);

export default function ChromeExtensionPermissionsPage() {
  return <PageView path={PATH} />;
}
