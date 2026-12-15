import { PageView, pageMetadata } from "@/components/pages/PageRoute";

const PATH = "/is-this-chrome-extension-safe";

export const generateMetadata = () => pageMetadata(PATH);

export default function IsThisChromeExtensionSafePage() {
  return <PageView path={PATH} toc anchorAliases={{ "/scan": "scan" }} />;
}
