import { PageView, pageMetadata } from "@/components/pages/PageRoute";
import { Picture } from "@/components/pages/Picture";
import { SampleReport } from "@/components/scan/SampleReport";

const PATH = "/is-this-chrome-extension-safe";

export const generateMetadata = () => pageMetadata(PATH);

export default function IsThisChromeExtensionSafePage() {
  return (
    <PageView
      path={PATH}
      toc
      anchorAliases={{ "/scan": "scan" }}
      picture={
        <Picture title="What a scan tells you" text="Three checks and one verdict: Allowed, Needs review or Blocked. This example is made up.">
          <SampleReport />
        </Picture>
      }
    />
  );
}
