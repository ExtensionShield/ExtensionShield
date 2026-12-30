import { PageView, pageMetadata } from "@/components/pages/PageRoute";
import { PermissionPrompt } from "@/components/pages/PermissionPrompt";
import { Picture } from "@/components/pages/Picture";

const PATH = "/chrome-extension-permissions";

export const generateMetadata = () => pageMetadata(PATH);

export default function ChromeExtensionPermissionsPage() {
  return (
    <PageView
      path={PATH}
      picture={
        <Picture title="Read this before you confirm" text="Chrome shows this list after you click “Add to Chrome”. Ask why a tab manager would need every website. This example is made up.">
          <PermissionPrompt />
        </Picture>
      }
    />
  );
}
