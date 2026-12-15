import { PageView, pageMetadata } from "@/components/pages/PageRoute";

const PATH = "/privacy-policy";

export const generateMetadata = () => pageMetadata(PATH);

export default function PrivacyPolicyPage() {
  return <PageView path={PATH} />;
}
