import { PageView, pageMetadata } from "@/components/pages/PageRoute";

const PATH = "/challenge";

export const generateMetadata = () => pageMetadata(PATH);

/** The challenge hub: one card per edition, each linking to its brief. */
export default function ChallengePage() {
  return <PageView path={PATH} />;
}
