import { Leaderboard } from "@/components/community/Leaderboard";
import { PageView, pageMetadata } from "@/components/pages/PageRoute";

const PATH = "/community";

export const generateMetadata = () => pageMetadata(PATH);

export default function CommunityPage() {
  return (
    <PageView path={PATH}>
      <Leaderboard />
    </PageView>
  );
}
