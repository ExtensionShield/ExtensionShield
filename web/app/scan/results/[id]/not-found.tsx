import { PrivateReport } from "@/components/report/PrivateReport";
import { StatusPage } from "@/components/status/StatusPage";

/**
 * A report the API doesn't serve to anonymous visitors. It stays a 404; a
 * private report's signed-in owner still sees it (PrivateReport).
 */
export default function ReportNotFound() {
  return (
    <PrivateReport
      fallback={
        <StatusPage
          code={404}
          title="This report doesn’t exist"
          text="There is no public report at this address. If it’s a private report of a build you uploaded, sign in on Scan history first, then open it again."
        />
      }
    />
  );
}
