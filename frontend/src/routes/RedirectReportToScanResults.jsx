import { Navigate, useParams } from "react-router-dom";

// Redirect /reports/:id to /scan/results/:id. The old report page showed the
// score as its headline; the results page shows the verdict and assessments.
export default function RedirectReportToScanResults() {
  const { reportId } = useParams();
  return <Navigate to={`/scan/results/${encodeURIComponent(reportId || "")}`} replace />;
}
