import { getRecentScans, SHORT_LIST } from "@/scan/server";

/** Read for each request; the list behind it is the cached one the scan page uses. */
export const dynamic = "force-dynamic";

/** The latest public reports by name, for a report page that stays open. It adds no read of its own. */
export async function GET() {
  const rows = (await getRecentScans(SHORT_LIST)).map(({ id, name }) => ({ id, name }));
  return Response.json(rows, { headers: { "cache-control": "no-store" } });
}
