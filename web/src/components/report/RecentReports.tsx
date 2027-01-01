import { getRecentScans, SHORT_LIST } from "@/scan/server";
import { RecentList } from "./RecentList";
import s from "./ReportAside.module.css";

/** The latest public reports, from the list the scan page keeps, so a report adds no read of its own. */
export async function RecentReports({ id }: { id: string }) {
  const rows = (await getRecentScans(SHORT_LIST)).map(({ id, name }) => ({ id, name }));
  if (!rows.some((x) => x.id !== id)) return null;
  return (
    <section className={s.card} aria-labelledby="aside-recent">
      <h2 id="aside-recent">Recently scanned</h2>
      <RecentList id={id} rows={rows} />
      <p className={s.links}><a href="/scan">Scan another extension</a></p>
    </section>
  );
}
