import { moved, scanPath, type IdParams } from "@/lib/old-paths";

/** The old per-version address; reports are per extension now. */
export async function GET(_: Request, { params }: IdParams) {
  return moved(scanPath("results", (await params).id), 301);
}
