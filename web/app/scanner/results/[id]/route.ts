import { moved, scanPath, type IdParams } from "@/lib/old-paths";

/** The old /scanner/results/<id> address. */
export async function GET(_: Request, { params }: IdParams) {
  return moved(scanPath("results", (await params).id), 301);
}
