import { moved, scanPath, type IdParams } from "@/lib/old-paths";

/** The old /scanner/progress/<id> address. */
export async function GET(_: Request, { params }: IdParams) {
  return moved(scanPath("progress", (await params).id), 301);
}
