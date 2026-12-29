import type { Showcase } from "@/scan/server";

/** "Picture-in-Picture Extension (by Google)" reads "Picture-in-Picture", then "by Google". */
export function showcaseName(name: string): { title: string; maker: string | null } {
  const [, title, maker] = name.match(/^(.+?)(?: Extension)?(?: \((by [^)]+)\))?$/) ?? [];
  return { title: title ?? name, maker: maker ?? null };
}

const date = new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", year: "numeric", timeZone: "UTC" });

export const showcaseNote = ({ scannedAt }: Showcase) => (scannedAt ? `Real result, ${date.format(new Date(scannedAt))}.` : "Real result.");
