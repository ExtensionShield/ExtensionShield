/** Line icons for the site, drawn on a 24px grid with the current text colour. */
const PATHS = {
  shield: "M12 3 4.5 6v5.5c0 4.6 3.1 8.4 7.5 9.5 4.4-1.1 7.5-4.9 7.5-9.5V6L12 3Z",
  shieldCheck: "M12 3 4.5 6v5.5c0 4.6 3.1 8.4 7.5 9.5 4.4-1.1 7.5-4.9 7.5-9.5V6L12 3Zm-3.2 9 2.2 2.2 4.2-4.4",
  lock: "M6.5 10.5h11v9h-11zM8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5",
  landmark: "M3.5 20h17M5.5 17V10m4.3 7V10m4.4 7V10m4.3 7V10M3.5 8 12 3.5 20.5 8Z",
  file: "M7 3.5h7l4.5 4.5v12.5H7zM14 3.5V8h4.5M10 13l-1.5 1.5L10 16m4-3 1.5 1.5L14 16",
  code: "m8.5 7.5-5 4.5 5 4.5m7-9 5 4.5-5 4.5",
  people: "M9 11.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7Zm-6 8c.5-3.2 2.9-5.5 6-5.5s5.5 2.3 6 5.5m.5-15a3.5 3.5 0 0 1 0 6.8m2.5 3.2c1.6.7 2.7 2.4 3 5.5",
  network: "M12 4.5v5m0 0-6 5m6-5 6 5M10 2.5h4v4h-4zM4 14.5h4v4H4zm12 0h4v4h-4z",
  scroll: "M7 4.5h10.5v13a2 2 0 0 1-2 2H6.5a2 2 0 0 1-2-2v-1.5H14v1.5a2 2 0 0 0 2 2M9.5 8.5h5m-5 3.5h5",
  sliders: "M4 7h9m4 0h3M4 17h3m4 0h9M13 4.5v5M7 14.5v5",
  store: "M4 9.5 5.5 4.5h13L20 9.5M4 9.5h16M4 9.5v10h16v-10M9.5 19.5v-5h5v5",
  chart: "M4.5 19.5h15M7.5 16v-5m4.5 5V7m4.5 9v-3",
  checkCircle: "M12 20.5a8.5 8.5 0 1 0 0-17 8.5 8.5 0 0 0 0 17Zm-3.5-8.5 2.4 2.4 4.6-4.8",
  alert: "M12 4 2.8 19.5h18.4L12 4Zm0 6v4.5m0 2.5v.01",
  help: "M12 20.5a8.5 8.5 0 1 0 0-17 8.5 8.5 0 0 0 0 17Zm-2.5-11a2.6 2.6 0 0 1 5 .8c0 1.7-2.5 2.2-2.5 3.7m0 2.5v.01",
  check: "m5 12.5 4.5 4.5L19 7.5",
  chevronDown: "m6 9 6 6 6-6",
  chevronRight: "m9 6 6 6-6 6",
  info: "M12 20.5a8.5 8.5 0 1 0 0-17 8.5 8.5 0 0 0 0 17Zm0-9.5v5m0-7.5v.01",
  list: "M9.5 6.5h10m-10 5.5h10m-10 5.5h10M4.5 6.5l1 1 2-2m-3 6.5 1 1 2-2m-3 6.5 1 1 2-2",
  external: "M13.5 4.5h6v6m0-6-8 8m5 2v5h-12v-12h5",
  download: "M12 4.5v10m0 0-4-4m4 4 4-4M5 19.5h14",
  close: "m6 6 12 12M18 6 6 18",
  copy: "M8.5 8.5h11v11h-11zM15.5 8.5v-4h-11v11h4",
  search: "M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13Zm4.7-1.8 4.8 4.8",
  book: "M12 6.5C10 5 7.3 4.5 4 4.5v13c3.3 0 6 .5 8 2 2-1.5 4.7-2 8-2v-13c-3.3 0-6 .5-8 2Zm0 0v13",
  thumbUp: "M7.5 10.5v9h-3v-9zm0 0 3.5-6.5c1.4 0 2.3 1.2 2 2.5l-.7 3h5.2a2 2 0 0 1 2 2.4l-1.3 6a2 2 0 0 1-2 1.6H7.5",
  thumbDown: "M16.5 13.5v-9h3v9zm0 0-3.5 6.5c-1.4 0-2.3-1.2-2-2.5l.7-3H6.5a2 2 0 0 1-2-2.4l1.3-6a2 2 0 0 1 2-1.6h8.7",
  key: "M8 16.5a4.5 4.5 0 1 0 0-9 4.5 4.5 0 0 0 0 9Zm4.5-4.5h8v3.5m-3.5-3.5v2.5",
  letter: "M6.5 3.5h12v17h-12a2 2 0 0 1-2-2v-13a2 2 0 0 1 2-2Zm2.7 12 2.8-7.5 2.8 7.5m-4.6-2.5h3.6",
  folder: "M3.5 18.5v-13h6l2 2.5h9v10.5zM8 13h8",
  branch: "M7 8.5v7M7 8.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Zm0 12a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Zm10-10a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Zm0 0c0 3.5-3.5 4-10 5",
  calendar: "M4 5.5h16v14.5H4zM4 10h16M8.5 3.5v4m7-4v4",
  bulb: "M9.5 17.5h5m-4 3h3m-4-3c0-2.5-3-3.5-3-7.5a5.5 5.5 0 0 1 11 0c0 4-3 5-3 7.5",
  flag: "M5.5 20.5v-17m0 1h13L15.5 9l3 4.5h-13",
  scan: "M4 8.5V6.5A2.5 2.5 0 0 1 6.5 4h2M15.5 4h2A2.5 2.5 0 0 1 20 6.5v2M20 15.5v2a2.5 2.5 0 0 1-2.5 2.5h-2M8.5 20h-2A2.5 2.5 0 0 1 4 17.5v-2M7.5 12h9",
  puzzle: "M4 8h4.2a2.3 2.3 0 1 1 4.6 0H17v4.2a2.3 2.3 0 1 1 0 4.6V21H4Z",
  scale: "M12 4v16M8 20h8M5 7.5h14M5 7.5 2.5 14h5ZM19 7.5 16.5 14h5ZM2.5 14a2.5 2.5 0 0 0 5 0m9 0a2.5 2.5 0 0 0 5 0",
  briefcase: "M3.5 7.5h17v12h-17zM8.5 7.5v-3.5h7v3.5M3.5 12.5h17",
} as const;

export type IconName = keyof typeof PATHS;

/** Each layer's icon, in the report and on the homepage. */
export const LAYER_ICON: Record<"security" | "privacy" | "governance", IconName> = { security: "shield", privacy: "lock", governance: "landmark" };

export function Icon({ name, size = 16, className }: { name: IconName; size?: number; className?: string }) {
  return (
    <svg
      className={className}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.8}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <path d={PATHS[name]} />
    </svg>
  );
}
