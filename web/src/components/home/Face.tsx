import { FILL } from "./AppIcon";

/** A made-up extension with a face: awake while it is loose, asleep while it is paused. */
export function Face({ name, look = 0, asleep, className }: { name: string; /** -1 looks left, 1 looks right. */ look?: number; asleep?: boolean; className?: string }) {
  return (
    <svg aria-hidden="true" className={className} viewBox="0 0 40 40">
      <rect width="40" height="40" rx="10" fill={asleep ? "#8b9691" : FILL[name]} />
      {asleep ? (
        <path d="M9.5 17.5q4 3.6 8 0m5 0q4 3.6 8 0M17 27h6" fill="none" stroke="#fff" strokeWidth="2.2" strokeLinecap="round" />
      ) : (
        <>
          <circle cx="13.5" cy="17" r="5" fill="#fff" /><circle cx="26.5" cy="17" r="5" fill="#fff" />
          <circle cx={13.5 + look * 1.8} cy="17.6" r="2.5" fill="#17201c" /><circle cx={26.5 + look * 1.8} cy="17.6" r="2.5" fill="#17201c" />
          <path d="M15.5 27q4.5 3.6 9 0" fill="none" stroke="#fff" strokeWidth="2.2" strokeLinecap="round" />
        </>
      )}
    </svg>
  );
}
