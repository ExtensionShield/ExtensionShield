/** The made-up extensions' own icons, as they look in a browser. Never a real extension's mark. */
export const FILL: Record<string, string> = {
  "PDF tool": "#e5484d",
  "Tab manager": "#0091ff",
  "New tab page": "#5b5bd6",
  "Coupon finder": "#ffb224",
  Dictionary: "#12a594",
  "Password vault": "#8e4ec6",
  "Grammar helper": "#30a46c",
  Translator: "#3e63dd",
};

function mark(name: string) {
  switch (name) {
    case "PDF tool":
      return <><path d="M13 9h10l5 5v17H13z" fill="#fff" /><path d="M17 19h7m-7 5h7" stroke="#e5484d" strokeWidth="2.4" strokeLinecap="round" /></>;
    case "Tab manager":
      return <><rect x="9" y="15" width="17" height="15" rx="3" fill="#fff" opacity=".6" /><rect x="14" y="10" width="17" height="15" rx="3" fill="#fff" /></>;
    case "New tab page":
      return <><rect x="9" y="11" width="22" height="18" rx="3" fill="#fff" /><path d="M9 16h22" stroke="#5b5bd6" strokeWidth="2.4" /></>;
    case "Coupon finder":
      return <><circle cx="15" cy="15" r="3.6" fill="#3d2500" /><circle cx="25" cy="25" r="3.6" fill="#3d2500" /><path d="M27 12 13 28" stroke="#3d2500" strokeWidth="3" strokeLinecap="round" /></>;
    case "Dictionary":
      return <path d="m12 28 8-18 8 18M15 22h10" fill="none" stroke="#fff" strokeWidth="3.2" strokeLinecap="round" strokeLinejoin="round" />;
    default:
      return <text x="20" y="27" textAnchor="middle" fontWeight="700" fontSize="19" fill="#fff">{name[0]}</text>;
  }
}

export function AppIcon({ name, className }: { name: string; className?: string }) {
  return (
    <svg className={className} viewBox="0 0 40 40" width="40" height="40" aria-hidden="true">
      <rect width="40" height="40" rx="10" fill={FILL[name] ?? "#5d6964"} />
      {mark(name)}
    </svg>
  );
}
