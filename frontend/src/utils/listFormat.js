/** Display formatters shared by the scanner and scan history lists. */

export const formatUserCount = (count) => {
  if (!count) return "—";
  const num = typeof count === "string" ? parseInt(count.replace(/,/g, ""), 10) : count;
  if (num >= 1000000) return `${(num / 1000000).toFixed(1)}M`;
  if (num >= 1000) return `${(num / 1000).toFixed(1)}K`;
  return num.toString();
};

export const formatTimeAgo = (timestamp) => {
  if (!timestamp) return "—";
  const now = new Date();
  const scanTime = new Date(timestamp);
  const diffMs = now - scanTime;
  const diffMins = Math.floor(diffMs / 60000);
  const diffHours = Math.floor(diffMs / 3600000);
  const diffDays = Math.floor(diffMs / 86400000);
  if (diffMins < 1) return "Just now";
  if (diffMins < 60) return `${diffMins}m ago`;
  if (diffHours < 24) return `${diffHours}h ago`;
  if (diffDays < 7) return `${diffDays}d ago`;
  return scanTime.toLocaleDateString();
};
