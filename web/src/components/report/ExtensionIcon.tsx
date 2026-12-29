"use client";

import { useState } from "react";
import { Icon } from "./Icons";

/** The extension's store icon, or a neutral mark when the API has none. */
export function ExtensionIcon({ src, className }: { src: string; className?: string }) {
  const [failed, setFailed] = useState(false);
  if (failed) {
    return (
      <span className={className} data-placeholder aria-hidden="true">
        <Icon name="shield" size={28} />
      </span>
    );
  }
  // eslint-disable-next-line @next/next/no-img-element
  return <img ref={(el) => { if (el?.complete && el.naturalWidth === 0) setFailed(true); }} className={className} src={src} alt="" width={64} height={64} onError={() => setFailed(true)} />;
}
