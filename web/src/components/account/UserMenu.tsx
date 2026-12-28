"use client";

import { useState } from "react";
import type { Profile } from "@/auth/profile";
import { useDisclosure } from "@/components/useDisclosure";
import s from "./UserMenu.module.css";

const LINKS = [
  { label: "Scan history", href: "/scan/history" },
  { label: "Settings", href: "/settings" },
];

function Avatar({ picture, initial }: Pick<Profile, "picture" | "initial">) {
  const [failed, setFailed] = useState(false);
  if (!picture || failed) return <span className={s.initial} aria-hidden="true">{initial}</span>;
  // The picture's host is not told which page it is shown on.
  // eslint-disable-next-line @next/next/no-img-element
  return <img src={picture} alt="" width={36} height={36} referrerPolicy="no-referrer" onError={() => setFailed(true)} />;
}

/** The signed-in user's round picture in the header, with their account links and Log out. */
export function UserMenu({ profile, pathname }: { profile: Profile; pathname: string }) {
  const { rootProps, buttonProps, panelProps } = useDisclosure<HTMLDivElement>();
  return (
    <div {...rootProps} className={s.root}>
      <button {...buttonProps} className={s.avatar} aria-label="Account menu">
        <Avatar picture={profile.picture} initial={profile.initial} />
      </button>
      <div {...panelProps} className={s.panel}>
        <p className={s.who}>
          <strong>{profile.name}</strong>
          {profile.email && profile.email !== profile.name && <span>{profile.email}</span>}
        </p>
        <ul>
          {LINKS.map((l) => (
            <li key={l.href}>
              <a className={s.item} href={l.href} aria-current={pathname === l.href ? "page" : undefined}>{l.label}</a>
            </li>
          ))}
        </ul>
        <form method="post" action="/auth/sign-out">
          <button type="submit" className={s.item}>Log out</button>
        </form>
      </div>
    </div>
  );
}
