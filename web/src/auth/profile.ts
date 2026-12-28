import type { User } from "@supabase/supabase-js";

export interface Profile {
  name: string;
  email: string | null;
  /** The sign-in provider's picture, when it gave one over https. */
  picture: string | null;
  /** Shown in place of a picture. */
  initial: string;
}

const text = (v: unknown) => (typeof v === "string" && v.trim() ? v.trim() : null);

/** What the header shows about a signed-in user. Google fills in the name and picture; email sign-in has neither. */
export function profileOf(user: Pick<User, "email" | "user_metadata">): Profile {
  const meta = user.user_metadata ?? {};
  const email = text(user.email);
  const name = text(meta.full_name) ?? text(meta.name) ?? email ?? "Your account";
  const picture = [text(meta.avatar_url), text(meta.picture)].find((url) => url?.startsWith("https://")) ?? null;
  return { name, email, picture, initial: name.charAt(0).toUpperCase() };
}
