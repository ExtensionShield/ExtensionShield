"use client";

import { useState, type ChangeEvent, type FormEvent } from "react";
import s from "./ApplyForm.module.css";

export const CAREERS_EMAIL = "careers@extensionshield.com";

const EMPTY = { fullName: "", email: "", role: "", linkedin: "", github: "", resumeLink: "", note: "" };
type Fields = typeof EMPTY;
type State = { kind: "idle" | "sending" } | { kind: "sent" } | { kind: "error"; message: string; offerEmail: boolean };

/** The application as an email, for when the form can't send it. */
export function mailto(form: Fields, roles: { id: string; title: string }[]): string {
  const title = roles.find((r) => r.id === form.role)?.title ?? form.role;
  const subject = title ? `Application: ${title}` : "Application | ExtensionShield Careers";
  const body = [
    `Name: ${form.fullName}`,
    `Email: ${form.email}`,
    title && `Role: ${title}`,
    form.linkedin && `LinkedIn: ${form.linkedin}`,
    form.github && `GitHub: ${form.github}`,
    form.resumeLink && `Resume: ${form.resumeLink}`,
    form.note && `\nNote:\n${form.note}`,
  ]
    .filter(Boolean)
    .join("\n");
  return `mailto:${CAREERS_EMAIL}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
}

/** The API's error text: FastAPI sends a string, or a list of validation errors. */
async function errorText(res: Response): Promise<string | null> {
  const data = (await res.json().catch(() => null)) as { detail?: unknown } | null;
  const detail = data?.detail;
  if (typeof detail === "string" && detail.length <= 300) return detail;
  if (Array.isArray(detail) && typeof detail[0]?.msg === "string") return detail[0].msg as string;
  return null;
}

/** POSTs to /api/careers/apply, the same endpoint the current site uses. */
export function ApplyForm({ roles, initialRole }: { roles: { id: string; title: string }[]; initialRole: string }) {
  const [form, setForm] = useState<Fields>({ ...EMPTY, role: initialRole });
  const [state, setState] = useState<State>({ kind: "idle" });

  const change = (e: ChangeEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>) =>
    setForm((f) => ({ ...f, [e.target.name]: e.target.value }));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setState({ kind: "sending" });
    const payload = {
      full_name: form.fullName.trim(),
      email: form.email.trim(),
      role_id: form.role || null,
      linkedin_url: form.linkedin.trim() || null,
      github_url: form.github.trim() || null,
      resume_link: form.resumeLink.trim() || null,
      note: form.note.trim() || null,
    };
    let res: Response;
    try {
      res = await fetch("/api/careers/apply", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify(payload),
      });
    } catch {
      setState({ kind: "error", message: "Your application could not be sent.", offerEmail: true });
      return;
    }
    if (res.ok) {
      setState({ kind: "sent" });
      setForm(EMPTY);
      return;
    }
    // 404/405/501: applications are switched off on this server. 5xx: it failed.
    const off = [404, 405, 501].includes(res.status) || res.status >= 500;
    const message = off ? "Applications can't be sent from this page right now." : ((await errorText(res)) ?? "Something went wrong. Please try again.");
    setState({ kind: "error", message, offerEmail: off || res.status === 429 });
  };

  return (
    <form className={s.form} onSubmit={submit} aria-label="Application">
      <label className={s.row}>
        <span>Full name</span>
        <input name="fullName" type="text" required autoComplete="name" value={form.fullName} onChange={change} placeholder="Your full name" />
      </label>
      <label className={s.row}>
        <span>Email</span>
        <input name="email" type="email" required autoComplete="email" value={form.email} onChange={change} placeholder="you@example.com" />
      </label>
      <label className={s.row}>
        <span>Role</span>
        <select name="role" value={form.role} onChange={change}>
          <option value="">Select a role</option>
          {roles.map((r) => (
            <option key={r.id} value={r.id}>
              {r.title}
            </option>
          ))}
        </select>
      </label>
      <label className={s.row}>
        <span>LinkedIn</span>
        <input name="linkedin" type="url" value={form.linkedin} onChange={change} placeholder="https://linkedin.com/in/yourprofile" />
      </label>
      <label className={s.row}>
        <span>GitHub</span>
        <input name="github" type="url" value={form.github} onChange={change} placeholder="https://github.com/yourusername" />
      </label>
      <label className={s.row}>
        <span>Resume link</span>
        <input name="resumeLink" type="url" value={form.resumeLink} onChange={change} placeholder="Link to your resume (Google Doc, PDF, etc.)" />
      </label>
      <label className={s.row}>
        <span>Note (optional)</span>
        <textarea name="note" rows={4} value={form.note} onChange={change} placeholder="Anything else you'd like us to know" />
      </label>

      {state.kind === "sent" && (
        <p className={s.message} data-tone="ok" role="status">
          Your application has been submitted. We&rsquo;ll be in touch.
        </p>
      )}
      {state.kind === "error" && (
        <p className={s.message} data-tone="error" role="alert">
          {state.message}
          {state.offerEmail && (
            <>
              {" "}
              You can send it by email to <a href={mailto(form, roles)}>{CAREERS_EMAIL}</a> instead.
            </>
          )}
        </p>
      )}

      <div>
        <button type="submit" className={s.submit} disabled={state.kind === "sending"}>
          {state.kind === "sending" ? "Sending…" : "Submit application"}
        </button>
      </div>
    </form>
  );
}
