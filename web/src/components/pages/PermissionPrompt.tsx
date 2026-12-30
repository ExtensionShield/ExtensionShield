import { Face } from "@/components/home/Face";
import s from "./PermissionPrompt.module.css";

/**
 * What Chrome asks before it adds an extension, for a made-up one, in our own
 * style. A picture only: the caption and the list under it say the same.
 */
export function PermissionPrompt() {
  return (
    <div className={s.prompt} aria-hidden="true">
      <p className={s.top}>
        <Face name="Tab manager" className={s.icon} />
        <span>Add “Tab manager”?</span>
      </p>
      <p className={s.can}>It can:</p>
      <ul className={s.list}>
        <li data-broad>Read and change all your data on all websites</li>
        <li>Read your browsing history</li>
      </ul>
      <p className={s.buttons}>
        <span>Cancel</span>
        <span>Add extension</span>
      </p>
    </div>
  );
}
