"use client";

import { useId, useRef, type ReactNode } from "react";
import { Icon } from "./Icons";

/**
 * A button that opens a modal <dialog>. The browser keeps focus inside the
 * open dialog and closes it on Escape; focus goes back to the button. The
 * content is server-rendered inside the closed dialog.
 */
export function Dialog({
  trigger,
  triggerClassName,
  title,
  label,
  description,
  className,
  children,
}: {
  trigger: ReactNode;
  triggerClassName?: string;
  /** The dialog's heading. */
  title: ReactNode;
  /** Its accessible name. */
  label: string;
  /** A longer description, read by screen readers. */
  description?: string;
  className?: string;
  children: ReactNode;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const descriptionId = useId();

  return (
    <>
      <button ref={button} type="button" className={triggerClassName} aria-haspopup="dialog" onClick={() => dialog.current?.showModal()}>
        {trigger}
      </button>
      <dialog
        ref={dialog}
        className={className}
        aria-label={label}
        aria-describedby={description ? descriptionId : undefined}
        onClose={() => button.current?.focus()}
        // A click on the backdrop lands on the dialog element itself.
        onClick={(event) => {
          if (event.target === dialog.current) dialog.current?.close();
        }}
      >
        <div data-dialog-body>
          <header data-dialog-head>
            {title}
            <button type="button" data-dialog-close aria-label="Close" onClick={() => dialog.current?.close()}>
              <Icon name="close" size={18} />
            </button>
          </header>
          {description && (
            <p id={descriptionId} hidden>
              {description}
            </p>
          )}
          {children}
        </div>
      </dialog>
    </>
  );
}
