/**
 * @file
 * Adds a show/hide button to password fields on the sign-in screens.
 * The form still works without it.
 */
(function (Drupal, once) {
  const eye = '<svg class="studio-eye-on" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/></svg>'
    + '<svg class="studio-eye-off" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M3 3l18 18"/><path d="M10.6 5.1A10.6 10.6 0 0 1 12 5c6.5 0 10 7 10 7a17.6 17.6 0 0 1-3.2 4.1M6.6 6.6A17.4 17.4 0 0 0 2 12s3.5 7 10 7a9.7 9.7 0 0 0 5.4-1.6"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/></svg>';

  Drupal.behaviors.studioPasswordToggle = {
    attach(context) {
      once('studio-reveal', '.studio-form input[type="password"]', context).forEach((input) => {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'studio-reveal';
        button.setAttribute('aria-pressed', 'false');
        button.setAttribute('aria-label', Drupal.t('Show password'));
        button.setAttribute('aria-controls', input.id);
        button.innerHTML = eye;
        button.addEventListener('click', () => {
          const show = input.type === 'password';
          input.type = show ? 'text' : 'password';
          button.setAttribute('aria-pressed', String(show));
          button.setAttribute('aria-label', show ? Drupal.t('Hide password') : Drupal.t('Show password'));
        });
        input.insertAdjacentElement('afterend', button);
        // Hide the password again before the form is sent, so the browser
        // never stores it as plain text.
        if (input.form) {
          input.form.addEventListener('submit', () => { input.type = 'password'; });
        }
      });
    },
  };
})(Drupal, once);
