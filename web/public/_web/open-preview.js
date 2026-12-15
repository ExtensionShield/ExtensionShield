async function openPreview() {
  const token = window.location.hash.slice(1);
  window.history.replaceState(null, "", window.location.pathname);
  const status = document.getElementById("preview-status");
  try {
    if (token) {
      const response = await fetch("/api/preview", {
        method: "POST",
        headers: { "X-Preview-Token": token },
        cache: "no-store",
        redirect: "error",
      });
      if (response.ok) {
        const { path } = await response.json();
        window.location.replace(path);
        return;
      }
    }
  } catch {
    // The link can be opened again from Drupal if the exchange fails.
  }
  status.textContent = "This preview could not be opened. Try opening it again from Drupal.";
}

void openPreview();
