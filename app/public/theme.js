// Applies a remembered "Dark mode" choice before the page is drawn, so the
// page never flashes the other look first. With no choice remembered the page
// follows the device (src/styles.css). A file of its own, loaded from <head>,
// because the content security policy allows no inline script. The rest is
// in src/lib/theme.ts; keep the storage key the same in both.
(function () {
  try {
    var chosen = localStorage.getItem("shipbrace-theme");
    if (chosen === "dark" || chosen === "light") document.documentElement.dataset.theme = chosen;
  } catch {
    // Storage can be blocked. The page then follows the device.
  }
})();
