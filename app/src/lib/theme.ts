/**
 * The site follows the device: dark where the device is set to dark, white
 * elsewhere. The "Dark mode" switch on the repositories page overrides that.
 * The choice is remembered in this browser only (nothing is sent to
 * ShipBrace) and applied to every page by public/theme.js before the page is
 * drawn. Keep the storage key the same in both files.
 */

export type Theme = "light" | "dark";

const KEY = "shipbrace-theme";

/** What the device is set to. */
function deviceTheme(): Theme {
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

/** The look this page has now: the remembered choice, or else the device's. */
export function currentTheme(): Theme {
  const chosen = document.documentElement.dataset.theme;
  return chosen === "dark" || chosen === "light" ? chosen : deviceTheme();
}

/**
 * Switches the look at once and remembers it. Choosing what the device is
 * already set to forgets the choice, so the page follows the device again.
 * Storage can be blocked: the look then lasts until the page is left.
 */
export function setTheme(theme: Theme): void {
  const follow = theme === deviceTheme();
  if (follow) delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = theme;
  try {
    if (follow) localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, theme);
  } catch {}
}
