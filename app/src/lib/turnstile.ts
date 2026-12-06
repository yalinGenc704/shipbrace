/**
 * Cloudflare Turnstile: the spam check on the waitlist form. Cloudflare's
 * script decides whether the visitor is a person, usually without asking
 * anything, and hands the page a one-time token that the server checks
 * (cloud/src/waitlist.ts). The script comes from Cloudflare, so the content
 * security policy allows https://challenges.cloudflare.com on the home page
 * only (public/_headers). It is loaded only when the form is shown.
 */

/** The site key is public by design. Any other address (a local preview) gets Cloudflare's test key, which always passes. */
export const TURNSTILE_SITE_KEY =
  typeof window !== "undefined" && window.location.hostname === "shipbrace.com"
    ? "0x4AAAAAAGNztp_mklQQp_5l"
    : "1x00000000000000000000AA";

const SCRIPT = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";

interface Turnstile {
  render(
    container: HTMLElement,
    options: {
      sitekey: string;
      action?: string;
      appearance?: "always" | "execute" | "interaction-only";
      theme?: "auto" | "light" | "dark";
      size?: "normal" | "flexible" | "compact";
      callback?: (token: string) => void;
      /** Cloudflare is about to show its tick box, and has taken it away again. */
      "before-interactive-callback"?: () => void;
      "after-interactive-callback"?: () => void;
      "expired-callback"?: () => void;
      "error-callback"?: () => void;
      /** The browser cannot run the check at all. */
      "unsupported-callback"?: () => void;
    },
  ): string;
  reset(widgetId: string): void;
  remove(widgetId: string): void;
}

declare global {
  interface Window {
    turnstile?: Turnstile;
  }
}

let loading: Promise<Turnstile> | null = null;

/** Loads Cloudflare's script once. Rejects when it is blocked (a content blocker, no network). */
export function loadTurnstile(): Promise<Turnstile> {
  if (window.turnstile) return Promise.resolve(window.turnstile);
  loading ??= new Promise<Turnstile>((resolve, reject) => {
    const script = document.createElement("script");
    script.src = SCRIPT;
    script.async = true;
    script.onload = () => (window.turnstile ? resolve(window.turnstile) : reject(new Error("Turnstile did not start")));
    script.onerror = () => {
      loading = null;
      script.remove();
      reject(new Error("Turnstile was blocked"));
    };
    document.head.appendChild(script);
  });
  return loading;
}
