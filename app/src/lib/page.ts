import { useEffect, useRef, type ReactNode } from "react";

/**
 * What every page does for people who do not see it: its own name in the
 * browser tab, and, after moving here from another page of the site, focus on
 * its heading so a screen reader reads where they have arrived.
 *
 * The site is one document, so the browser itself announces nothing when the
 * page changes: without this a screen reader stays silent and the tab keeps
 * the home page's name.
 */

/** The home page keeps the full sentence search engines list it under (index.html). */
const HOME_TITLE = "ShipBrace, a safety check for apps built with AI";

/** True once the first page of this visit has been shown. That page is left alone: the browser announces it. */
let opened = false;

/**
 * @param title The page's name, or `null` for the home page.
 * @param ready False while the page shows only "Loading…": the heading is not there to focus yet.
 */
export function usePage(title: string | null, ready = true): void {
  useTitle(title);

  const arrived = useRef(false);
  useEffect(() => {
    if (!ready || arrived.current) return;
    arrived.current = true;
    if (!opened) {
      opened = true;
      return;
    }
    focusMain();
  }, [ready]);
}

/** The name in the browser tab only. For a line that is not a page yet ("Loading…"), so the tab never keeps the last page's name. */
export function useTitle(title: string | null): void {
  useEffect(() => {
    document.title = title ? `${title} · ShipBrace` : HOME_TITLE;
    // The page file names the home page as the address to list. The privacy notice and the terms
    // are listed under their own (public/sitemap.xml), so each page says where it is.
    document.querySelector('link[rel="canonical"]')?.setAttribute("href", `${window.location.origin}${window.location.pathname}`);
  }, [title]);
}

/**
 * Moves focus to where reading should start. Used by the skip link too.
 *
 * That is the heading when the page begins with it. When something comes
 * first (a report's "Not everything was read" warning sits above its
 * heading), it is the main area itself: a screen reader reads on from where
 * focus is, and starting at the heading would skip the warning.
 */
export function focusMain(): void {
  const main = document.getElementById("main");
  if (!main) return;
  const heading = main.querySelector("h1");
  let first = main.firstElementChild;
  while (first && first !== heading && heading && first.contains(heading) && first.firstElementChild) first = first.firstElementChild;
  const target = heading && first === heading ? heading : main;
  // Reachable by script only, never by the Tab key.
  target.tabIndex = -1;
  target.focus();
}

/** `usePage` for a page whose own component returns early (a loading line, an error) before it shows the page. */
export function Page({ title, children }: { title: string | null; children: ReactNode }): ReactNode {
  usePage(title);
  return children;
}
