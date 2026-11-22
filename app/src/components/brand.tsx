/**
 * The load line: the circle with a line through it painted on a ship's hull to
 * show how deep it may safely sit. It is ShipBrace's mark because it is a
 * safety check made before leaving port, not a promise about the voyage.
 */
export function LoadLine({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" fill="none" stroke="currentColor" strokeWidth="2.6" strokeLinecap="round" className={className} aria-hidden>
      <circle cx="16" cy="16" r="8.5" />
      <path d="M3 16h26" />
    </svg>
  );
}

/** The mark and the name together. A link home when `href` is given. */
export function Brand({ href }: { href?: string }) {
  const inner = (
    <>
      <LoadLine />
      ShipBrace
    </>
  );
  return href ? (
    <a className="brand" href={href} aria-label="ShipBrace, home">
      {inner}
    </a>
  ) : (
    <span className="brand">{inner}</span>
  );
}
