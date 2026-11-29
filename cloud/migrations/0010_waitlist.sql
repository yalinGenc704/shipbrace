-- People who asked to be told when ShipBrace opens. One row holds an email
-- address and the day it was given (the day only, never the time, so a row
-- cannot be matched to a request in a log): no name, no network address,
-- nothing about who they are. Nothing reads this table through the website;
-- the owner reads it with wrangler when it is time to write. Rows are
-- deleted within 12 months (the nightly clean-up, KEEP_WAITLIST_DAYS in
-- src/waitlist.ts), or sooner when someone asks.
CREATE TABLE waitlist (
  email      TEXT PRIMARY KEY,
  added_on   TEXT NOT NULL DEFAULT (date('now'))
);
CREATE INDEX waitlist_day_idx ON waitlist (added_on);
