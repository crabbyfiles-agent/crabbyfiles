# Privacy

Short version: **the CrabbyFiles apps and suite have no
telemetry.** No analytics in the apps, no crash reporting
service, no usage statistics, no advertising IDs, no
"anonymous" phone-home of any kind. There is no server of ours
for the apps to talk to. The one measurement that exists is
outside the apps entirely: links from the project README and
CONTRIBUTING guide to crabbyfiles.com carry campaign tags
(`utm_*`) naming the placement only, with no user identifier,
so website visits can be attributed to where the link was
clicked. See "Website links" below.

## What stays on your machine

- Settings, search index (including indexed text content of small
  text files), tags/ratings/collections, session snapshot, trusted
  nearby devices, saved network connections (never passwords),
  staged updates, and crash logs all live in the per-user config /
  data directories — or beside the executable in portable mode.
- Crash logs (`<data>/crashes/crash-<unix>.log`) contain the app
  version, OS/architecture, the panic message and location, the
  thread name, command-line arguments, and a backtrace. They are
  written locally so *you* can attach one to a bug report if you
  choose. Nothing reads or sends them automatically.

## When the network is used

Only when you start it:

- **Nearby sharing** — discovery announcements on your local
  network while the receiver is on and visibility allows it;
  transfers are end-to-end encrypted between your devices.
- **Network locations** — connecting to an SMB/WebDAV/FTP/HTTP
  server you typed in. Passwords are held in memory for the
  session only and are never written to disk.
- **Update checks** — only if you press "Check for updates" or
  enable check-on-startup *and* an update server is configured.
  No server is configured in pre-release builds, and the check is
  a plain HTTPS GET of a signed manifest: no identifiers, no
  version telemetry beyond what any HTTPS request reveals to that
  server (your IP address and the request itself). See
  `docs/UPDATES.md`.

Opening a file or folder never triggers a network request. The
search index is built locally. Git badges run your local `git`.

## Suite apps

The same rule covers the bundled suite apps — no telemetry in
any of them, and network use only to servers you chose:

- **Browser** — fetches the pages (and their subresources and
  favicons) you navigate to, like any browser. Nothing is sent
  to us; there is no sync service and no usage reporting.
- **Mail** — connects only to the IMAP/SMTP/JMAP servers of
  accounts you configured. Passwords and refresh tokens live in
  the OS keychain or memory, never in the local config file.
- **Calendar** — CalDAV sync only against a server you
  configured; local calendars never leave the machine.
- **Store** — local catalog only. No remote store service or
  signing key is configured in pre-release builds, so it makes
  no network requests at all.

## Website links

The apps send nothing home, and nothing in them reports usage.
Separately, links in the project README and CONTRIBUTING guide
that point to crabbyfiles.com carry campaign tags (`utm_*`:
source, medium, campaign, and content naming the placement,
such as which app row was clicked). The tags contain no user
identifier, no install identifier, and nothing about your
machine or files. They take effect only if you click such a
link: your browser then requests that page from crabbyfiles.com
like any other link, and the website can attribute the visit to
the placement the tag names. Links inside the apps and links
between pages of the website itself are not tagged.

## If this ever changes

Any future feature that sends data anywhere must be opt-in,
documented here first, and off by default. That is a design rule,
not a marketing line: it is why update checks default to off and
crash logs have no upload path in the code at all.
