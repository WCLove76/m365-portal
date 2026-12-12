# Changelog

The version shows next to "M365 Portal" in the header and at `/healthz`.

## 0.43.0
- Email domains: DKIM setup from the portal. **Get DNS records** creates the signing keys in Exchange (signing stays
  off) and shows the two CNAME records (host and target, with Copy buttons, and whether each is in DNS yet). Then
  **Turn on DKIM signing**. New Exchange action `prepareDkim` (untested live).
- Email domains: **Add to URIports** (admin) adds the domain to your URIports account, and the page shows the DMARC
  TXT record to publish with your URIports address added to rua= (current policy kept). Address found from existing
  records, or set `URIPORTS_RUA`.
- Copy buttons now copy their own text everywhere (they silently did nothing on the compromised-account password and
  Message-ID).

## 0.42.1
- Mail protocols: bulk turn off / on no longer times out ("524" from Cloudflare). All ticked mailboxes are changed in
  one Exchange session, in the background, with a progress banner and a per-mailbox result (failures listed). You can
  leave the page while it runs. Each mailbox is still audited.
- Distribution list member adds (Groups page) also use one Exchange session for all picked users.

## 0.42.0
- **Mail protocols** (Security → Mail protocols): POP, IMAP, SMTP AUTH (per mailbox and the organization default),
  ActiveSync, EWS and Outlook/web for every mailbox, with filters and bulk turn off / on (SMTP AUTH can also go back
  to "follow org"). Technicians can't change protected accounts; every change is audited. Re-checked weekly by
  Scheduled checks. New Exchange actions `mailProtocols` / `setMailProtocols` (untested live).

## 0.41.2
- New baseline check: **Users can't register agent identity blueprints** (Microsoft Entra Agent ID; on for all users
  by default since Nov 4, 2026). Read from Microsoft's beta API; shows "not reported yet" where Microsoft hasn't rolled
  it out. Added to your standard automatically (checks you unticked stay off). How-to-fix steps included.

## 0.41.1 (bug and security review)
- Groups used by Conditional Access (who must use MFA, or who's exempt) are now admin-only to change, on the Groups
  pages and the user page, like role-assignable groups. Denied attempts are audited.
- Error page shows the reason only to signed-in users, with a reference number to find it in the container log.
- Investigate uses Microsoft's own user id in its sign-in lookup.
- License waste: no crash if the fallback user list is refused; Pax8 prices sent as text are used.
- Service health: works even if Microsoft rejects its filters. App registrations: clearer error when last-used dates
  can't be read for a reason other than licensing.
- docs/SECURITY.md: review notes for everything since 0.27.1.

## 0.41.0
- **Scheduled checks** (⚙ Admin → Scheduled checks): inbox rule scan, sharing activity, app consents, app
  registrations, guest review and license waste re-run nightly for every tenant (shared mailboxes weekly), one tenant
  at a time from 2 AM. Choose Daily / Weekly / Off per check and the start hour; see each tenant's last run and
  failures; **Run now** for all tenants.
- New alert: **Suspicious inbox rules**, raised when a scan finds a new forwarding / deleting / hiding rule.

## 0.40.0
- **How to fix** for every baseline check: a button on each failing check (tenant Baseline tab) and a link per setting
  on the all-tenants Baseline grid, opening a new help article, **How to fix baseline items**, at that check: what to
  check first (what could break), where to click in the admin center, the PowerShell, and Microsoft's own page.

## 0.39.2
- App registrations: "Registered here" is now **Created in this tenant** (with a hover explanation), and the filter
  says "Third-party, added from outside".

## 0.39.1
- Action links are now outlined buttons like the rest: Re-check, Refresh now, Run the inbox rule scan, Open the scan,
  the "Review app consents" / "Open guest review" links on findings, and Find license waste. Also fixes Refresh and
  Open user links on the newer pages (App consents, Guest review, License waste, App registrations, Service health,
  Shared mailboxes) that showed as plain text links.

## 0.39.0
- **App registrations** (Security → App registrations): every non-Microsoft app with added date, **last used**
  (Graph sign-in activity report; Entra ID P1), expired secrets/certificates, filters (unused 90+ days, never used,
  expired, disabled, registered here, third-party) and admin Disable/Enable. Disabling needs `Application.ReadWrite.All`.
- **Easier navigation**: Users, Licenses, Messages and Security now have a second row of tabs for their pages
  (e.g. Security → Overview, App consents, App registrations, Guest review, Inbox rule scan); every tab has a hover
  description; the Admin menu explains each item.
- **Security overview**: the Jump to row is now an **On this page** list on the left that stays in view while you
  scroll, grouped (Needs attention / Exchange checks / Results) with severity dots and counts, plus **Back to top**.

## 0.38.2
- Security page: **Jump to** row at the top with a colored tag per finding (by severity, with counts), the Exchange
  checks, Looks good and Couldn't check, plus links to App consents, Guest review and the inbox rule scan. A floating
  **↑ Sections** button brings you back to it.

## 0.38.1
- A page that hits a Microsoft hiccup (throttling, timeout, outage) now shows "Couldn't load this page" with
  **Try again** instead of a bare "Internal Server Error"; any other unexpected error shows a short reason and is
  written to the container log.

## 0.38.0
- **Groups** (Users → Groups): every group and distribution list with kind tags and search; a group page with
  owners and members (guests and external contacts tagged), add several people at once, remove members. Distribution
  lists go through Exchange. Role-assignable groups are admin-only.
- **Shared mailboxes** (Users → Shared mailboxes): shared, room and equipment mailboxes with Full Access, Send As and
  Send on behalf in one table; click through to change access. New Exchange action `sharedMailboxes` (untested live).

## 0.37.0
- **Service health** (top bar): open Microsoft incidents and advisories and the last 30 days of message center posts
  for every tenant on one page, merged across tenants with the tenants listed. Filters for tenant, category, service,
  action required and major changes. New **Microsoft incidents** alert (off by default, once per incident).
  Needs `ServiceHealth.Read.All` and `ServiceMessage.Read.All`, then Re-consent.

## 0.36.0
- **License waste** (Licenses → Find license waste): unassigned seats, licenses on blocked or 90+ day inactive
  accounts, and overlapping licenses (suite + Exchange Online, or two suites), with Remove licenses. Tenants linked
  to Pax8 show the Pax8 cost per seat, a total that could be saved, and a tag where Pax8's seat count differs from
  Microsoft's. No new permissions.

## 0.35.0
- **Guest review** (Security → Open guest review): all guests with domain, accepted or not, last sign-in, groups and
  Teams; filters (inactive 90+ days, never accepted, never signed in, in a Team, blocked, domain); block, allow or
  remove several at once. Only accounts Graph confirms are guests can be changed. No new permissions.

## 0.34.0
- **App consents** page (Security → Review app consents): third-party apps with delegated or app permissions, risky
  ones (mail, files, admin) first, verified publisher, who consented. Admins can disable an app or remove its
  permissions (step-up sign-in). Changes need `Application.ReadWrite.All`, `DelegatedPermissionGrant.ReadWrite.All`
  and `AppRoleAssignment.ReadWrite.All`; listing works with the existing permissions.

## 0.33.0
- **Compromised account** button (user page and Investigate): block sign-in, sign out everywhere, new password,
  remove suspicious inbox rules, forwarding and recently added MFA methods, check whether Microsoft blocked it from
  sending, list the mail it sent in the last 48 hours and its email-security events, and open a case with all of it.
- **Blocked from sending** on the Security page with **Unblock**, plus a new alert type (checked every 15 minutes).
- **Inbox rule scan**: every mailbox's rules checked in the background; suspicious ones flagged, turn off or delete
  from the results; summary on the Security page.

## 0.32.0
- Check Point tenants: the copy Exchange sends out to Check Point for scanning (trace says Delivered, to an outside
  server) is labelled **Sent to Check Point** and folded into the returned copy, so results, outcome tags and "Who
  else got it" counts show the real delivery. Uses data trace already returns, so searches aren't slower.
  Proofpoint tenants are unchanged.

## 0.31.3
- Loading message now says "Getting live data…" (not all of it comes from Microsoft anymore).

## 0.31.2
- Check Point messages that its search can't find (404) are tried through Check Point's second lookup; if that fails
  too, the message page says Check Point no longer has it and offers **Search Messages for it instead**.

## 0.31.1
- Trace from Email security: when Check Point can't return a message by its id (404), the portal searches Messages by
  that event's sender, subject and mailbox instead of stopping with an error.

## 0.31.0
- **Cases**: save message timelines and "Who else got it" results to a case (as they were when saved), add notes,
  close / reopen; admins can delete. Client-facing fields (What happened, What we did, Recommendations) and notes you
  mark for the client make up a printable **incident summary**. All case changes are in the audit log.
- Cases are deleted with their tenant.

## 0.30.1
- **Who else got it**: from a message, find every copy from the same sender, sender domain or subject: recipients,
  Exchange status, held by Proofpoint / Check Point, link clicks, with counts. Optionally searches all your other
  clients' email-security products (and their message trace).

## 0.30.0
- **Messages** tab (replaces Message trace): one search across Exchange message trace and Proofpoint / Check Point,
  joined on the Message-ID, with a plain-English "what happened" line and an outcome tag per email. Search by
  Message-ID too.
- Per-message **timeline**: the email-security scan, Exchange's steps for each recipient (one PowerShell session),
  link clicks and release requests in time order; Junk Email folder deliveries are called out.
- "Nothing found" explains the usual reasons (never sent, refused at Proofpoint's door, outside the range).
- **Trace** links on Email security events, search results and message pages open the timeline.
- Old /message-trace links redirect to /messages.

## 0.29.6
- Licenses use the same tile layout as the group picker (user page, New user, New user defaults); selected tiles are highlighted, availability under the name.

## 0.29.5
- License names: the portal downloads Microsoft's official product-name list (refreshed every 2 weeks) so odd SKUs like
  Microsoft_Teams_Audio_Conferencing_select_dial_out show their real name; anything unknown is tidied (underscores to spaces).
- License checkboxes: long names wrap instead of overlapping the next one, and every name keeps its checkbox.

## 0.29.4
- Dashboard: wider page, headings wrap onto two lines, numbers centered again (the Email threats column had shifted them), and tables never spill past their card (they scroll inside it on small screens).

## 0.29.3
- "Data check" tab removed; it is a button on the Users page for tenants that have it turned on.

## 0.29.2
- "New user" tab removed; New user and Import CSV stay as buttons on the Users page.

## 0.29.1
- Tenant tabs regrouped with dividers: Users · Licenses (· Data check) | Email security · Message trace · Email domains |
  Security · Baseline · Sharing | Report · Settings.

## 0.29.0 — Proofpoint Essentials
- Email security now also connects to **Proofpoint Essentials**: threats blocked and delivered, malicious link clicks
  (Threat API, polled; the portal keeps 30 days of history), message details with Proofpoint's scores and reasons, and the
  org's safe / block sender lists (Admin API). Proofpoint has no API to release mail, so "Release in Proofpoint" opens its console.
- The connection form in Settings → Email security is per product; secrets of all products are stored encrypted.
- Pages only show the actions a product supports. "Open Check Point / Proofpoint" link on the Email security tab.
- Alerts: serious threats from any state except dismissed/exception.

## 0.28.9
- Email security: the connection (product, region, API key) moved to the tenant's **Settings** page.
- Anomaly and Shadow IT events: the user is pulled out into the Mailbox column ("Geo-suspicious events: …", "Using box.com (Storage)").

## 0.28.8
- Email security: Sender and Mailbox columns hide themselves when nothing in the list has one (Anomaly, Shadow IT); the
  description then wraps in full under "What happened".

## 0.28.7
- Email security: wider page (uses the side space), one-line rows with long subjects and addresses trimmed (hover for the
  full text), fixed column widths, filter bar on one line.

## 0.28.6
- Email security: type tabs are back (All, Graymail, Spam, Phishing…). The filter bar sits under every tab; the type
  checkboxes only on All.

## 0.28.5
- Email security: event Type shown as a colored tag (red phishing/malware, orange suspected/DLP/anomaly, yellow spam, gray graymail and others).

## 0.28.4
- Email security: Sender column in Threat events (subject shown on its own, what happened underneath), Sender filter, and
  clicking a sender or mailbox filters the list to it.

## 0.28.3
- Email security: filter Threat events by type (tick several), severity, state, mailbox and text. Remembered per tenant; Clear filter resets.

## 0.28.2
- Email security: the mailbox is its own column in Threat events (click it to see that mailbox's threats); alerts name it too.

## 0.28.1
- Check Point: send a request id header on every API call (the API answered 500 without it), fall back to an event query if
  the key can't read /scopes, and name the failing call in errors.

## 0.28.0 — Email security (Check Point)
- New **Email security** tab per tenant, linked to the client's Check Point Harmony Email & Collaboration (Infinity Portal API key, stored encrypted):
  threat tiles, release requests (Release / Decline), 30 days of threat events by type, mail search (sender, recipient, subject;
  threats, quarantined, release requests or all mail), message page with Check Point's reasons, links and attachments, Release /
  Quarantine, Block / Allow sender or domain, and allow / block list management.
- **User** and **Investigate** pages show phishing sent to the person, malicious links they clicked and flagged mail they sent.
- **Dashboard** column "Email threats", new alert type "Email threats", and "Email threats stopped" in the client report.
- Technicians can release spam/suspicious mail, quarantine and decline; releasing phishing/malware, list changes and connecting are admin only.
- Built so Proofpoint Essentials and AppRiver can plug into the same tab.

## 0.27.2
- Adding Pax8 seats is now admin-only. Technicians see a note to ask an admin.

## 0.27.1 — Security stress test
- Graph calls refuse to send the tenant token to any address that isn't graph.microsoft.com.
- Saving a user's profile no longer follows a "next" link to another site (open redirect). Redirect checks also reject backslashes.
- Deleting a user compares the typed confirmation with the real account name from Microsoft, not the form.
- Technicians can no longer dismiss the risk flag on protected accounts.
- User names in links are fully encoded (forwarding list, OneDrive archive).
- dnspython 2.9.2 (two published vulnerabilities in 2.8.0).

## 0.27.0 — Client report
- New **Report** tab per tenant: a printable summary for the client (last 30 days or a calendar month). It has headline
  numbers (Secure Score, MFA coverage, standards met, open items), Secure Score and MFA trend charts, what was fixed during
  the period, open items in plain priority, users and licenses, email domain protection, external sharing, and the work done
  for them (from the audit log, with names optional). **Print / Save as PDF** prints only the report.
- `MSP_NAME` / `MSP_CONTACT` put your company in the report header and footer.
- Daily snapshots now also keep the list of findings (for "Fixed this period").

## 0.26.4
- Header logo now matches the favicon (cloud 365).

## 0.26.3
- Favicon: "365" in Office orange (#D83B01) on the white cloud.

## 0.26.2
- Favicon: white cloud with "365" on Microsoft blue (#0078D4).

## 0.26.1
- Favicon: the blue M from the header (browser tab, bookmarks, and the home-screen icon on phones).

## 0.26.0 — Session limits
- Signed out after **30 minutes** idle (was 60) and **8 hours** after sign-in however busy (the old 8-hour limit renewed
  with every click, so it never applied to an active session).
- **Confirm it's you**: offboarding, Investigate, CSV import, deleting users, password resets, MFA removal, Temporary Access
  Pass, mailbox access, Pax8 seat purchases, OneDrive archive copies, removing tenants and changing portal users send you
  through Microsoft sign-in again when your last sign-in is more than 15 minutes old.
- **Sign out everywhere**: in your user menu for yourself, and in Portal users for anyone. Removing a portal user also does it.
- Sign-ins and confirmations are audited with the IP address.
- Settings: `IDLE_MINUTES`, `SESSION_HOURS`, `REAUTH_MINUTES`. Help → Sign-in and session limits.

## 0.25.1 — Backups to the NAS
- Nightly backups now go to `backups/` in the data volume **and** are copied to a NAS share, the same way as
  finance-tracker (Docker CIFS volume). Set `NAS_SHARE`, `NAS_USER`, `NAS_PASSWORD` in the stack **before redeploying**:
  Docker can't start the stack without them. A NAS that's down never stops the local backup; the dashboard warns instead.
- `BACKUP_DIR` from 0.25.0 is gone (not needed).

## 0.25.0 — Reports and backups
- **Reports** in the top bar (all tenants you can see): License waste (unused seats, blocked/never-used/inactive
  licensed accounts, with a "seats that could be freed" total), Admin inventory (roles, PIM-eligible, MFA, last sign-in),
  MFA gaps, Stale accounts (90 days), Guests, Portal activity (admins, from the audit log). Each has **Download CSV**
  and **Print / Save as PDF**. Tenant data is reused for 4 hours; **Refresh now** gathers it again.
- Daily snapshot of each tenant's numbers (findings, MFA gaps, Secure Score, baseline score) for trends in the
  upcoming client report.
- **Nightly database backup** to `/backups` (30 days kept), **⚙ Admin → Backups** with Back up now, dashboard warning if a
  backup fails. Set `BACKUP_DIR` in the stack to a server folder; see Help → Backups.

## 0.24.0 — User guide and admin roles
- **Help** in the top bar: a searchable user guide (20 articles: everyday tasks, each tenant page, admin setup,
  permissions reference, troubleshooting). The **?** at the end of each tenant's tabs opens the article for that page.
- Users list shows each admin's Entra roles as tags (e.g. 🔒 Global Admin) and has an **Admins** filter.
- Settings → Protected accounts lists every admin in the tenant with their active roles, and PIM-eligible roles where
  readable (optional `RoleManagement.Read.Directory`, Entra ID P2).
- New dependency: `markdown` (rebuild happens automatically on redeploy).

## 0.23.0 — External sharing (light)
- New **Sharing** tab per tenant. It shows the SharePoint/OneDrive sharing level (Anyone, guests, existing guests, org only),
  domain allow/block lists, guest resharing, invited-address matching, and how long deleted users' OneDrive is kept.
- **Search the audit log** (7/30/90/180 days) for Anyone links created and opened and for shares with guests. Shows totals,
  the top outside domains and sharers, and a filterable list. Searches run in the background (Microsoft takes 5 to 20 minutes).
- New permissions (Graph, Application): `SharePointTenantSettings.Read.All`, `AuditLogsQuery-SharePoint.Read.All`,
  `AuditLogsQuery-OneDrive.Read.All`. None of them give access to file contents. Re-consent each tenant after adding them.

## 0.22.0
- Data check: "Don't check" button (admin) leaves service, shared and test accounts out of a tenant's data check. A "Not checked" list at the bottom lets you add them back. Both are audited.
- Data check: boxes prefilled from a "must match" value are tinted and labelled as suggestions, so a blank field no longer looks filled in.

## 0.21.0 — Faster pages
- Loading indicator: when a page takes more than a quarter second (live Microsoft data), a bar and
  "Getting live data from Microsoft…" appear. Spinners on the Exchange sections that load in after the page.
- Security, Email domains and Licenses open from saved results with **Last updated …** and **Refresh now**.
  They're refreshed in the background every 4 hours (day and night) with the dashboard, and mail forwarding has
  its own **Re-check**.
- Any change you make to a tenant through the portal marks its saved results out of date, so the next visit
  loads fresh data.

## 0.20.0 — Security review fixes
- **High:** removed every inline JavaScript handler; confirmations now use `data-confirm` and `nav.js`. Names from
  client tenants (groups, inbox rules, users) could previously break out of the confirm text and run script.
- CSP: scripts only from the portal or nonce-tagged blocks (`'unsafe-inline'` removed for scripts), `object-src 'none'`.
- OneDrive archive respects protected accounts; Turn on DKIM is admin-only.
- Graph object ids validated; consent tenant id must be a GUID; `/openapi.json` off; Dashboard warns if SESSION_SECRET is under 32 chars.
- Offboarding: apostrophes in names no longer break the distribution-list lookup.
- docs/SECURITY.md: what protects the portal, findings, and what's left.

## 0.19.0 — Certificate safety
- New alert **Portal app used elsewhere**: the portal's own app signing in to a client tenant from an IP the portal
  has never had (it tracks its own changing home IP, IPv4 and IPv6, for 30 days). Needs Entra ID P1 in the tenant.
- New alert types are switched on automatically even if you saved alert types before.
- Dashboard warns admins if the private key file is readable by other accounts on the server.
- docs: lock down the key (SETUP.md), Cloudflare Access with Microsoft sign-in (REMOTE-ACCESS.md 2b).

## 0.18.0 — OneDrive archive
- Per tenant (Settings → OneDrive archive): pick a SharePoint site and document library for leavers' files.
- Offboarding gets **Copy their OneDrive** (on by default when an archive is set): copies everything into
  `<library>/<folder>/<Name (upn) date>` in the background, inside Microsoft 365. Also available as
  **Copy OneDrive to archive…** on the user page. Progress and any failed items show on the user page; audited.
- Needs Graph application permissions `Files.ReadWrite.All` and `Sites.ReadWrite.All` (then Re-consent).

## 0.17.0 — Helpdesk actions
- User page → Mailbox: **Automatic reply** (off / on now / scheduled, inside and outside messages, outside audience)
  and **Calendar sharing** (who can see the calendar and how much; add, change, remove).
- **Import CSV** on the Users page: download a template, upload, preview with validation (missing names, bad
  usernames, already exists, duplicates), then create everyone with the tenant's new-user defaults (licenses and
  groups). Temporary passwords shown once with a CSV download.

## 0.16.0 — Tenant baseline
- **Baseline** page: your standard (15 settings: MFA, legacy auth, Global Admin count, user consent, app registration,
  tenant creation, guest invites/access, admin consent workflow, audit log, mailbox auditing, auto-forwarding,
  SMTP AUTH, external tag, modern auth) as a tenants × settings grid. Pick which settings make up your standard.
- Per-tenant **Baseline** tab with why/how-to-fix, per-tenant exceptions with a note, and **Fix it** for the
  Exchange settings (audit log, mailbox auditing, auto-forwarding, SMTP AUTH, external tag, modern auth).
- Re-checked with the dashboard every 4 hours; dashboard shows a Baseline score column. No new permissions needed.

## 0.15.0 — Alerts
- New **Alerts** page and background check every 5 minutes for: admin sign-ins (every one, success or failure),
  new admin roles, app consents, risky users, and new external mail forwarding (hourly).
- Delivered by email (digest sender) and/or a Teams channel webhook. Choose alert types, send a test, check now.
- Setup: docs/ALERTS.md. New env vars `ALERT_EMAIL_TO`, `ALERT_TEAMS_WEBHOOK`.

## 0.14.0 — Email domain health
- New **Email domains** tab per tenant: live MX, SPF (incl. the 10-lookup limit), DKIM and DMARC check for every
  verified domain, with plain-English advice. **Turn on DKIM signing** button when the DNS records are already published.
- Optional URIports integration: set `URIPORTS_API_KEY` (Stone plan or higher) to show DMARC pass and
  DKIM/SPF alignment rates per domain. Cached 6 hours (URIports allows 10 calls an hour).
- Dashboard gets an **Email DNS** column.
- New dependency: dnspython (rebuild the image).

## 0.13.0 — All-tenants overview
- Dashboard shows every tenant side by side: finding counts by severity, users without MFA (or "No policy"),
  users at risk (30 days), external forwarding, unused seats, Secure Score, last checked. Worst tenant first.
- Summary tiles across all tenants. Checks run in the background every 4 hours (one tenant at a time);
  **Refresh now** re-runs them. Failed checks show the error with a Re-consent link.

## 0.12.0 — UI cleanup
- New top bar: tenant switcher (keeps you on the same section), admin pages under **⚙ Admin**, sign-out under your name.
- Tenant pages use a tab bar that highlights where you are.
- Calmer buttons: actions in lists are small and outlined; destructive buttons are outlined red and only fill on hover.
  Solid red is kept for final confirms (Offboard, Delete user).
- Lighter cards, table hover, softer severity badges.
- Security → risky users: only flags from the last 30 days are Critical; older ones move to
  "Old risk flags never cleared" with **Dismiss** / **Dismiss all**. Dates show as "4 years ago".
  Dismiss needs Graph permission `IdentityRiskyUser.ReadWrite.All` (then Re-consent).

## 0.11.1
- Group picker redesigned: grouped by type, searchable, "show selected only", selected count. Used in New user defaults, New user, and Add to groups.
- Checkboxes no longer get squeezed by text-input styling.

## 0.11.0 — Pax8 seat purchasing
- Link each CSP tenant to its Pax8 company (Settings → Pax8; suggested by name).
- When a license has no free seats, **Add 1 seat via Pax8** raises the matching subscription's quantity
  (matched on the Microsoft SKU), then Retry license assigns it. Audited. Setup: docs/PAX8.md.

## 0.10.0 — Weekly security digest
- Emails a cross-tenant summary weekly (default Monday 7 AM Eastern): critical/high findings, external forwarding,
  Secure Score and unassigned licenses, with links into the portal.
- **Digest** page (admins) to preview it and send it on demand.
- Sends from a mailbox in your own tenant using Exchange RBAC for Applications, so clients never grant Mail.Send.
  Setup: docs/DIGEST.md. New env vars: DIGEST_TO, DIGEST_FROM, DIGEST_DAY, DIGEST_HOUR, TZ.

## 0.9.0 — Compromise triage and MFA reset
- **Investigate / MFA…** on every user page:
  - One-click "sign out everywhere + reset password".
  - Inbox rules with red flags (forwarding, deleting, moving to RSS/Archive, odd names); disable or delete them.
  - Recent sign-ins with location, app and result; foreign countries and legacy (MFA-skipping) clients highlighted. Needs Entra ID P1.
  - MFA methods with dates; remove selected methods to force re-registration (new phone), and issue a **Temporary Access Pass**.
- Security page risky-user findings link straight to Investigate.
- **New Graph permission** (re-consent each tenant): UserAuthenticationMethod.ReadWrite.All.

## 0.8.0 — Mailbox permissions
- Mailbox panel shows who has Full Access, Send As and Send on Behalf, with Grant and Remove (Full Access can auto-add to Outlook).
  Works for user and shared mailboxes; respects protected accounts; audited.

## 0.7.0 — Onboarding defaults and group management
- Settings → **New user defaults** per client: domain, usage location, licenses and the groups every new employee gets.
  The New user form pre-selects them, and creating the user adds the groups (Teams/M365, security and distribution lists).
  Distribution lists can fail for a few minutes while Exchange creates the mailbox; a Retry button handles that.
- **Groups and Teams** section on every user page: see memberships, add to groups, remove from groups.
- Optional Cloudflare Tunnel service in the compose file; see docs/REMOTE-ACCESS.md.

## 0.6.0 — Offboarding wizard
- "Offboard this user…" on every user page: block sign-in, sign out, random password, convert to shared,
  Full Access for the manager (prefilled from Entra), optional forwarding and auto-reply, hide from address book,
  remove from groups/Teams/distribution lists, remove licenses (kept if >50 GB, on hold, or conversion failed).
  Shows a per-step result and writes it all to the audit log.
- **New Graph permission** (re-consent each tenant): GroupMember.ReadWrite.All.

## 0.5.1 — Hardening
- Blocks state-changing requests that don't come from the portal itself (cross-site request protection via Origin/Referer, plus SameSite cookies).
- Security headers on every page: Content-Security-Policy, frame blocking, nosniff, strict referrer, no-store caching; HSTS when served over HTTPS.
- Sessions end after 1 hour idle (8 hours max) and are reset on every sign-in.

## 0.5.0 — Security page
- Per-tenant **Security** page with findings by severity and one-click fixes:
  MFA enforcement (security defaults / Conditional Access), admins and users without MFA, risky users,
  Global Admin count, inactive accounts and guests (90+ days), blocked users still licensed,
  third-party apps with mail/file access, external mail forwarding, Secure Score.
- Fixes: block sign-in, sign out + reset password, remove licenses, remove forwarding (all respect protected accounts).
- **New Graph permissions** (re-consent each tenant): Policy.Read.All, IdentityRiskyUser.Read.All, SecurityEvents.Read.All.

## 0.4.0 — Roles and protected accounts
- Admin and Technician roles. Admins come from `ALLOWED_USERS`; everyone else is added on the new **Portal users** page.
- Per-tenant **Admins only** switch hides a tenant (e.g. your own) from technicians entirely.
- **Protected accounts**: technicians can view but not change them. Automatic for anyone holding an Entra admin role; plus a manual list per tenant in Settings. Blocked attempts are audited.
- Tenant settings, adding/removing tenants, portal users and the audit log are admin-only.

## 0.3.2
- Clicking a tenant opens its Users list. Licenses moved to their own link in the tenant menu.

## 0.3.1
- Version number in the header and `/healthz`.
- Compose `pull_policy: build` so Portainer's *Pull and redeploy* always rebuilds the image.

## 0.3.0 — Exchange tasks
- Message trace with per-message details.
- Mailbox panel on user pages; convert to shared (optionally block sign-in and remove licenses) and back.

## 0.2.x — User management
- Users: list, create, edit, reset password, sign out everywhere, block/allow, delete, licenses.
- Per-tenant settings: billing type (CSP/direct), user data check with required fields and "must be exactly" values.
- Buy-more flow when a license has no free seats.

## 0.1.0 — Foundations
- Portal sign-in, tenant onboarding with admin consent, audit log, Docker deployment.
