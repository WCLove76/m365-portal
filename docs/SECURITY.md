# Security notes

Review done 2026-12-08 (v0.20.0). What protects the portal, what was fixed, and what's left.

## Layers
- Network: listens on 127.0.0.1 only; reached through Cloudflare Tunnel + Access (Microsoft sign-in, MFA via your Conditional Access).
- Portal sign-in: Microsoft auth-code flow (state, nonce, PKCE via MSAL); only your tenant; only ALLOWED_USERS (admin) or Portal users (technician); role re-checked every request.
- Sessions: signed cookie, Secure (https), SameSite=Lax, HttpOnly. 30 min idle, 8 h hard limit from sign-in (enforced server-side, not just by cookie age), re-confirmation with Microsoft (prompt=login) for dangerous actions when the last sign-in is older than 15 min, server-side "Sign out everywhere" per user (also on removal). All configurable (IDLE_MINUTES, SESSION_HOURS, REAUTH_MINUTES). Sign-ins audited with IP. The Dashboard warns if SESSION_SECRET is under 32 chars.
- Requests: state-changing requests must come from the portal's own origin (CSRF); security headers; strict CSP with a per-request nonce (no inline event handlers, no injected scripts).
- Authorization: every route requires sign-in; tenant pages hide admin-only tenants from technicians; protected accounts and admins can't be changed by technicians; tenant-wide settings changes are admin-only.
- Inputs: object ids are rejected if they contain path or query characters before calling Graph; PowerShell gets JSON arguments (no string building), OPATH filter values escaped.
- Records: audit log of every change; alerts for admin sign-ins, new admin roles, app consents, risky users, external forwarding, and the portal's own app signing in from unknown IPs.

## Fixed in this review
| Severity | Finding | Fix |
|---|---|---|
| High | Confirmation pop-ups built JavaScript from names that come from client tenants (group names, inbox rule names, display names). HTML escaping doesn't protect inside `onclick`, so a crafted name (e.g. an inbox rule an attacker created) could run script in your portal session. | All inline handlers replaced with `data-confirm` attributes handled in `nav.js`; CSP now forbids inline script except nonce-tagged blocks. |
| Medium | "Copy OneDrive to archive" didn't check protected accounts. | Same guard as other user actions. |
| Medium | Technicians could turn on DKIM (a tenant-wide change). | Admin only. |
| Low | Object ids from the URL went into Graph paths unchecked. | Rejected if they contain `..`, `?`, `#`, `\` or newlines. |
| Low | Consent callback accepted any tenant id format. | Must be a GUID. |
| Low | `/openapi.json` listed every route without sign-in. | Disabled. |
| Low | Weak SESSION_SECRET possible. | Dashboard warns admins under 32 characters. |
| Medium | (0.26) The 8 h session limit was only the cookie age, which renewed on every click, and sessions could not be ended remotely. | Hard limit stored in the session and checked server-side; per-user session epoch for Sign out everywhere; step-up sign-in for dangerous actions. |
| Low | Distribution-list lookup in offboarding broke on names with apostrophes. | Escaped. |

## Stress test 2026-12-08 (v0.27.1)
What was tried: all 88 routes as signed out, technician (normal and admin-only tenant) and admin; CSRF with a foreign or missing Origin; script payloads in every field that comes from a client tenant (names, inbox rules, audit log, sharing events, javascript: links) across 33 pages; CSV formula injection; open redirects; session idle/hard/"sign out everywhere"; security headers; PowerShell argument handling; pip-audit and bandit.

Held up: access control (0 bypasses), CSRF, XSS (0 of 33 pages), CSV export, headers, PowerShell (no shell, no Invoke-Expression), sessions.

| Severity | Finding | Fix |
|---|---|---|
| Medium | Saving a user profile followed the form's `next` value anywhere (open redirect, useful for phishing from a trusted link). | Only same-tenant paths; backslashes rejected everywhere. |
| Medium | dnspython 2.8.0 had two published vulnerabilities. | 2.9.2. |
| Low | An absolute URL passed to the Graph client would have received the tenant token. Not reachable today (only Graph paging links), but one bad change away. | Token only goes to graph.microsoft.com. |
| Low | Delete confirmation compared against the UPN in the form, so the audit could record a different name than the account deleted. | Looks up the real UPN first. |
| Low | Technicians could dismiss risk on protected accounts. | Blocked and audited. |
| Low | UPNs with `#` or `?` broke some links. | Fully encoded. |
| Info | Bandit: SHA-1 certificate thumbprint. | Required by Microsoft (x5t); not a weakness. |

## Review 2026-12-12 (v0.41.1)
Covered everything added since 0.27.1: email security (Check Point, Proofpoint), Messages, Cases, compromised account,
blocked senders, inbox rule scan, app consents, app registrations, guest review, license waste, service health,
groups, shared mailboxes, scheduled checks and the new error pages. All 140+ routes were re-tested as anonymous,
technician and admin (technician blocked from admin-only tenants and admin actions). Changes go through the
existing origin check, PowerShell gets its arguments as JSON (never as script text), Microsoft's HTML (message center)
is turned into plain text, and provider URLs come from fixed lists, so keys only go to Check Point / Proofpoint.

| Severity | Finding | Fix |
|---|---|---|
| Medium | Technicians could add or remove members of groups used by **Conditional Access** (e.g. an MFA-exemption group), which changes who must use MFA. | Admin-only on the Groups pages and the user page; denied attempts are audited. Role-assignable groups were already admin-only. |
| Low | The new "Something went wrong" page showed the error text to anyone who triggered it. | Text only for signed-in portal users; everyone gets a reference to match the container log. |
| Low | Investigate used the user id from the address bar in a sign-in log filter. | Uses the id Microsoft returns for that user. |
| Bug | License waste could fail with a 500 if Microsoft refused the fallback user list; Pax8 prices sent as text were ignored. | Shown as an error on the page; text prices accepted. |
| Bug | Service health could fail if Microsoft rejects the issue/message filters; App registrations called any refusal "needs P1". | Falls back to filtering in the portal; real error shown unless it's a license refusal. |

## Accepted / remaining
- Email security API keys (Check Point, per tenant) are stored in the portal database encrypted with a key derived from SESSION_SECRET. Someone with both the database and the stack's SESSION_SECRET can read them. Limit each key to Email & Collaboration in the client's Infinity Portal.
- **The certificate's private key is the master key** to every connected tenant (app sign-ins skip MFA/CA). Protect the server: key `chmod 600`, SSH keys only, Portainer not exposed, disk encryption, encrypted backups. Rotate yearly. The "Portal app used elsewhere" alert catches use from other IPs (needs P1).
- Users are identified by UPN (preferred_username) within your tenant. Renaming a UPN means updating ALLOWED_USERS / Portal users.
- The audit log lives in the portal's SQLite file; someone with server access could edit it.
- Technicians can import users in bulk. (Adding Pax8 seats is admin-only since 0.27.2.)
- `style-src 'unsafe-inline'` remains (inline style attributes); low risk.
- Several Exchange PowerShell actions haven't been run against a real tenant yet (inbox rule scan, blocked senders, compromise cleanup, shared mailboxes, message timeline).
- Technicians can remove guests and change group members (except Conditional Access and role-assignable groups and protected accounts); every change is audited.
- Technicians can see the Tenants list page (read-only); changes there are admin-only.
