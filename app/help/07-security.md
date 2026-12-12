# Security page
<!-- group: Tenant pages -->
Tenant → **Security** lists problems found in that tenant, worst first, each with an explanation and a fix
(a button where the portal can fix it, or the steps otherwise). It checks things like:

- users without MFA registered, and whether MFA is enforced (security defaults or Conditional Access)
- too many or too few Global Admins, and admins without MFA
- risky users flagged by Identity Protection (needs Entra ID P2), with **Dismiss** for false alarms
- legacy authentication, stale accounts and unused licenses
- mailboxes forwarding mail outside the company (checked in Exchange; use **Re-check** to run it again)
- **Blocked from sending**: accounts Microsoft blocked for sending spam (almost always compromised). Lock the account
  down first, then **Unblock**.
- **Inbox rules**: the **inbox rule scan** checks every user and shared mailbox for rules that forward mail outside,
  delete it, or hide it in RSS / Archive / Deleted Items / Junk, or have odd names like "." It runs in the background
  (a few minutes on big tenants); turn off or delete a rule from the results. Protected accounts are admin-only.
- **App consents** (Security → Review app consents): every third-party app users or admins have let in, with
  what it can reach (mail, files and admin rights in orange), whether the publisher is verified, and who allowed it
  (everyone, or which users). Admins can **Disable** an app (stops it working, can be undone) or **Remove
  permissions** (deletes the consent). Changing apps needs `Application.ReadWrite.All`,
  `DelegatedPermissionGrant.ReadWrite.All` and `AppRoleAssignment.ReadWrite.All` on the portal's app.
- **Guest review** (Security → Open guest review): every guest with their email domain, whether they accepted the
  invite, last sign-in (needs Entra ID P1) and the groups and Teams they're in. Filter by inactive, never accepted,
  never signed in, in a Team, blocked, or by domain; tick guests to **Block sign-in**, **Allow sign-in** or
  **Remove** them (removed guests can be restored from Deleted users in Entra for 30 days).
- **App registrations** (Security → App registrations): every non-Microsoft app (created in this tenant, or third-party apps added from outside)
  with when it was added, when it was **last used** (for users or as itself; needs Entra ID P1) and whether its
  secrets or certificates have expired. Filter by not used in 90+ days, never used, expired credentials, disabled,
  created in this tenant or third-party. Admins can **Disable** an app (reversible); delete it in Entra once nothing breaks.
- **Mail protocols** (Security → Mail protocols): every mailbox with POP, IMAP, SMTP AUTH (and whether it follows the
  organization setting or overrides it), ActiveSync, EWS and Outlook / web. Filter by protocol or mailbox type, tick
  mailboxes and turn POP / IMAP / SMTP AUTH / ActiveSync off or on (or set SMTP AUTH back to the org setting). A
  scanner that emails scans usually needs SMTP AUTH allowed on its own mailbox only. Re-checked weekly.
  Bulk changes run in the background in one Exchange session: you can leave the page, and a banner shows progress
  and which mailboxes (if any) failed.
- Microsoft Secure Score

The tabs under **Security** open each review tool: Overview, App consents, App registrations, Guest review and Inbox
rule scan. On the Overview, the **On this page** list on the left stays in view as you scroll; each finding has a
colored dot for its severity, and **Back to top** is at the bottom of the list (and bottom right). On a narrow window the
list moves above the findings.

**Looks good** lists what passed. **Couldn't check** means a permission or license is missing; the line says which.
After adding a permission to the app registration, click **Re-consent** for that tenant on the Tenants page.

The page opens from saved results; **Refresh now** checks again.
