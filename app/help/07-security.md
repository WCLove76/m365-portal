# Security page
<!-- group: Tenant pages -->
Tenant → **Security** lists problems found in that tenant, worst first, each with an explanation and a fix
(a button where the portal can fix it, or the steps otherwise). It checks things like:

- users without MFA registered, and whether MFA is enforced (security defaults or Conditional Access)
- too many or too few Global Admins, and admins without MFA
- risky users flagged by Identity Protection (needs Entra ID P2), with **Dismiss** for false alarms
- legacy authentication, stale accounts and unused licenses
- mailboxes forwarding mail outside the company (checked in Exchange; use **Re-check** to run it again)
- Microsoft Secure Score

**Looks good** lists what passed. **Couldn't check** means a permission or license is missing; the line says which.
After adding a permission to the app registration, click **Re-consent** for that tenant on the Tenants page.

The page opens from saved results; **Refresh now** checks again.
