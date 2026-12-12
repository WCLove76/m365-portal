# Alerts and the weekly digest
<!-- group: Monitoring -->
## Alerts
The portal checks every tenant every 5 minutes and alerts on:
- **Admin sign-ins**: every sign-in by anyone with an admin role, success or failure (needs Entra ID P1 in the tenant)
- **New admin role** given to someone
- **App consent**: someone allowed an app into the tenant
- **Risky user** (needs Entra ID P2)
- **New external forwarding** on a mailbox (hourly)
- **Blocked from sending**: Microsoft blocked an account for sending spam (every 15 minutes)
- **Portal app used from an unknown IP**: the portal's own app signed in to a client from an address the portal has
  never had. If this fires, treat the certificate key as leaked: remove the certificate from the app registration and make a new one.

**Suspicious inbox rules**: the inbox rule scan (nightly by default) found a new rule that forwards, deletes or hides
mail. Alerts once per rule.

**Microsoft incidents** (off by default): a new Microsoft 365 service incident affecting a client tenant, once per
incident. See Help → Service health.

Turn types on or off on the **Alerts** page; **Send test alert** checks delivery; tenants that can't be checked are listed.
Alerts go by email (`DIGEST_FROM` sender, to `ALERT_EMAIL_TO`) and/or a Teams channel (`ALERT_TEAMS_WEBHOOK`).

## Weekly digest
A weekly email summarizing every tenant (findings, MFA gaps, licenses). Set it up in **⚙ Admin → Weekly digest**,
where you can preview it and send one now. It sends from one mailbox using Exchange's app access for that mailbox only,
not tenant-wide Mail.Send.
