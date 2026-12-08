# Alerts

The portal checks every connected tenant every 5 minutes and alerts you about:

| Alert | Source | Needs |
|---|---|---|
| Admin sign-ins (every sign-in by anyone holding an admin role, success or failure) | Entra sign-in logs | Entra ID P1 in that tenant (Business Premium, E3/E5) |
| New admin role (incl. PIM eligible) | Entra audit log | nothing extra |
| App consent | Entra audit log | nothing extra |
| Risky user | Identity Protection | Entra ID P2 |
| External forwarding (new) | Exchange, checked hourly | nothing extra |
| Portal app used elsewhere (the portal's own app signs in to a client from an IP the portal has never had) | Entra service-principal sign-ins | Entra ID P1 in that tenant |

The portal looks up its own public IP (IPv4 and IPv6) every 5 minutes and remembers every IP it has had for 30 days,
so a changing home IP doesn't trigger it. If it fires, assume the certificate's private key has leaked:
remove the certificate from the app registration in Entra, make a new one, and upload that.

Turn types on or off on the **Alerts** page. The first check after startup only records what already exists,
so you don't get a flood of old events. Tenants that can't be checked (e.g. no P1) are listed on the page.

## Where alerts go
Set one or both in the stack's environment variables, then redeploy. **Send test alert** on the Alerts page checks them.

### Email
Uses the same sender as the weekly digest (docs/DIGEST.md):
- `DIGEST_FROM` = the sending mailbox (set up per docs/DIGEST.md)
- `ALERT_EMAIL_TO` = where alerts go (comma-separate several). Defaults to `DIGEST_TO`.

### Microsoft Teams channel
1. In Teams, open the channel → **⋯** → **Workflows**.
2. Pick **Send webhook alerts to a channel** (or "Post to a channel when a webhook request is received"), name it, finish.
3. Copy the URL it gives you and set `ALERT_TEAMS_WEBHOOK` to it.

Tip: turn on notifications for that channel on your phone and Teams becomes your alert pager.
