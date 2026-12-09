# Email security (Check Point, Proofpoint)
<!-- group: Tenant pages -->
Tenant → **Email security** shows what the client's email security product caught, without opening its own console.
Supported: **Check Point Harmony Email & Collaboration** (formerly Avanan) and **Proofpoint Essentials**. AppRiver / OpenText has no public API, so it can't be connected.

## Connect a client (admin)
1. In the client's **Infinity Portal**: **Settings → API Keys → New**, service **Email & Collaboration**. Copy the Client ID and Secret (the secret is only shown once).
2. In the portal: tenant → **Settings** → **Email security**. Pick the region (it's in the Infinity Portal address, e.g. `us.portal.checkpoint.com` is United States), paste the ID and secret, **Connect**. The portal tests the key before saving.

The secret is stored encrypted with a key derived from `SESSION_SECRET`. If you ever change `SESSION_SECRET`, enter the keys again. **Unlink** deletes the key from the portal (also delete it in the Infinity Portal).

## Connect Proofpoint Essentials (admin)
1. In Proofpoint Essentials create an **Integration key** (API Keys page; a partner-level key covers all your clients) and note its principal and secret.
2. Optional, for sender lists: an admin login with API access (a dedicated API admin without interactive MFA works best).
3. Tenant → **Settings** → **Email security** → **Proofpoint Essentials**: org domain (the client's primary domain), region, the key, and the optional login. **Connect** tests both.

The first load reads the last 3 days in the background (Proofpoint's API only keeps 3 days); after that the portal keeps its own 30-day history.

### What Proofpoint's API can and can't do
| | Check Point | Proofpoint Essentials |
|---|---|---|
| Threats caught (phish, malware, impostor, spam) | ✓ | ✓ |
| Threats that reached the inbox | ✓ | ✓ |
| Malicious link clicks | ✓ | ✓ |
| Search all mail | ✓ | threats only |
| Release / quarantine / user release requests | ✓ | no API: **Release in Proofpoint** opens the console |
| Allow / block lists | ✓ | org safe / block sender lists |

## What you get
- **Tiles**: serious threats in the last 7 days, release requests waiting, malicious links clicked, all threat events in 30 days.
- **Release requests**: messages users asked to get out of quarantine. **Release** or **Decline** them here.
- **Threat events**: everything Check Point detected in 30 days (newest 500). Sender and Mailbox have their own columns (click one to filter by it). Tabs split the list by type (All, Graymail, Spam, Phishing…). On All you can also tick several types. On every tab you can filter by severity, state, mailbox, sender or text; the filter is remembered per tenant until you Clear it. Click an event to see the message; click a mailbox for its threats.
- **Search mail**: by sender, recipient or subject, over 1–30 days. Show threats, quarantined mail, release requests, or all mail.
- **Message page**: why Check Point flagged it, its links (as text) and attachments, Release / Quarantine, and Block or Allow the sender or domain.
- **Allow / block lists**: view, add and remove senders and domains.
- **User page** and **Investigate**: phishing sent to that person, malicious links they clicked, and flagged mail they sent (a sign of a compromised mailbox).
- **Dashboard**: an "Email threats" column. **Alerts**: "Email threats" for serious detections and new release requests. **Client report**: "Email threats stopped".

## Who can do what
| Action | Technician | Admin |
|---|---|---|
| View, search | ✓ | ✓ |
| Release spam or suspicious mail, quarantine mail, decline requests | ✓ | ✓ |
| Release mail marked **phishing** or **malware** | | ✓ |
| Change allow / block lists | | ✓ |
| Connect / unlink (asks you to sign in again) | | ✓ |

Every action goes in the audit log with the sender and subject.

## Notes
- Releases and quarantines are done by Check Point in the background; they show in the mailbox within a minute or two.
- The page refreshes from Check Point every 15 minutes (or **Refresh now**).
- Allowing a sender skips Check Point's phishing checks for it. Prefer one address over a whole domain.
