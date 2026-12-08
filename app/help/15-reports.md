# Reports
<!-- group: Monitoring -->
**Reports** in the top bar covers every tenant you can see. Each report has **Download CSV** (opens in Excel) and
**Print / Save as PDF** (choose "Save as PDF" as the printer).

| Report | What it shows |
|---|---|
| License waste | Unused seats, plus licenses on blocked accounts, accounts that never signed in, and accounts with no sign-in for 90 days. The total is how many seats you could free up or cancel |
| Admin inventory | Everyone with an Entra admin role in every tenant: active and PIM-eligible roles, MFA registered, blocked or not, last sign-in |
| MFA gaps | Enabled members with no MFA method registered. Admins are marked |
| Stale accounts | Enabled accounts with no sign-in for 90 days, or never (created more than 30 days ago) |
| Guests | All guest accounts, whether they accepted the invite, and last sign-in |
| Portal activity (admins) | What each person did in the portal in the last 30 days, from the audit log |

The data is gathered once per tenant and reused for 4 hours, so switching reports is quick. **Refresh now** gathers it again.
Any change you make in a tenant also makes its data refresh.

Last sign-in times and MFA registration need Entra ID P1 in that tenant (Business Premium includes it). Tenants without it
are listed under "couldn't be fully checked" at the top of the report.

The portal also saves a daily snapshot of each tenant's numbers (findings, MFA gaps, Secure Score, baseline score),
which the client report will use to show trends.
