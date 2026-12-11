# Licenses and buying seats
<!-- group: Tenant pages -->
Tenant → **Licenses** (the tenant's front page) shows each subscription with used and total seats.

## Waiting for seats
If you assign a license with no free seat (from New user or a user's page), it goes into **Waiting for seats**
instead of failing. Once seats are available, click **Retry** (or it's retried for you) and the license is assigned.

## Buying seats
- **CSP through Pax8**: set the tenant's billing to CSP and pick its Pax8 company in **Settings → Pax8**. You can then
  increase the seat count from the portal (admins only, since it spends money); it changes the Pax8 subscription quantity. Needs Pax8 API credentials
  (`PAX8_CLIENT_ID` / `PAX8_CLIENT_SECRET`).
- **Direct (credit card)**: Microsoft has no API for this, so the portal shows a link to the Microsoft 365 admin
  center's billing page. Buy there, then click Retry.

## License waste
Licenses → **Find license waste** lists seats paid for but not used:
- **Unassigned seats** per license (free and trial licenses are left out). A **Pax8: N** tag means Pax8's seat count
  differs from Microsoft's.
- **Licensed but blocked**: usually leavers. Convert the mailbox to shared first if the mail is needed, then
  **Remove licenses**.
- **No sign-in for 90+ days** (needs Entra ID P1). Check before removing: service accounts can look idle.
- **Overlapping licenses**: a suite that already includes a mailbox plus Exchange Online, or two suites.

With the tenant linked to its Pax8 company, each line shows the Pax8 cost per seat and the page totals what could be
saved per billing period. Annual-term seats can only be reduced at renewal. Results are saved; **Refresh** checks again.
