# Client report
<!-- group: Monitoring -->
Each tenant has a **Report** tab: a one-page summary written for the client, ready to print or save as PDF and email.

## What's in it
- **Headline numbers**: Microsoft Secure Score, the share of licensed staff with MFA, security standards met
  (your Baseline), and open items.
- **Security**: trend charts (Secure Score and staff without MFA), what was **fixed** during the period, open items in
  plain priority (Urgent / Important / Recommended), and what was checked and is fine.
- **Users and licenses**: staff, guests and admins, new starters, and each license with in use / owned / spare.
- **Email domains**: whether each domain is protected against spoofing.
- **File sharing outside the company**: if you've run a sharing search on the Sharing tab.
- **Work we did for you**: everything done through the portal for that client in the period, grouped (new staff,
  offboarding, password help, security fixes, license and mailbox changes). Untick **Show names** to hide who.

## Using it
Pick **Last 30 days** or a calendar month, then **Print / Save as PDF** (choose "Save as PDF" as the printer).
Only the report prints; the portal's menus are left out.

Set `MSP_NAME` (for example "Love IT Consulting") and optionally `MSP_CONTACT` (phone or email) in the stack to put your
name in the report header and footer.

Trend charts and "Fixed this period" use the daily snapshots the portal saves for each tenant, so they fill in over the
first weeks. Work done only counts actions taken through the portal, not changes made directly in Microsoft's admin centers.
