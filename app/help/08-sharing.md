# External sharing
<!-- group: Tenant pages -->
Tenant → **Sharing** shows how files are shared outside the organization. The portal never opens the files.

## Tenant sharing settings
Who people can share with (Anyone links, new and existing guests, existing guests only, or nobody outside),
allowed/blocked domains, whether guests can reshare, whether a guest must sign in with the address they were invited
with, and how long a deleted user's OneDrive is kept. Change these in the SharePoint admin center → Policies → Sharing.

## Sharing activity
Choose 7, 30, 90 or 180 days and click **Search the audit log**. Microsoft takes 5 to 20 minutes; the search keeps
going if you leave the page, and the results are kept until you search again. You'll see:
- Anyone links created, and each time one was opened (with the IP address)
- shares with guests and the outside domains they went to
- who shares the most

Use the **All / Anyone links / Guests** filter above the list.

## Permissions needed
`SharePointTenantSettings.Read.All`, `AuditLogsQuery-SharePoint.Read.All` and `AuditLogsQuery-OneDrive.Read.All`
(Microsoft Graph, Application). The audit log must be on in the tenant (it is by default; the Baseline checks it).

The sharing activity search also runs every night (⚙ Admin → Scheduled checks), using the period of your last
manual search (30 days if you haven't run one), so the tab opens with recent results.
