# Weekly security digest

Every week the portal checks all connected tenants and emails you a summary: critical/high findings,
external mail forwarding, Secure Score and unassigned licenses. Preview it any time under **Digest** (admins only).

## 1. Pick a sending mailbox
Use a mailbox in **your own** tenant, e.g. a shared mailbox `portal@yourmsp.com` (shared mailboxes need no license).

## 2. Let the portal send as that mailbox only
We deliberately don't add `Mail.Send` to the app registration: that would ask every *client* to let the app send mail.
Instead, grant it in your own tenant only, scoped to the one mailbox, with Exchange "RBAC for Applications".
In PowerShell (as an Exchange admin of your tenant):

```powershell
Connect-ExchangeOnline
$appId = "<CLIENT_ID of the M365 Portal app>"
$objId = (Get-MgServicePrincipal -Filter "appId eq '$appId'").Id   # or copy Object ID from Entra → Enterprise applications → M365 Portal
New-ServicePrincipal -AppId $appId -ObjectId $objId -DisplayName "M365 Portal"
New-ManagementScope -Name "M365 Portal digest sender" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'portal@yourmsp.com'"
New-ManagementRoleAssignment -App $appId -Role "Application Mail.Send" -CustomResourceScope "M365 Portal digest sender"
```

If you don't have the Graph PowerShell module, take the **Object ID** from Entra admin center → Enterprise applications → M365 Portal.

## 3. Turn it on
Add to the stack's environment variables, then Pull and redeploy:
- `DIGEST_TO` = where to send it (comma-separate several)
- `DIGEST_FROM` = `portal@yourmsp.com`
- Optional: `DIGEST_DAY` (mon…sun, default mon), `DIGEST_HOUR` (default 7), `TZ` (default America/New_York)

Open **Digest** in the portal and click **Send it now** to test. Permission changes can take up to an hour to apply.
