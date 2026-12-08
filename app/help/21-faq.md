# Troubleshooting
<!-- group: Help -->
**"Permission missing" or "Couldn't check"**
The app registration lacks a permission, or the client hasn't re-consented since it was added. Add it in your tenant's
app registration (Graph → Application), grant admin consent, then **Re-consent** the client on the Tenants page.

**"Needs Entra ID P1/P2"**
Sign-in logs, admin sign-in alerts and Conditional Access need P1 (Business Premium has it); risky users need P2.
Nothing to fix in the portal; those items are skipped for that tenant.

**Password reset or license change fails with "Insufficient privileges"**
The portal's app is missing the **User Administrator** role in that client tenant (Entra → Roles and admins).
Changing an admin's password also needs Privileged Authentication Administrator, so do those in the Entra portal.

**Exchange actions fail or time out**
The app needs **Exchange Administrator** in the client tenant and the `Exchange.ManageAsApp` permission. Exchange
actions take 10 to 30 seconds; a first run after a deploy can take longer.

**I fixed something but the page still shows the problem**
Click **Refresh now**. Some Microsoft data (MFA registration, Secure Score) only updates every few hours on Microsoft's side.

**A tenant shows "Check failed" on the dashboard**
Usually the client removed the app or a Global Admin needs to re-consent. Open Tenants → Re-consent.

**Which version am I running?**
It's next to "M365 Portal" in the top bar. After a redeploy in Portainer, check it changed.

**A technician can't see a tenant**
It's marked admin-only in that tenant's Settings, or the technician hasn't been added under Portal users.
