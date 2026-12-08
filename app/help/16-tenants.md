# Adding a client tenant
<!-- group: Admin -->
1. **⚙ Admin → Tenants → Add a client tenant**: enter the client's name and main domain, click **Add and grant consent**.
2. Sign in as one of the **client's** Global Admins and accept the permissions. You're sent back to the portal.
3. In the client's **Entra admin center → Roles and admins**, give the enterprise app (the portal's name) the
   **User Administrator** and **Exchange Administrator** roles. Without them, password resets and Exchange tasks fail.
4. Open the tenant's **Settings** and set billing (CSP/Direct), Pax8 company, new user defaults and protected accounts.

## Re-consent
When the portal gains a feature that needs a new permission, add it to the app registration in your tenant, then click
**Re-consent** for each client on the Tenants page (a client Global Admin signs in once). Until then that feature shows
"Permission missing".
