# Sign-in and session limits
<!-- group: Admin -->
The portal can do a lot in your clients' tenants, so sessions are kept short and dangerous actions need a fresh sign-in.

| Limit | Default | Setting |
|---|---|---|
| Signed out after no clicks for | 30 minutes | `IDLE_MINUTES` |
| Signed out after sign-in, however busy | 8 hours | `SESSION_HOURS` |
| Dangerous actions need a Microsoft sign-in no older than | 15 minutes | `REAUTH_MINUTES` |

Change them in the Portainer stack's environment variables and redeploy.

## Confirming it's you
These send you through Microsoft sign-in again (password and MFA, depending on your tenant's policy) when your last sign-in
is older than 15 minutes: opening **Offboard**, **Investigate** or **Import CSV**; deleting a user; resetting a password;
removing MFA methods; creating a Temporary Access Pass; giving mailbox access; buying Pax8 seats; OneDrive archive
copies; removing a tenant; adding or removing portal users. After confirming you come back to the same page; if you were
pressing a button, press it again.

## Sign out everywhere
- **Your menu (top right) → Sign out everywhere** ends every session you have, on every device. Use it if a laptop is lost.
- **⚙ Admin → Portal users → Sign out everywhere** does the same for anyone else. Removing a portal user also does it.

## Recommended in your own tenant
Add a Conditional Access policy for the portal's app that **requires MFA** (or a compliant device), so Microsoft enforces
it even if something in the portal went wrong. Every portal sign-in and confirmation is in the audit log with its IP address.
