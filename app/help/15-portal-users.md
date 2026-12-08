# Adding a technician
<!-- group: Admin -->
1. Give them an account in **your own** Microsoft 365 tenant (the portal only accepts sign-ins from it).
2. **⚙ Admin → Portal users**: enter their sign-in address and choose **Technician** (or Admin). It works immediately.
3. Add their address to the **Cloudflare Access** application's policy (Zero Trust → Access controls → Applications →
   the portal app → Policies → Include → Emails), otherwise Cloudflare stops them before they reach the portal.

You don't need to change `ALLOWED_USERS`; that's only for you as the built-in admin.

## Roles
| | Admin | Technician |
|---|---|---|
| Day-to-day user tasks, mailboxes, message trace, security pages | ✓ | ✓ |
| Change protected accounts (admins, break-glass) | ✓ (with warning) | ✗ |
| Tenants marked admin-only | ✓ | hidden |
| Tenant Settings, Tenants, Portal users, Weekly digest, Audit log | ✓ | ✗ |

## When someone leaves
Remove them from **Portal users** (they're locked out on their next click) and from the Cloudflare Access policy.

## Seeing who's an admin in a client tenant
Users with an Entra admin role show a purple role tag (for example **🔒 Global Admin**) in the Users list, and the
**Admins** filter shows only them. The tenant's **Settings → Protected accounts** lists every admin with their roles,
plus PIM-eligible roles where the tenant has Entra ID P2.
