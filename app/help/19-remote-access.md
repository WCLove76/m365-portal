# Signing in from anywhere
<!-- group: Admin -->
The portal is published at your Cloudflare address through a Cloudflare Tunnel, so no ports are open on your network.
There are two sign-ins:

1. **Cloudflare Access** checks you're on the allowed list, using your Microsoft account. Only addresses in the Access
   application's policy get through.
2. **The portal's own sign-in** (Microsoft, your tenant only) and its Portal users list decide your role.

Cloudflare's session lasts as long as the application's Session Duration (for example 24 hours). The portal signs you out
after a period of inactivity.

If Cloudflare ever locks you out, edit the Access application's Login methods and tick One-time PIN as a fallback.
