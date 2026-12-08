# Remote access with Cloudflare Tunnel + Access

Reach the portal from anywhere over HTTPS **without opening any firewall ports**.
Cloudflare Access checks who you are *before* the portal's own Microsoft sign-in, so the portal is never exposed to the open internet.

You need a domain whose DNS is on Cloudflare (a separate cheap domain just for the portal is fine). Example below: `portal.example.com`.

## 1. Create the tunnel
1. In the [Cloudflare dashboard](https://dash.cloudflare.com) open **Zero Trust** (pick the Free plan if asked).
2. **Networks → Tunnels → Create a tunnel → Cloudflared**. Name it `m365-portal`.
3. On the install screen, copy the **token** (the long string after `--token`). You don't need to install anything; the stack runs the connector.
4. **Public hostname**: subdomain `portal`, domain `example.com`, service type **HTTP**, URL `portal:8080`. Save.

## 2. Put Cloudflare Access in front (do this before using it)
1. Zero Trust → **Access → Applications → Add an application → Self-hosted**.
2. Application domain: `portal.example.com`. Session duration: 24 hours.
3. Policy: **Allow**, include **Emails** → your address and your tech's address.
4. Login method: **One-time PIN** works with no setup. Better: add **Microsoft Entra ID** under *Settings → Authentication* and use that, so it's the same account and MFA.

## 2b. Sign in to Cloudflare with Microsoft (recommended)
So Cloudflare uses your Microsoft account, MFA and Conditional Access instead of a one-time PIN.
1. Find your team name: Zero Trust → **Settings** → Team name and domain (`<team>.cloudflareaccess.com`).
2. In Entra (your tenant) → **App registrations** → **New registration**: name `Cloudflare Access`, single tenant,
   Redirect URI (Web) `https://<team>.cloudflareaccess.com/cdn-cgi/access/callback`. Register.
3. Copy the **Application (client) ID** and **Directory (tenant) ID**. **Certificates & secrets** → New client secret
   (24 months; put a reminder in your calendar, sign-in breaks when it expires). Copy the **Value**.
4. **API permissions** → Microsoft Graph → Delegated: `openid`, `email`, `profile`, `offline_access`, `User.Read`
   → **Grant admin consent**. (Cloudflare also lists `Directory.Read.All` and `GroupMember.Read.All`; only needed if you
   use Entra groups in Access rules.)
5. Cloudflare Zero Trust → **Integrations → Identity providers → Add new → Azure AD**. Paste the client ID, secret and
   tenant ID. Save, then **Test**.
6. Zero Trust → **Access → Applications** → the portal app → **Login methods**: untick "Accept all available identity
   providers", tick only **Azure AD**, and turn on **Instant Auth** (skips the picker). Save.
7. Optional but good: in Entra → Conditional Access, a policy for the **Cloudflare Access** app requiring MFA
   (and a compliant device, if you use Intune).
8. Keep your Access policy's Include rule as your two email addresses.

Test from a private browser window: you should go straight to Microsoft, then to the portal.

## 3. Tell Microsoft about the new address
In the Entra admin center → App registrations → M365 Portal → **Authentication**, add two Web redirect URIs:
- `https://portal.example.com/auth/callback`
- `https://portal.example.com/tenants/consent-callback`

Keep the `localhost` ones too if you want the SSH tunnel as a backup.

## 4. Update the stack
In Portainer, add or change these environment variables and **Pull and redeploy**:
- `BASE_URL` = `https://portal.example.com`
- `TUNNEL_TOKEN` = the token from step 1
- `COMPOSE_PROFILES` = `tunnel`

Then browse to `https://portal.example.com`. You should see Cloudflare's sign-in first, then the portal's.

**If the tunnel container doesn't start** (some Portainer versions ignore `COMPOSE_PROFILES`), delete the `profiles: ["tunnel"]` line from `docker-compose.yml` and redeploy.

## Notes
- With `BASE_URL` on https, cookies are marked Secure and browsers are told to always use HTTPS.
- The SSH tunnel (`http://localhost:8080`) stops working while `BASE_URL` is the https address, because the portal only accepts requests from its own address. Switch `BASE_URL` back if you ever need it.
- Remove someone's access in two places: Cloudflare Access policy and Portal users.
