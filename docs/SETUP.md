# Setup

About 20 minutes the first time, then about 3 minutes per client tenant.

## 1. Create the certificate
The portal proves who it is to Microsoft with a certificate instead of a password. You need two files: `portal.crt` (public, uploaded to Entra) and `portal.key` (private, stays on your machine).

**Windows with Docker Desktop** (no OpenSSL install needed, it runs in a throwaway container). In PowerShell:
```powershell
New-Item -ItemType Directory -Force C:\m365-portal\certs | Out-Null
docker run --rm -v C:/m365-portal/certs:/certs alpine/openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 730 -subj "/CN=M365 Portal" -keyout /certs/portal.key -out /certs/portal.crt
Get-ChildItem C:\m365-portal\certs
```
Then set `CERTS_DIR=C:/m365-portal/certs` in your stack's environment variables.

**Linux Docker host (e.g. Ubuntu Server):** on the server, run the following. Keep the certs under your home folder: Docker installed as a snap (the Ubuntu Server installer's option) can't see `/opt`.
```sh
mkdir -p ~/m365-portal/certs && cd $HOME/m365-portal/certs
sudo openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 730 \
  -subj "/CN=M365 Portal" -keyout portal.key -out portal.crt
sudo chown 1000:1000 portal.key && sudo chmod 600 portal.key   # the container runs as uid 1000
```
Lock the private key down so only your account (which the container runs as, uid 1000) can read it:
```bash
id -u                     # should print 1000; if not, tell Claude
chmod 700 ~/m365-portal/certs
chmod 600 ~/m365-portal/certs/portal.key
chmod 644 ~/m365-portal/certs/portal.crt
```
The Dashboard warns admins if the key is readable by anyone else.

Set `CERTS_DIR` to the full path, e.g. `/home/you/m365-portal/certs` in the stack's environment variables. To get `portal.crt` onto your PC for uploading to Entra, from PowerShell on the PC: `scp you@server:/home/you/m365-portal/certs/portal.crt C:\temp\portal.crt`

The certificate is valid for 2 years and the dashboard shows the expiry date. Never commit or share `portal.key`. If it leaks, delete the certificate from the app registration and make a new one.

## 2. Create the app registration (in your MSP tenant)
In the [Entra admin center](https://entra.microsoft.com) → **App registrations** → **New registration**:
- **Name:** `M365 Portal`
- **Supported account types:** *Accounts in any organizational directory (Multitenant)*
- **Redirect URI:** platform **Web**, `http://localhost:8080/auth/callback`

After it's created:
1. **Authentication** → add a second Web redirect URI: `http://localhost:8080/tenants/consent-callback`.
   If you later put the portal behind a hostname, add the same two paths for that URL and update `BASE_URL`.
2. **Certificates & secrets** → **Certificates** → upload `certs/portal.crt`.
3. **API permissions** → **Add a permission**:
   - **Microsoft Graph → Delegated:** `User.Read` (already there by default)
   - **Microsoft Graph → Application:**
     - `User.ReadWrite.All` (create, update, disable, delete users)
     - `User-PasswordProfile.ReadWrite.All` (reset passwords)
     - `User.RevokeSessions.All` (sign users out everywhere)
     - `LicenseAssignment.ReadWrite.All` (assign and remove licenses)
     - `Organization.Read.All` (tenant info and license counts)
     - `Directory.Read.All` (groups, roles, managers)
     - `AuditLog.Read.All` (last sign-in times, MFA registration)
     - `Policy.Read.All` (security defaults and Conditional Access, read-only)
     - `IdentityRiskyUser.ReadWrite.All` (view and dismiss risky users, needs Entra ID P2)
     - `SecurityEvents.Read.All` (Secure Score)
     - `GroupMember.ReadWrite.All` (add and remove group and Teams members)
     - `UserAuthenticationMethod.ReadWrite.All` (view and reset MFA methods, Temporary Access Pass)
     - `SharePointTenantSettings.Read.All`, `AuditLogsQuery-SharePoint.Read.All` and `AuditLogsQuery-OneDrive.Read.All`
       (Sharing tab: tenant sharing settings and sharing events from the audit log; no access to file contents)
     - `Application.ReadWrite.All`, `DelegatedPermissionGrant.ReadWrite.All` and `AppRoleAssignment.ReadWrite.All`
       (App consents: disable a third-party app or remove its permissions; listing works without them)
     - `ServiceHealth.Read.All` and `ServiceMessage.Read.All` (Service health page: Microsoft incidents and message center)
     - Optional, only for the OneDrive archive in offboarding: `Files.ReadWrite.All` and `Sites.ReadWrite.All`
       (copy a leaver's OneDrive into a SharePoint library). This lets the app read and write every file in the tenant,
       so skip it if you don't use that feature.
   - **APIs my organization uses → Office 365 Exchange Online → Application:**
     - `Exchange.ManageAsApp` (Exchange tasks in step 3)

   All permissions are requested up front so each client only has to consent once.
   You don't need to grant consent in your own tenant unless you also want to manage it as a client.
4. From **Overview**, copy the **Application (client) ID** and **Directory (tenant) ID**.

## 3. Configure and run
```sh
cp .env.example .env
```
Fill in `HOME_TENANT_ID`, `CLIENT_ID`, `ALLOWED_USERS`, and a random `SESSION_SECRET`.

**Portainer:** Stacks → Add stack → *Repository*, point it at this GitHub repo (Portainer needs a personal access token for a private repo), compose path `docker-compose.yml`. Add the values from `.env` under **Environment variables**, including `CERTS_DIR` pointing at the folder from step 1.

**Plain Docker:** `docker compose up -d --build`

Open http://localhost:8080 and sign in.

## 4. Add each client tenant
1. **Tenants** → enter the client name and domain → **Add and grant consent**.
2. Microsoft's consent page opens. Sign in as that client's **Global Admin** (a private window helps) and accept.
3. You land on the tenant page, which shows the org name, user count and licenses if everything worked.

Then, in **the client's** Entra admin center → **Roles and administrators**, assign these roles to the **M365 Portal** enterprise app:
- **User Administrator** — required for password resets and some user changes.
- **Exchange Administrator** — required for message trace and mailbox conversion. Role changes can take up to an hour to apply in Exchange.

(Search for the app by name under *Select member(s)*.)

## Notes
- The portal binds to `127.0.0.1:8080` only. Before reaching it from other machines, put it behind a reverse proxy with HTTPS and switch `BASE_URL` to the `https://` address.
- The SQLite database (tenants and audit log) lives in the `portal-data` Docker volume. Back it up if you care about the audit history.
- To roll the certificate: run `scripts/new-cert.sh` again, upload the new `.crt` to the app registration, restart the container, then delete the old certificate in Entra. Clients don't need to re-consent.

## Adding staff
`ALLOWED_USERS` holds the portal admins (you). Add technicians in the portal under **Portal users**; they sign in with their own MSP account.
Technicians can't see tenants marked **Admins only** (set this on your own tenant) and can't change protected accounts:
anyone holding an Entra admin role in that tenant, plus the accounts you list in the tenant's Settings.
