# Setup

About 20 minutes the first time, then about 3 minutes per client tenant.

## 1. Create the certificate
On the machine that will run the portal, in the repo folder:
```sh
./scripts/new-cert.sh
sudo chown 1000:1000 certs/portal.key   # the container runs as uid 1000
```
This creates `certs/portal.crt` (public, upload to Entra) and `certs/portal.key` (private, never commit or share). It is valid for 2 years; the dashboard shows the expiry date.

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
     - `AuditLog.Read.All` (last sign-in times)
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

**Portainer:** Stacks → Add stack → *Repository*, point it at this GitHub repo (Portainer needs a personal access token for a private repo), compose path `docker-compose.yml`. Add the values from `.env` under **Environment variables**, and make sure the `certs` folder exists on the host next to the compose file (or change the volume to an absolute host path such as `/opt/m365-portal/certs:/certs:ro`).

**Plain Docker:** `docker compose up -d --build`

Open http://localhost:8080 and sign in.

## 4. Add each client tenant
1. **Tenants** → enter the client name and domain → **Add and grant consent**.
2. Microsoft's consent page opens. Sign in as that client's **Global Admin** (a private window helps) and accept.
3. You land on the tenant page, which shows the org name, user count and licenses if everything worked.

Then, in **the client's** Entra admin center → **Roles and administrators**, assign these roles to the **M365 Portal** enterprise app:
- **User Administrator** — required for password resets and some user changes.
- **Exchange Administrator** — required for step 3 Exchange tasks.

(Search for the app by name under *Select member(s)*.)

## Notes
- The portal binds to `127.0.0.1:8080` only. Before reaching it from other machines, put it behind a reverse proxy with HTTPS and switch `BASE_URL` to the `https://` address.
- The SQLite database (tenants and audit log) lives in the `portal-data` Docker volume. Back it up if you care about the audit history.
- To roll the certificate: run `scripts/new-cert.sh` again, upload the new `.crt` to the app registration, restart the container, then delete the old certificate in Entra. Clients don't need to re-consent.
