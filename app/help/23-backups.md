# Backups
<!-- group: Admin -->
## What to keep safe
| What | Where | Backed up how |
|---|---|---|
| Code | GitHub | Already safe |
| Database: tenants, settings, protected accounts, portal users, baseline exceptions, audit log, trend history | `portal.db` in the Docker volume | **Nightly backup** to the server and the NAS (below) |
| Stack settings (`SESSION_SECRET`, `CLIENT_ID`, `TUNNEL_TOKEN`, API keys) | Portainer stack environment variables | Copy them into your password manager once |
| Certificate key | `certs` folder on the server | **Don't back up.** If lost, make a new certificate and upload the .crt to the app registration |

## Nightly database backup
Every night after 2 AM the portal copies its database to `backups/` in its data volume and to the NAS, and deletes copies
older than 30 days in both places. **⚙ Admin → Backups** lists both and has **Back up now**. If a backup or the NAS copy
fails, admins see a warning on the dashboard. A NAS that's down never stops the copy on the server.

## Setting up the NAS (same way as finance-tracker)
1. On the NAS, create a folder (for example `backups/m365-portal`) and use a NAS user that can write to it.
2. In Portainer → Stacks → the portal stack → Environment variables, add:
   - `NAS_SHARE` = `//<NAS IP>/backups/m365-portal`
   - `NAS_USER` and `NAS_PASSWORD` (avoid commas in the password)
3. Pull and redeploy, then press **Back up now** and check the file shows under "On the NAS".

Docker mounts the share when the container starts, so the NAS must be reachable then. Docker saves the share options the
first time; to change them later, remove the stack, delete the `…_nas-backups` volume under Portainer → Volumes (only
that one), and deploy again.

The backups contain the audit log and tenant list but no passwords, tokens or keys.

## Restoring
1. Stop the stack in Portainer.
2. Copy the backup you want over the live database (volume names have the stack name in front; `docker volume ls` shows them):
   ```
   sudo docker run --rm -v m365-portal_portal-data:/data alpine \
     cp /data/backups/portal-2026-12-01.db /data/portal.db
   ```
   To restore from the NAS instead, copy the file from the NAS into the data volume's `backups` folder first.
3. Start the stack.
