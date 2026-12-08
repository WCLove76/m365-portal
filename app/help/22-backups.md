# Backups
<!-- group: Admin -->
## What to keep safe
| What | Where | Backed up how |
|---|---|---|
| Code | GitHub | Already safe |
| Database: tenants, settings, protected accounts, portal users, baseline exceptions, audit log, trend history | `portal.db` in the Docker volume | **Nightly backup** (below) |
| Stack settings (`SESSION_SECRET`, `CLIENT_ID`, `TUNNEL_TOKEN`, API keys) | Portainer stack environment variables | Copy them into your password manager once |
| Certificate key | `certs` folder on the server | **Don't back up.** If lost, make a new certificate and upload the .crt to the app registration |

## Nightly database backup
Every night after 2 AM the portal copies its database to `/backups` in the container and deletes copies older than
30 days. **⚙ Admin → Backups** shows the files and has **Back up now**. If a backup fails, admins see a warning on the dashboard.

To put the backups on the server's disk (so your server backup picks them up), run this once on the server as your
normal user:

```
mkdir -p ~/m365-portal/backups
chmod 700 ~/m365-portal/backups
```

Then in Portainer add the stack variable `BACKUP_DIR=/home/wayne/m365-portal/backups` and redeploy. Without it, backups go
to a Docker volume called `portal-backups`, which survives redeploys but not a lost server.

The backups contain the audit log and tenant list but no passwords, tokens or keys.

## Restoring
1. Stop the stack in Portainer.
2. Copy the backup over the live database (the volume name may have the stack name in front; `docker volume ls` shows it):
   ```
   sudo docker run --rm -v m365-portal_portal-data:/data -v ~/m365-portal/backups:/b alpine \
     cp /b/portal-2026-12-01.db /data/portal.db
   ```
3. Start the stack.
