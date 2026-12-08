# M365 Portal

A small self-hosted portal for managing client Microsoft 365 tenants from one place.

**Status:** steps 1–3 done — sign-in, tenant onboarding, user management, user data check, message trace and shared mailbox conversion.

## Roadmap
1. **Foundations** — sign-in, tenant connections, Docker deployment. ✅
2. **User management** — create, edit, block, delete, reset password, sign out everywhere, licenses, and a user data check for CodeTwo signature fields. ✅
3. **Exchange tasks** — message trace with per-message details, convert to shared (with optional block sign-in and license removal) and back. Runs through PowerShell (ExchangeOnlineManagement) inside the container. ✅
4. **Safety and polish** — confirmations, roles, richer audit log.

## How it connects
- One **multi-tenant app registration** lives in your MSP tenant. Each client's Global Admin approves it once (admin consent).
- The portal then talks to each tenant separately using app-only tokens signed with a **certificate** (no client secrets).
- You and your tech sign in to the portal with your own MSP accounts, so your tenant's MFA and Conditional Access apply. Only accounts listed in `ALLOWED_USERS` get in.
- Every sign-in and change is written to the audit log.

See [docs/SETUP.md](docs/SETUP.md) to get it running.

## Local development
```sh
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # fill in, set DATA_DIR=./data and CERT_PATH/KEY_PATH=./certs/...
uvicorn app.main:app --reload --port 8080
```
