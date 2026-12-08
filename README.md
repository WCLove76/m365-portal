# M365 Portal

A small self-hosted portal for managing client Microsoft 365 tenants from one place.

**Status:** step 1 (foundations) — portal sign-in, client tenant onboarding with admin consent, connection test, audit log.

## Roadmap
1. **Foundations** — sign-in, tenant connections, Docker deployment. ✅
2. **User management** — create, disable, delete, reset password, revoke sessions, licenses, and a user data check for CodeTwo signature fields.
3. **Exchange tasks** — message trace, convert to shared mailbox, and similar.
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
