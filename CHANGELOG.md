# Changelog

The version shows next to "M365 Portal" in the header and at `/healthz`.

## 0.3.2
- Clicking a tenant opens its Users list. Licenses moved to their own link in the tenant menu.

## 0.3.1
- Version number in the header and `/healthz`.
- Compose `pull_policy: build` so Portainer's *Pull and redeploy* always rebuilds the image.

## 0.3.0 — Exchange tasks
- Message trace with per-message details.
- Mailbox panel on user pages; convert to shared (optionally block sign-in and remove licenses) and back.

## 0.2.x — User management
- Users: list, create, edit, reset password, sign out everywhere, block/allow, delete, licenses.
- Per-tenant settings: billing type (CSP/direct), user data check with required fields and "must be exactly" values.
- Buy-more flow when a license has no free seats.

## 0.1.0 — Foundations
- Portal sign-in, tenant onboarding with admin consent, audit log, Docker deployment.
