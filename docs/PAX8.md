# Pax8 seat purchasing

When a CSP client runs out of a license, the portal can add a seat to their Pax8 subscription for you.

1. In Pax8: **Settings → Integrations / API credentials** (the "Partner API" app), create a client ID and secret.
   Keep the secret safe: it can place orders.
2. Add to the stack's environment variables, then Pull and redeploy:
   - `PAX8_CLIENT_ID`
   - `PAX8_CLIENT_SECRET`
3. For each CSP client: tenant **Settings → Pax8**, pick their Pax8 company (the portal suggests one with the same name) and Save.

Now, when you assign a license with no free seats, the "Waiting for license seats" panel shows **Add 1 seat via Pax8** (portal admins only; technicians are told to ask an admin).
It finds the client's active Pax8 subscription for that exact Microsoft SKU, raises the quantity by one, and logs it in the audit log.
Microsoft usually shows the new seat within a few minutes; then click **Retry license**.

**NCE note:** on annual/monthly NCE subscriptions, an added seat is committed for the rest of the term. Decreases are only possible within 7 days of the change.
