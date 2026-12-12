# Baseline
<!-- group: Tenant pages -->
The baseline is your standard security configuration, checked against every tenant. **Baseline** in the top bar shows a
grid of all tenants × all checks; a tenant's **Baseline** tab shows the detail.

Checks include MFA, legacy authentication blocked, number of Global Admins, user consent to apps, admin consent
workflow, who can register apps, agent identity blueprints and tenants, guest invites and guest access, unified and mailbox audit logging,
automatic external forwarding blocked, SMTP AUTH off, external sender tag, and modern authentication.

- **Standard** (Baseline page): choose which checks are part of your standard.
- **Exceptions** (tenant Baseline tab): mark a check as an accepted exception for that client, with a note, so it stops
  counting against them.
- **Fix**: where the setting lives in Exchange, admins get a one-click fix. Every failing check also has a **How to
  fix** button that opens step-by-step instructions (what to check first, where to click, PowerShell, Microsoft's page):
  see [How to fix baseline items](/help/baseline-fixes).

The dashboard shows each tenant's baseline score, and drift (a tenant that used to pass and now fails) shows up there.
