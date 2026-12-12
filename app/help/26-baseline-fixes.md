# How to fix baseline items
<!-- group: Tenant pages -->
One section per baseline check: what to check first, how to change it, and Microsoft's own page. Where the portal has
a **Fix it** button (Exchange settings), that's the quickest way; the manual steps are here too. Sign in to each admin
center as an admin of the **client's** tenant (or use GDAP from Partner Center). After a change, click **Re-check now**
on the tenant's Baseline tab; Exchange changes can take up to an hour to show.

<a id="mfa"></a>
## MFA required for everyone
**Before you change it:** make sure every user can register MFA (Authenticator app or phone). People without it will be
asked to set it up at next sign-in. Have your break-glass account excluded from any Conditional Access policy.

**Small tenants without Entra ID P1 (Business Standard/Basic):** turn on Security defaults.
1. entra.microsoft.com → **Identity → Overview → Properties** → **Manage security defaults**.
2. Set **Security defaults** to **Enabled** → Save.

**Tenants with P1 (Business Premium, E3/E5):** use Conditional Access instead (Security defaults must be off).
1. entra.microsoft.com → **Protection → Conditional Access → Policies → New policy** (or **Create new policy from
   templates → Require multifactor authentication for all users**).
2. Users: **All users**, exclude your break-glass account. Target resources: **All resources**.
3. Grant: **Require multifactor authentication**. Start in **Report-only**, check sign-in logs for a few days, then **On**.

Microsoft: [Security defaults](https://learn.microsoft.com/entra/fundamentals/security-defaults) ·
[Require MFA for all users](https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-mfa-strength)

<a id="legacy_auth"></a>
## Legacy sign-in blocked
**Before you change it:** old copiers/scanners or apps using IMAP, POP or basic SMTP with a password will stop
working. Check **Entra → Sign-in logs**, filter **Client app** to the legacy ones, for the last 30 days.

- **Security defaults** on: already blocked, nothing to do.
- **With P1:** Conditional Access → **New policy from template → Block legacy authentication**, or build one: All users
  (exclude break-glass), All resources, Conditions → **Client apps**: *Exchange ActiveSync clients* and *Other clients*,
  Grant: **Block access**. Report-only first, then On.

Microsoft: [Block legacy authentication](https://learn.microsoft.com/entra/identity/conditional-access/policy-block-legacy-authentication)

<a id="ga_count"></a>
## 2 to 4 Global Admins
**Too few (1):** create a **break-glass** account: a cloud-only account on the onmicrosoft.com domain, very long
password kept in your password manager, Global Administrator, excluded from Conditional Access, not used day to day.

**Too many (5+):** remove Global Administrator from people who don't need it and give them a smaller role instead
(User Administrator, Exchange Administrator, Helpdesk Administrator).
1. entra.microsoft.com → **Identity → Roles & admins → Global Administrator**.
2. Select the person → **Remove assignments**; then add the smaller role from **Roles & admins**.

The portal's **Users** tab (filter **Admins**) and the Security page show who holds admin roles.

Microsoft: [Emergency access accounts](https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access)

<a id="user_consent"></a>
## Users can't consent to risky apps
**Before you change it:** users trying to sign in to a new third-party app will need an admin to approve it. Turn on
**Admin consent requests** (next check) at the same time so they can ask.
1. entra.microsoft.com → **Identity → Applications → Enterprise applications → Consent and permissions → User consent
   settings**.
2. Choose **Allow user consent for apps from verified publishers, for selected permissions** (recommended) or **Do not
   allow user consent** → Save.

Afterwards, review what's already been granted on the portal's **Security → App consents** page.

Microsoft: [Configure user consent](https://learn.microsoft.com/entra/identity/enterprise-apps/configure-user-consent)

<a id="admin_consent_workflow"></a>
## Admin consent requests on
1. entra.microsoft.com → **Identity → Applications → Enterprise applications → Consent and permissions → Admin consent
   settings**.
2. **Users can request admin consent to apps they are unable to consent to: Yes**.
3. Add yourself (or a group) as **reviewer**, turn on email notifications → Save.

Microsoft: [Configure the admin consent workflow](https://learn.microsoft.com/entra/identity/enterprise-apps/configure-admin-consent-workflow)

<a id="app_registration"></a>
## Users can't register apps
**Before you change it:** check **Security → App registrations** for apps users created; if a user still needs to
create apps, give them the **Application Developer** role instead.
1. entra.microsoft.com → **Identity → Users → User settings**.
2. **Users can register applications: No** → Save.

Microsoft: [Default user permissions](https://learn.microsoft.com/entra/fundamentals/users-default-permissions)

<a id="agent_blueprints"></a>
## Users can't register agent identity blueprints
An **agent identity blueprint** is Microsoft Entra Agent ID's template for AI agents: like an app registration, but for
agents. It holds the credentials, and the agents created from it sign in through it. Whoever creates one becomes its
owner and can manage its secrets and create agent identities without any admin role. Since **November 4, 2026**
ordinary users can create them unless an admin turns it off. A blueprint doesn't get company data on its own (that
still needs consent, see *Users can't consent to risky apps*), but it's the same kind of foothold as a user-registered
app.

**Before you change it:** turning it off doesn't remove blueprints people already made; look for them in Entra →
**Agent ID** (or App registrations). Someone who genuinely builds agents can be given the **Agent ID Developer** role.
1. entra.microsoft.com → **Entra ID → Users → User settings** (Default user role permissions).
2. **Users can register agent identity blueprints: No** → Save.

The portal reads this from Microsoft's beta API (the setting is new and not fully documented yet), so a tenant may show
"Microsoft doesn't report this setting for this tenant yet" until Microsoft rolls it out there.

<a id="tenant_creation"></a>
## Users can't create tenants
1. entra.microsoft.com → **Identity → Users → User settings**.
2. **Restrict non-admin users from creating tenants: Yes** → Save.

Microsoft: [Default user permissions](https://learn.microsoft.com/entra/fundamentals/users-default-permissions)

<a id="guest_invites"></a>
## Only admins invite guests
**Before you change it:** if the client shares files or Teams with outsiders a lot, users will have to ask an admin
(or someone with the Guest Inviter role) to invite people. Sharing a file by link in SharePoint/OneDrive still works
according to the Sharing settings.
1. entra.microsoft.com → **Identity → External Identities → External collaboration settings**.
2. **Guest invite settings: Only users assigned to specific admin roles can invite guest users** → Save.

Microsoft: [External collaboration settings](https://learn.microsoft.com/entra/external-id/external-collaboration-settings-configure)

<a id="guest_access"></a>
## Guests can't browse the directory
1. entra.microsoft.com → **Identity → External Identities → External collaboration settings**.
2. **Guest user access: Guest user access is restricted to properties and memberships of their own directory objects
   (most restrictive)** → Save.

Guests can still use the Teams and files shared with them. Review who's a guest on **Security → Guest review**.

Microsoft: [External collaboration settings](https://learn.microsoft.com/entra/external-id/external-collaboration-settings-configure)

<a id="audit_log"></a>
## Audit logging on
**Portal:** **Fix it** on the tenant's Baseline tab (admins).

**Manually:** purview.microsoft.com → **Solutions → Audit** → if there's a banner **Start recording user and admin
activity**, click it. Or in Exchange Online PowerShell:
`Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true`. It can take up to an hour to start.

Microsoft: [Turn auditing on or off](https://learn.microsoft.com/purview/audit-log-enable-disable)

<a id="mailbox_audit"></a>
## Mailbox auditing on
**Portal:** **Fix it** (admins).

**Manually** (Exchange Online PowerShell): `Set-OrganizationConfig -AuditDisabled $false`. Mailbox auditing is on by
default; this check fails only if someone turned it off for the whole organization.

Microsoft: [Manage mailbox auditing](https://learn.microsoft.com/purview/audit-mailboxes)

<a id="auto_forward"></a>
## Automatic external forwarding blocked
**Before you change it:** this stops *all* automatic forwarding to outside addresses, including legitimate ones (e.g.
a user forwarding to a personal phone). Check the **Mail forwarding** card on the Security page first, and move any
genuine need to a mail flow rule or a shared mailbox.

**Portal:** **Fix it** (admins).

**Manually:** security.microsoft.com → **Email & collaboration → Policies & rules → Threat policies → Anti-spam** →
**Anti-spam outbound policy (Default)** → Edit protection settings → **Automatic forwarding rules: Off - Forwarding is
disabled** → Save.

Microsoft: [Control automatic external email forwarding](https://learn.microsoft.com/defender-office-365/outbound-spam-policies-external-email-forwarding)

<a id="smtp_auth"></a>
## SMTP AUTH off
**Before you change it:** copiers, scanners and apps that send through `smtp.office365.com` with a username and
password will **stop sending**. Ask the client what scans to email; check sign-in logs for "Authenticated SMTP".

**Portal:** **Fix it** (admins) turns it off for the organization.

**Manually** (Exchange Online PowerShell):
`Set-TransportConfig -SmtpClientAuthenticationDisabled $true`.
To keep one scanner working, turn it back on just for its mailbox (or use **Security → Mail protocols** → tick
the scanner → *Allow SMTP AUTH*):
`Set-CASMailbox -Identity scanner@client.com -SmtpClientAuthenticationDisabled $false`.
Better long term: move the device to direct send or an SMTP relay connector. If a scanner must keep it, add a baseline
**Exception** with a note instead.

Microsoft: [Enable or disable SMTP AUTH](https://learn.microsoft.com/exchange/clients-and-mobile-in-exchange-online/authenticated-client-smtp-submission)

<a id="external_tag"></a>
## External sender tag in Outlook
**Portal:** **Fix it** (admins).

**Manually** (Exchange Online PowerShell): `Set-ExternalInOutlook -Enabled $true`. Outlook shows the **External** tag
within a day or two. To skip trusted partners: `Set-ExternalInOutlook -AllowList @{Add="partner.com"}`.

Microsoft: [Set-ExternalInOutlook](https://learn.microsoft.com/powershell/module/exchange/set-externalinoutlook)

<a id="modern_auth"></a>
## Modern authentication for Exchange
**Portal:** **Fix it** (admins).

**Manually:** admin.microsoft.com → **Settings → Org settings → Services → Modern authentication** → tick **Turn on
modern authentication for Outlook 2013 for Windows and later** → Save. Or in PowerShell:
`Set-OrganizationConfig -OAuth2ClientProfileEnabled $true`.

Microsoft: [Enable or disable modern authentication](https://learn.microsoft.com/exchange/clients-and-mobile-in-exchange-online/enable-or-disable-modern-authentication-in-exchange-online)
