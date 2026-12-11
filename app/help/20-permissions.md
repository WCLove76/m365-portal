# App permissions reference
<!-- group: Admin -->
The portal uses one app registration in your tenant, signed in with a certificate. Each client consents to it once.
All are **Microsoft Graph → Application** permissions unless noted.

| Permission | Used for |
|---|---|
| User.ReadWrite.All, User-PasswordProfile.ReadWrite.All, User.RevokeSessions.All | Users, password resets, sign-out |
| LicenseAssignment.ReadWrite.All, Organization.Read.All | Licenses and tenant info |
| Directory.Read.All | Groups, roles, managers |
| GroupMember.ReadWrite.All | Adding/removing group and Teams members |
| AuditLog.Read.All | Sign-ins, MFA registration, alerts |
| Policy.Read.All | Security defaults and Conditional Access (read) |
| IdentityRiskyUser.ReadWrite.All | Risky users and Dismiss (Entra ID P2) |
| SecurityEvents.Read.All | Secure Score |
| Application.ReadWrite.All, DelegatedPermissionGrant.ReadWrite.All, AppRoleAssignment.ReadWrite.All | App consents: disable an app or remove its permissions (listing works without them) |
| ServiceHealth.Read.All, ServiceMessage.Read.All | Service health page and Microsoft incidents alert |
| UserAuthenticationMethod.ReadWrite.All | MFA reset, Temporary Access Pass |
| RoleManagement.Read.Directory (optional) | PIM-eligible admin roles in Settings → Protected accounts (Entra ID P2) |
| SharePointTenantSettings.Read.All | Sharing tab: settings |
| AuditLogsQuery-SharePoint.Read.All, AuditLogsQuery-OneDrive.Read.All | Sharing tab: activity |
| Files.ReadWrite.All, Sites.ReadWrite.All (optional) | OneDrive copy at offboarding. Gives access to every file, so only add if you use it |
| Exchange.ManageAsApp (Office 365 Exchange Online) | Exchange tasks |

Plus, in each client tenant, the app needs the **User Administrator** and **Exchange Administrator** roles.

After adding a permission: grant admin consent in your tenant, then **Re-consent** each client on the Tenants page.
