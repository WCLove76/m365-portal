# Managing users
<!-- group: Everyday tasks -->
Open a tenant → **Users**. Search by name or address, filter by status, and click a person to open their page.

## On a user's page
| Section | What you can do |
|---|---|
| Actions | Reset password (random or your own, optionally "must change at next sign-in"), Sign out everywhere, Block or Allow sign-in, Investigate, Offboard |
| Mailbox | Mailbox type and size, who has access, out-of-office, calendar sharing, convert to shared |
| Licenses | Tick or untick licenses and Save. Group-assigned licenses are shown but can only be changed in the group |
| Groups and Teams | See memberships, remove, or **Add to groups…** (search and tick several) |
| Profile | Name, job title, department, phones, office, company, manager |
| Delete user | Soft delete (recoverable for 30 days in Entra) |

## Protected accounts
Admins, break-glass accounts and anything listed under the tenant's **Settings → Protected accounts** can't be
changed by technicians, and admins get an extra warning. This stops someone resetting a Global Admin by accident.

## Sign out everywhere
Revokes every session and refresh token. Outlook, Teams and phones ask the user to sign in again within about an hour
(sometimes sooner). Use it together with a password reset when an account may be compromised. The
**Investigate** page does both in one click.
