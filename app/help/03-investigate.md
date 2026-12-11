# Investigating a compromised account
<!-- group: Everyday tasks -->
## Compromised account (one button)
User page → **Compromised account…** (also on Investigate). Pick the steps, all on by default:
block sign-in, sign out everywhere, reset the password (shown once; must be changed at next sign-in), remove
suspicious inbox rules and mailbox forwarding, and remove any MFA methods added in the last 7 days that you tick.
In the same Exchange session the portal checks whether Microsoft blocked the account from sending (with an
**Unblock sending** button for after the clean-up) and lists the mail it sent in the last 48 hours, with a link to
those messages. Email-security events for the mailbox are listed too. Everything lands in a new **case**, so the
client's incident summary is half written already. Each step reports separately, so one failure doesn't hide the rest.

## Investigate
From a user's page click **Investigate**. Everything you need in one place:

- **Inbox rules**: attackers often add rules that delete or forward replies. Rules that forward, redirect or delete
  are highlighted. Remove anything the user didn't create.
- **MFA methods**: see the phone numbers and authenticator apps registered. Tick unfamiliar ones and
  **Remove selected (reset MFA)**. The user sets MFA up again at next sign-in.
- **Temporary Access Pass**: a one-time code that lets the user sign in and register MFA again without a password.
  Give it to them by phone, not email.
- **Recent sign-ins**: where and how they signed in, with failures and unusual countries easy to spot.
  Needs Entra ID P1 in that tenant (Business Premium includes it).

Also check the tenant's **Security** tab for external mail forwarding and the **Alerts** page for anything recent.
