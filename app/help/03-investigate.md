# Investigating a compromised account
<!-- group: Everyday tasks -->
From a user's page click **Investigate**. Everything you need in one place:

- **Sign out everywhere + reset password**: the first thing to do if you think the account is compromised.
- **Inbox rules**: attackers often add rules that delete or forward replies. Rules that forward, redirect or delete
  are highlighted. Remove anything the user didn't create.
- **MFA methods**: see the phone numbers and authenticator apps registered. Tick unfamiliar ones and
  **Remove selected (reset MFA)**. The user sets MFA up again at next sign-in.
- **Temporary Access Pass**: a one-time code that lets the user sign in and register MFA again without a password.
  Give it to them by phone, not email.
- **Recent sign-ins**: where and how they signed in, with failures and unusual countries easy to spot.
  Needs Entra ID P1 in that tenant (Business Premium includes it).

Also check the tenant's **Security** tab for external mail forwarding and the **Alerts** page for anything recent.
