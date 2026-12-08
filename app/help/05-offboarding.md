# Offboarding a user
<!-- group: Everyday tasks -->
From a user's page click **Offboard**. Every step is a checkbox, pre-ticked with the usual choices:

1. Block sign-in, sign out everywhere, reset the password to a random one nobody knows.
2. Convert the mailbox to a **shared mailbox** (keeps the mail with no license, up to 50 GB).
3. Give someone (the manager by default) Full Access to the mailbox, forward new mail, or set an automatic reply.
4. Hide from the address book.
5. Remove from all groups, Teams and distribution lists.
6. Remove licenses. Licenses are kept automatically if the mailbox is over 50 GB, on hold, or didn't convert, so no mail is lost.
7. Copy their OneDrive to a SharePoint library (only if set up, see below).

The result page shows what worked and what didn't, and everything goes to the audit log.

## Keeping OneDrive files
You have two options:

- **Microsoft's retention (no setup):** when you delete the user, Microsoft keeps the OneDrive for the retention period
  (SharePoint admin center → Settings → OneDrive retention, default 30 days, up to 10 years) and gives the manager access.
  **Cost warning:** a OneDrive that's been unlicensed for more than 93 days is archived and billed at $0.05/GB per month
  through an Azure subscription, plus $0.60/GB to open it again. Without billing set up Microsoft may delete it after a year.
- **Copy to a SharePoint library (portal feature):** copies the files into a library you choose, where they count against
  normal SharePoint storage with no extra fee. It needs the `Files.ReadWrite.All` and `Sites.ReadWrite.All` permissions,
  which give the portal access to every file in the tenant, so it's off until you add them. Choose the target library in
  **Settings → OneDrive archive**.
