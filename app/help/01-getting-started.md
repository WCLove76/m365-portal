# Getting around the portal
<!-- group: Basics -->
The portal manages your clients' Microsoft 365 tenants from one place. Everything you do goes through Microsoft's
own APIs, and every change is written to the **Audit log** with your name.

## The top bar
- **Dashboard**: every tenant on one page, with findings, users without MFA, risky users, email DNS problems,
  unused license seats, baseline score and Secure Score. Click a tenant to open it.
- **Alerts**: admin sign-ins, new admin roles, app consents, risky users and new external forwarding, across all tenants.
- **Baseline**: your security standard, checked against every tenant.
- **Help**: this guide.
- **Jump to tenant**: opens the same page for another client, so going from one tenant's Security tab to the next is one click.
- **⚙ Admin** (admins only): Tenants, Portal users, Weekly digest, Audit log.

## Inside a tenant
Each tenant has a row of tabs: Users, New user, Message trace, Security, Sharing, Email domains, Baseline,
Licenses, Data check (if turned on) and Settings (admins only). The **?** at the end of the row opens the help
article for the page you're on.

## Live data and saved data
Most pages read live from Microsoft, which can take a few seconds; a blue bar at the top shows it's working.
Slow pages (Security, Email domains, Sharing settings, Licenses) open from saved results and show
**Last updated …** with a **Refresh now** link. Saved results refresh in the background every 4 hours, and any change
you make in a tenant marks its saved results out of date so you never see stale data after a fix.

## Buttons
Grey outlined buttons are normal actions. Red outlined buttons change or remove something and always ask you to confirm.
The solid red button (Delete user) is the only one that can't be undone.

## Finding your way around
Hover over any tab for a one-line description. Tabs with more than one page (Users, Licenses, Messages,
Security) show a second row with those pages, so everything in a section is one click away. The **?** at the
right of the tab bar opens help for the page you're on.

## Scheduled checks
Security findings, email domains, email security and the baseline refresh every 4 hours. Slower checks re-run
overnight for every tenant: inbox rule scan, sharing activity, app consents, app registrations, guest review and license
waste daily, shared mailboxes weekly. Admins change what runs, how often and the start time in **⚙ Admin → Scheduled
checks**, which also shows each tenant's last run (and why one failed) and has **Run now**.
