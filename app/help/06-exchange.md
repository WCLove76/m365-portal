# Mailboxes and messages
<!-- group: Everyday tasks -->
## Messages (what happened to an email)
Tenant → **Messages**. Search by sender, recipient, subject or Message-ID (from the message headers), up to 10 days
back. The portal searches Exchange message trace and the tenant's email-security product (Proofpoint or Check Point)
at the same time and joins the results on the Message-ID, so each email shows once with:

- **What happened**, in plain English: for example "Proofpoint quarantined it as phishing, so it never reached
  Microsoft 365" or "Exchange delivered it to the Junk Email folder for amy@…".
- **Outcome** tag: Link clicked, Held by Proofpoint / Check Point, Failed, Microsoft quarantine, Junk / spam,
  Flagged but delivered, Delivered.

Click a subject to open its **timeline**: the email-security scan, each Exchange step (received, spam filter, transport
rules, delivered or failed) for the first 5 recipients, link clicks and release requests, in time order. From there
you can open it in Email security, release it in the product's console, or list other mail from the same sender.

On the **Email security** tab, every message and event has a **Trace** link that opens the same timeline.

**Check Point clients:** Check Point's inline "Protect" step sends each message out to Check Point and gets it back
as a second copy. Message trace shows the outbound copy as "Delivered" to an outside server; the portal labels it
**Sent to Check Point** and shows the returned copy's real result instead. (Proofpoint clients aren't affected.)

**Who else got it** (button on the timeline and on Email security messages): every copy from the same sender
address, anyone at the sender's domain, or the same subject from any sender, with each recipient's Exchange status,
whether the email-security product held it, and who clicked a link. Tick **Also check my other clients** to search
every other client's email-security product too (and their message trace if you tick that, about 20 seconds per
client). Technicians only see clients they're allowed to see.

**Cases** (Messages → Cases): when something real happens, click **Save to case** on a timeline or a "Who else
got it" result. A case keeps those results as they were at that moment, your notes (tick a note to include it for
the client), and three short client-facing fields: What happened, What we did, Recommendations. **Incident summary
for the client** prints those, the email and who received it as a clean page you can save as PDF. Internal notes and
the detailed timeline stay out of it. Anyone can open, note and close cases; only admins can delete one.

**Nothing found?** Neither Exchange nor the product saw it. Usually it was never sent (ask for the bounce message),
Proofpoint refused it at the door (blocked senders and rejected connections only show in the Proofpoint console log
search), it's older than the time range, or it's only minutes old (trace lags a little).

**Limits:** Proofpoint's API only reports mail it flagged, so clean mail shows from Exchange alone. The portal keeps
30 days of Proofpoint threats; message trace covers 10 days.

## On a user's Mailbox section
- **Mailbox permissions**: give Full Access (with "Show in their Outlook automatically"), Send As or Send on Behalf, and remove them.
- **Automatic reply (out of office)**: on, off, or scheduled between two dates, with separate messages for people inside and outside the company.
- **Calendar sharing**: give someone access to this person's calendar (from "can see when I'm busy" up to "can edit"), or change and remove it.
- **Convert to shared / regular**: a shared mailbox needs no license if it's under 50 GB.

Exchange actions run through Exchange Online PowerShell, so they take 10 to 30 seconds. The page shows a spinner while it works.
