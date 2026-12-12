# Email domains
<!-- group: Tenant pages -->
Tenant → **Email domains** checks the DNS of every verified domain:

| Check | What it means |
|---|---|
| MX | Mail goes to Microsoft 365 |
| SPF | Lists who may send as the domain. Must include `spf.protection.outlook.com` and stay under 10 DNS lookups |
| DKIM | Signs outgoing mail. Needs two CNAME records and signing turned on in Exchange. Admins click **Get DNS records** (Exchange creates the keys, signing stays off) to see the two CNAMEs with Copy buttons and whether each is in DNS yet, then **Turn on DKIM signing** once they show up |
| DMARC | Tells other servers what to do with mail that fails SPF/DKIM. Aim for `p=quarantine` or `p=reject` |

Green is healthy, amber could be better, red needs fixing. Each line says what to change at the DNS host.

## URIports
If `URIPORTS_API_KEY` is set, each domain also shows DMARC report results from URIports (how much mail passed and
failed in the last days), so you can see whether it's safe to move DMARC to quarantine or reject.

## URIports

With `URIPORTS_API_KEY` set, admins see **Add to URIports** on any domain URIports doesn't monitor yet (it counts
toward your plan's domain limit). The portal also shows the DMARC TXT record to publish at `_dmarc`, with a Copy
button: it keeps the domain's current policy and adds your URIports report address to `rua=` (or starts a new
monitor-only record if there's none). Your report address is read from any domain that already reports to URIports;
set `URIPORTS_RUA` in the stack to choose it yourself.
