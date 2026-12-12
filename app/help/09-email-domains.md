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
