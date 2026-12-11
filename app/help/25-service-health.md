# Service health
<!-- group: Monitoring -->
**Service health** in the top bar shows Microsoft's own status for every connected tenant on one page.

- **Issues**: open incidents (outages, degradations) and advisories, worst first. Each shows the service, status,
  when it started and which tenants report it; click one for the impact and Microsoft's latest update. Services that
  aren't fully healthy are listed at the top.
- **Message center**: Microsoft's posts from the last 30 days (upcoming changes, retirements, new features). Filter by
  category, service, **Action required** (posts with a deadline) or **Major changes**. A post that appears in several
  tenants is shown once, with the tenants listed.

Pick a tenant at the top to see only that tenant. Data is kept for 30 minutes; **Refresh** gets it live.

**Microsoft incidents alert** (Alerts page): alerts once per new incident, not per tenant. It's off by default,
since Microsoft posts incidents often; tick it on the Alerts page if you want them.

Needs `ServiceHealth.Read.All` and `ServiceMessage.Read.All` on the portal's app registration, then **Re-consent**
each tenant. Until then the page says which permission is missing.
