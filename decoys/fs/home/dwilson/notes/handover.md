# Handover notes - web-prod-03

Owner: David Wilson (dwilson)
Last updated: 2024-03-06

## What this box does
Runs the meridian-portal web frontend (2.4.1) behind nginx
1.18.0. App talks to PostgreSQL 12.17 on
10.20.4.41. Deploys come in from the CI pipeline as the svc-deploy account.

## Day-to-day
* Logs: /var/log/nginx/ and /var/log/meridian-portal/
* Restart app: `docker restart meridian-portal-app`
* Restart web: `sudo systemctl restart nginx`
* Config lives in /var/www/meridian-portal/config and deploy/

## Gotchas
* The nightly pg_dump is touchy under load - see OPS-4471.
* Don't bump the DB pool past 12 without checking max_connections.
* release.env holds deploy-time settings; real secrets come from the vault,
  the file only has placeholders.

## Open items
* OPS-4488: 502s on /api/track after the 2.4.1 deploy. Still investigating.
