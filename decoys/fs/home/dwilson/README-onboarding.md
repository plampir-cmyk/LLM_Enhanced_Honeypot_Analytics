# meridian-portal ops onboarding

Welcome. This is the runbook for web-prod-03 (web-prod-03.corp.meridian-logistics.internal).

Stack: Ubuntu 20.04, nginx, PostgreSQL 12.17, Docker
24.0.7, Python 3.8.10.

Accounts you will use:
  - dwilson : interactive ops account (sudo)
  - svc-deploy      : pipeline-only, do not use interactively

First steps:
  1. Read ~/notes/handover.md.
  2. Skim the open tickets in ~/tickets/.
  3. Confirm you can reach the DB host 10.20.4.41 on 5432.

If something is on fire, page the on-call rotation before touching
deploy/rollout.sh.
