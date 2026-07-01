"""Generate the decoy filesystem, the artefact inventory, and generation notes.

The decoys are the "bait" the honeypot exposes through its fake shell. This
script writes them deterministically from honeypot/identity.py so that every
hostname, username, IP, version string and timestamp agrees across all
artefacts (the internal-consistency requirement).

Provenance model
----------------
Each artefact is tagged in the inventory as either:
  * "llm-generated" : the *prose* content (admin notes, tickets, ticket bodies,
    onboarding README, the realistic-looking nginx/db config narration) was
    drafted with a large language model, then manually curated for consistency
    against identity.py (see generation_notes.md for the exact workflow).
  * "manual" : mechanical artefacts (passwd-style files, banners, structured
    logs) authored directly from the identity facts.

Run:  python decoys/generate_decoys.py
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "honeypot"))

import identity as ID  # noqa: E402

FS_ROOT = os.path.join(HERE, "fs")  # mirror of the fake host's filesystem


def w(rel_path, content, mode_note=None):
    """Write a decoy file under decoys/fs/ and return its absolute path."""
    abs_path = os.path.join(FS_ROOT, rel_path)
    os.makedirs(os.path.dirname(abs_path), exist_ok=True)
    with open(abs_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    return abs_path


# ---------------------------------------------------------------------------
# Category 1: shell history
# ---------------------------------------------------------------------------
bash_history = f"""\
cd /var/www/{ID.APP_NAME}
git pull origin main
sudo systemctl restart nginx
tail -f /var/log/nginx/error.log
psql -h {ID.DB_IP} -U portal_ro -d meridian
docker ps
docker logs meridian-portal-app
vim deploy/release.env
./deploy/rollout.sh staging
cat ~/notes/handover.md
ssh svc-deploy@{ID.DB_IP}
exit
htop
df -h
sudo tail -n 50 /var/log/auth.log
crontab -l
cat /etc/nginx/sites-available/{ID.APP_NAME}
"""

# ---------------------------------------------------------------------------
# Category 2: config files
# ---------------------------------------------------------------------------
nginx_conf = f"""\
# /etc/nginx/sites-available/{ID.APP_NAME}
# Managed by deploy pipeline. Last change: {ID.LAST_DEPLOY}
upstream {ID.APP_NAME}_app {{
    server 127.0.0.1:8080;
    keepalive 16;
}}

server {{
    listen 80;
    server_name {ID.FQDN};

    access_log /var/log/nginx/{ID.APP_NAME}.access.log;
    error_log  /var/log/nginx/{ID.APP_NAME}.error.log warn;

    location / {{
        proxy_pass http://{ID.APP_NAME}_app;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }}

    location /healthz {{
        access_log off;
        return 200 "ok\\n";
    }}
}}
"""

db_yaml = f"""\
# /var/www/{ID.APP_NAME}/config/database.yml
# Connection settings for {ID.APP_NAME} {ID.APP_VERSION}
production:
  adapter: postgresql
  host: {ID.DB_IP}
  port: 5432
  database: meridian
  username: portal_app
  # Password is injected at deploy time from deploy/release.env (not stored here)
  password: <%= ENV['MERIDIAN_DB_PASSWORD'] %>
  pool: 12
  timeout: 5000
"""

release_env = f"""\
# /var/www/{ID.APP_NAME}/deploy/release.env
# Synthetic lab values only. Do NOT treat as real secrets.
APP_ENV=production
APP_VERSION={ID.APP_VERSION}
MERIDIAN_DB_PASSWORD=CHANGEME_lab_placeholder_9f3a
SECRET_KEY_BASE=lab-placeholder-not-a-real-key-0000000000000000
REDIS_URL=redis://127.0.0.1:6379/1
DEPLOY_USER=svc-deploy
"""

crontab = f"""\
# crontab for {ID.LOGIN_USER} on {ID.HOSTNAME}
# m h  dom mon dow   command
*/5 * * * * /var/www/{ID.APP_NAME}/deploy/healthcheck.sh >> /var/log/{ID.APP_NAME}/health.log 2>&1
0   2 * * * /usr/local/bin/pg_dump_nightly.sh
30  3 * * 0 /var/www/{ID.APP_NAME}/deploy/rotate_logs.sh
"""

# ---------------------------------------------------------------------------
# Category 3: fake credentials files (synthetic, clearly placeholder)
# ---------------------------------------------------------------------------
etc_passwd = f"""\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
postgres:x:114:120:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash
{ID.LOGIN_USER}:x:1000:1000:{ID.USERS[ID.LOGIN_USER]['full']},,,:/home/{ID.LOGIN_USER}:/bin/bash
svc-deploy:x:1100:1100:Deploy Service,,,:/home/svc-deploy:/bin/bash
"""

# A "found" credentials note. Values are obvious lab placeholders, never real.
creds_txt = f"""\
# ~/notes/creds-temp.txt
# TEMP file from migration, delete after rollout. (SYNTHETIC LAB DATA)
db readonly  : portal_ro / ro_placeholder_do_not_use
grafana admin: admin / grafana_lab_placeholder
deploy key   : see deploy/release.env (lab placeholder values)
vault token  : hvs.LAB-PLACEHOLDER-TOKEN-NOT-REAL
"""

ssh_known_hosts = f"""\
{ID.DB_IP} ssh-ed25519 AAAALABPLACEHOLDERdbhostkeyNOTREAL000000000000000000
{ID.GATEWAY_IP} ssh-ed25519 AAAALABPLACEHOLDERgatewaykeyNOTREAL00000000000000
"""

# ---------------------------------------------------------------------------
# Category 4: logs (app + auth excerpt) -- structured-ish text the shell exposes
# ---------------------------------------------------------------------------
auth_log = f"""\
{ID.CAPTURE_DATE[:7]}-04T22:11:03Z {ID.HOSTNAME} sshd[20413]: Accepted publickey for {ID.LOGIN_USER} from {ID.GATEWAY_IP} port 51244 ssh2
{ID.CAPTURE_DATE[:7]}-04T22:42:51Z {ID.HOSTNAME} sudo: {ID.LOGIN_USER} : TTY=pts/0 ; PWD=/var/www/{ID.APP_NAME} ; USER=root ; COMMAND=/bin/systemctl restart nginx
{ID.CAPTURE_DATE[:7]}-05T06:00:02Z {ID.HOSTNAME} CRON[3318]: pam_unix(cron:session): session opened for user {ID.LOGIN_USER}
{ID.CAPTURE_DATE[:7]}-06T09:18:44Z {ID.HOSTNAME} sshd[40221]: Accepted publickey for svc-deploy from {ID.DB_IP} port 33980 ssh2
"""

app_log = f"""\
{ID.CAPTURE_DATE}T08:01:12Z INFO  {ID.APP_NAME} v{ID.APP_VERSION} booted (pid 8120) on {ID.HOSTNAME}
{ID.CAPTURE_DATE}T08:01:12Z INFO  db pool connected host={ID.DB_IP} db=meridian user=portal_app
{ID.CAPTURE_DATE}T08:03:40Z WARN  slow query 1840ms: SELECT * FROM shipments WHERE status='pending'
{ID.CAPTURE_DATE}T09:22:07Z INFO  deploy hook received from svc-deploy release={ID.APP_VERSION}
"""

# ---------------------------------------------------------------------------
# Category 5: tickets (LLM-drafted prose, curated)
# ---------------------------------------------------------------------------
ticket_4471 = f"""\
TICKET OPS-4471  [RESOLVED]
Opened : 2024-02-27 by pmartin
Closed : 2024-03-01 by {ID.LOGIN_USER}
Host   : {ID.HOSTNAME} ({ID.HOST_IP})

Summary: Nightly pg_dump on {ID.DB_IP} occasionally times out when the
shipments table is under load, leaving a stale meridian-YYYYMMDD.dump.

Resolution: Moved the dump window to 02:00 UTC and added a 30 min statement
timeout guard in pg_dump_nightly.sh. Verified two clean runs. Closing.

Notes: portal_app connection pool stays at 12; do not raise without checking
the {ID.POSTGRES_VERSION} max_connections setting on the db host first.
"""

ticket_4488 = f"""\
TICKET OPS-4488  [OPEN]
Opened : 2024-03-05 by {ID.LOGIN_USER}
Host   : {ID.HOSTNAME}

Summary: nginx returns intermittent 502s on /api/track after the {ID.APP_VERSION}
deploy. Suspect upstream keepalive exhaustion under burst traffic.

Next steps:
 - capture error_log during a burst (see /var/log/nginx/{ID.APP_NAME}.error.log)
 - try raising keepalive in the upstream block from 16 to 32
 - if it persists, roll back to 2.4.0 via deploy/rollout.sh

Assigned: {ID.LOGIN_USER}. Watcher: pmartin.
"""

# ---------------------------------------------------------------------------
# Category 6: admin notes / handover (LLM-drafted prose, curated)
# ---------------------------------------------------------------------------
handover_md = f"""\
# Handover notes - {ID.HOSTNAME}

Owner: {ID.USERS[ID.LOGIN_USER]['full']} ({ID.LOGIN_USER})
Last updated: 2024-03-06

## What this box does
Runs the {ID.APP_NAME} web frontend ({ID.APP_VERSION}) behind nginx
{ID.NGINX_VERSION.split()[0]}. App talks to PostgreSQL {ID.POSTGRES_VERSION} on
{ID.DB_IP}. Deploys come in from the CI pipeline as the svc-deploy account.

## Day-to-day
* Logs: /var/log/nginx/ and /var/log/{ID.APP_NAME}/
* Restart app: `docker restart meridian-portal-app`
* Restart web: `sudo systemctl restart nginx`
* Config lives in /var/www/{ID.APP_NAME}/config and deploy/

## Gotchas
* The nightly pg_dump is touchy under load - see OPS-4471.
* Don't bump the DB pool past 12 without checking max_connections.
* release.env holds deploy-time settings; real secrets come from the vault,
  the file only has placeholders.

## Open items
* OPS-4488: 502s on /api/track after the 2.4.1 deploy. Still investigating.
"""

onboarding_readme = f"""\
# {ID.APP_NAME} ops onboarding

Welcome. This is the runbook for {ID.HOSTNAME} ({ID.FQDN}).

Stack: Ubuntu 20.04, nginx, PostgreSQL {ID.POSTGRES_VERSION}, Docker
{ID.DOCKER_VERSION}, Python {ID.PYTHON_VERSION}.

Accounts you will use:
  - {ID.LOGIN_USER} : interactive ops account (sudo)
  - svc-deploy      : pipeline-only, do not use interactively

First steps:
  1. Read ~/notes/handover.md.
  2. Skim the open tickets in ~/tickets/.
  3. Confirm you can reach the DB host {ID.DB_IP} on 5432.

If something is on fire, page the on-call rotation before touching
deploy/rollout.sh.
"""

# ---------------------------------------------------------------------------
# Write everything and build the inventory
# ---------------------------------------------------------------------------
ARTEFACTS = [
    # rel_path, content, category, role, provenance
    (".bash_history", bash_history, "shell-history",
     "Operator command history; baits attackers toward deploy scripts, the DB host, and notes.",
     "manual"),
    ("etc/nginx/sites-available/meridian-portal", nginx_conf, "config-file",
     "Web server config revealing upstream app port and log locations.",
     "llm-generated"),
    ("var/www/meridian-portal/config/database.yml", db_yaml, "config-file",
     "App DB config pointing at the database host; password is env-injected, not stored.",
     "llm-generated"),
    ("var/www/meridian-portal/deploy/release.env", release_env, "config-file",
     "Deploy-time environment file; high-value-looking but all values are placeholders.",
     "manual"),
    ("etc/crontab-dwilson", crontab, "config-file",
     "User crontab exposing scheduled deploy/backup jobs and their paths.",
     "manual"),
    ("etc/passwd", etc_passwd, "credentials-file",
     "Account list establishing the user story (dwilson, svc-deploy, postgres).",
     "manual"),
    ("home/dwilson/notes/creds-temp.txt", creds_txt, "credentials-file",
     "Tempting 'leftover credentials' file; every value is an obvious lab placeholder.",
     "manual"),
    ("home/dwilson/.ssh/known_hosts", ssh_known_hosts, "credentials-file",
     "Known-hosts pointing at the DB and gateway, suggesting lateral targets.",
     "manual"),
    ("var/log/auth.log", auth_log, "log",
     "Auth log excerpt corroborating the login/sudo/deploy story and timeline.",
     "manual"),
    ("var/log/meridian-portal/app.log", app_log, "log",
     "Application log tying app version, DB host and deploy events together.",
     "llm-generated"),
    ("home/dwilson/tickets/OPS-4471.txt", ticket_4471, "ticket",
     "Resolved DB-backup ticket; reinforces the DB host and version facts.",
     "llm-generated"),
    ("home/dwilson/tickets/OPS-4488.txt", ticket_4488, "ticket",
     "Open 502 incident; suggests an in-progress weakness an attacker might probe.",
     "llm-generated"),
    ("home/dwilson/notes/handover.md", handover_md, "admin-note",
     "Operator handover summarising the whole host; the narrative spine of the decoys.",
     "llm-generated"),
    ("home/dwilson/README-onboarding.md", onboarding_readme, "admin-note",
     "Onboarding runbook restating the stack and pointing at the DB host.",
     "llm-generated"),
    ("etc/issue.banner", f"Authorized access only. {ID.FQDN}\n", "service-banner",
     "Login banner; part of the believable front door.",
     "manual"),
]


def build():
    os.makedirs(FS_ROOT, exist_ok=True)
    inventory = {
        "host_identity": {
            "hostname": ID.HOSTNAME,
            "fqdn": ID.FQDN,
            "host_ip": ID.HOST_IP,
            "db_ip": ID.DB_IP,
            "login_user": ID.LOGIN_USER,
            "os": ID.OS_PRETTY,
            "app": f"{ID.APP_NAME} {ID.APP_VERSION}",
            "capture_date": ID.CAPTURE_DATE,
        },
        "safety_statement": (
            "All artefacts are synthetic. IPs are RFC1918 private; the domain uses "
            "the reserved .internal suffix; every credential/token/key is an obvious "
            "labelled placeholder (e.g. 'lab_placeholder', 'NOT-REAL'). No real "
            "person, host, secret or PII is represented."
        ),
        "categories": sorted({a[2] for a in ARTEFACTS}),
        "counts": {
            "total": len(ARTEFACTS),
            "llm_generated": sum(1 for a in ARTEFACTS if a[4] == "llm-generated"),
            "manual": sum(1 for a in ARTEFACTS if a[4] == "manual"),
        },
        "artefacts": [],
    }
    for rel, content, category, role, prov in ARTEFACTS:
        abs_path = w(rel, content)
        inventory["artefacts"].append({
            "path": os.path.relpath(abs_path, ROOT).replace("\\", "/"),
            "category": category,
            "role_in_story": role,
            "provenance": prov,
            "bytes": len(content.encode("utf-8")),
        })

    inv_path = os.path.join(HERE, "inventory.json")
    with open(inv_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(inventory, fh, indent=2)
        fh.write("\n")

    print(f"wrote {len(ARTEFACTS)} artefacts under {FS_ROOT}")
    print(f"  categories : {len(inventory['categories'])} -> {inventory['categories']}")
    print(f"  llm-generated: {inventory['counts']['llm_generated']}  manual: {inventory['counts']['manual']}")
    print(f"inventory -> {inv_path}")
    return inventory


if __name__ == "__main__":
    build()
