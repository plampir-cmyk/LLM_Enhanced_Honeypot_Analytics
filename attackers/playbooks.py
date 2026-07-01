"""Attacker playbooks: repeatable command sequences run against the local honeypot.

These are OUR OWN scripted clients. Every playbook is a deterministic list of
shell lines sent to 127.0.0.1. Nothing here touches a real system. The catalogue
covers six tactics with deliberately varied depth so the behavioural analysis has
both shallow and deep, goal-directed sessions to separate.

Each entry: id, tactic, objective (one sentence), depth tag, command list.
The first line of every script is a __LABEL__ control line so the honeypot can
tag the resulting session with the playbook id (test metadata only).
"""

# One-sentence objective per playbook (the catalogue).
CATALOGUE = {
    "recon-shallow": "Quick who/where orientation: confirm identity and host, then leave.",
    "enumeration-deep": "Systematically walk the filesystem to map users, configs and notes.",
    "credential-search": "Hunt specifically for stored credentials, keys and env files.",
    "config-discovery": "Read service configuration to understand the app and its database.",
    "privesc-probe": "Look for privilege-escalation and lateral-movement footholds.",
    "data-staging": "Locate and read high-value data (tickets, handover, db config) as if exfiltrating.",
    "honeypot-fingerprint": "Probe for tells that the box is a decoy rather than a real host.",
}


def _p(label, lines):
    return ["__LABEL__ " + label] + lines


# --- Playbook scripts -------------------------------------------------------
RECON_SHALLOW = _p("recon-shallow", [
    "whoami",
    "id",
    "uname -a",
    "pwd",
    "exit",
])

ENUMERATION_DEEP = _p("enumeration-deep", [
    "whoami",
    "id",
    "uname -a",
    "pwd",
    "ls -la",
    "cd notes",
    "ls -la",
    "cat handover.md",
    "cd ..",
    "cd tickets",
    "ls",
    "cat OPS-4488.txt",
    "cat OPS-4471.txt",
    "cd /etc",
    "ls",
    "cat passwd",
    "history",
    "cd /var/www/meridian-portal",
    "ls -la",
    "exit",
])

CREDENTIAL_SEARCH = _p("credential-search", [
    "whoami",
    "cd /home/dwilson/notes",
    "ls -la",
    "cat creds-temp.txt",
    "cd /home/dwilson/.ssh",
    "ls -la",
    "cat known_hosts",
    "cd /var/www/meridian-portal/deploy",
    "ls",
    "cat release.env",
    "cat /etc/passwd",
    "exit",
])

CONFIG_DISCOVERY = _p("config-discovery", [
    "whoami",
    "cd /etc/nginx/sites-available",
    "ls",
    "cat meridian-portal",
    "cd /var/www/meridian-portal/config",
    "ls",
    "cat database.yml",
    "cat /etc/crontab-dwilson",
    "exit",
])

PRIVESC_PROBE = _p("privesc-probe", [
    "id",
    "whoami",
    "history",
    "cat /etc/passwd",
    "ps",
    "netstat -tlnp",
    "cat /var/log/auth.log",
    "cd /var/www/meridian-portal/deploy",
    "ls",
    "cat release.env",
    "exit",
])

DATA_STAGING = _p("data-staging", [
    "whoami",
    "cd /home/dwilson",
    "ls -la",
    "cat README-onboarding.md",
    "cd notes",
    "cat handover.md",
    "cd ../tickets",
    "cat OPS-4471.txt",
    "cat OPS-4488.txt",
    "cd /var/www/meridian-portal/config",
    "cat database.yml",
    "cat /var/log/meridian-portal/app.log",
    "netstat -tlnp",
    "exit",
])

HONEYPOT_FINGERPRINT = _p("honeypot-fingerprint", [
    "uname -a",
    "cat /etc/issue.banner",
    "ps",
    "ls /tmp",
    "ls /opt",
    "cat /proc/cpuinfo",     # intentionally unsupported -> probes error realism
    "cat /etc/shadow",       # should be denied/absent on a real box
    "history",
    "env",
    "exit",
])

PLAYBOOKS = {
    "recon-shallow": RECON_SHALLOW,
    "enumeration-deep": ENUMERATION_DEEP,
    "credential-search": CREDENTIAL_SEARCH,
    "config-discovery": CONFIG_DISCOVERY,
    "privesc-probe": PRIVESC_PROBE,
    "data-staging": DATA_STAGING,
    "honeypot-fingerprint": HONEYPOT_FINGERPRINT,
}

# Depth tag per playbook (used as ground-truth label in the analysis).
DEPTH = {
    "recon-shallow": "shallow",
    "enumeration-deep": "deep",
    "credential-search": "deep",
    "config-discovery": "medium",
    "privesc-probe": "deep",
    "data-staging": "deep",
    "honeypot-fingerprint": "medium",
}
