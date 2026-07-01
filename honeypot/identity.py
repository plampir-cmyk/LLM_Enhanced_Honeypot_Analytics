"""Canonical identity of the emulated host.

Every decoy artefact and every honeypot response is generated from this single
source of truth so the fake host stays internally consistent: one hostname, one
user set, one IP range, one software stack, one timeline. If a value needs to
change, it changes here once and propagates everywhere.

NOTE ON SAFETY: every value in this file is synthetic. The hostname, domain,
usernames and IP addresses are invented for a closed lab. The IP block 10.20.0.0/16
is RFC1918 private space and the domain uses the reserved `.internal` suffix, so
nothing here resolves or routes on the public internet. No real credential is
stored; the "passwords" referenced in decoys are obviously fake placeholders.
"""

# --- Host ------------------------------------------------------------------
HOSTNAME = "web-prod-03"
FQDN = "web-prod-03.corp.meridian-logistics.internal"
DOMAIN = "corp.meridian-logistics.internal"

OS_PRETTY = "Ubuntu 20.04.6 LTS"
OS_ID = "ubuntu"
OS_VERSION_ID = "20.04"
KERNEL = "5.4.0-169-generic"
ARCH = "x86_64"
UNAME = (
    "Linux web-prod-03 5.4.0-169-generic #187-Ubuntu SMP "
    "Thu Nov 23 14:52:28 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux"
)

# --- Network ---------------------------------------------------------------
# Single /24 lab subnet. Host is .13, database is .41, gateway is .1.
HOST_IP = "10.20.4.13"
DB_IP = "10.20.4.41"
GATEWAY_IP = "10.20.4.1"
DNS_IP = "10.20.4.2"
SUBNET = "10.20.4.0/24"

# --- Users -----------------------------------------------------------------
# dwilson  -> human operator (David Wilson), the day-to-day account
# svc-deploy -> CI/CD service account used by the deploy pipeline
# pmartin  -> a second teammate referenced in notes/tickets but not logged in
USERS = {
    "dwilson": {"uid": 1000, "gid": 1000, "groups": "dwilson,sudo,adm,docker", "full": "David Wilson"},
    "svc-deploy": {"uid": 1100, "gid": 1100, "groups": "svc-deploy,docker", "full": "Deploy Service"},
    "root": {"uid": 0, "gid": 0, "groups": "root", "full": "root"},
}
LOGIN_USER = "dwilson"

# --- Software stack --------------------------------------------------------
NGINX_VERSION = "1.18.0 (Ubuntu)"
POSTGRES_VERSION = "12.17"
PYTHON_VERSION = "3.8.10"
DOCKER_VERSION = "24.0.7"
OPENSSH_VERSION = "OpenSSH_8.2p1 Ubuntu-4ubuntu0.11"
APP_NAME = "meridian-portal"
APP_VERSION = "2.4.1"

# --- Timeline --------------------------------------------------------------
# All decoy timestamps fall inside this window so nothing predates the host
# build or postdates the "current" lab capture date.
BUILD_DATE = "2024-01-08"        # host provisioned
LAST_DEPLOY = "2024-03-04"       # most recent app deploy referenced in logs
CAPTURE_DATE = "2024-03-07"      # the "now" of the captured environment
TZ = "UTC"

# Boot time used by ps/uptime style decoys (kept consistent across artefacts).
BOOT_TIME = "2024-02-19 06:14"

# --- Filesystem map --------------------------------------------------------
# The decoy directory tree the shell exposes. Keys are absolute paths; values
# describe what cat/ls should report. Real file contents live under decoys/fs/.
HOME = "/home/dwilson"
