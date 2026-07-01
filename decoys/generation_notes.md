# Decoy generation notes

This file documents how the decoy artefacts were produced, how the "LLM-generated"
ones were prompted and curated, and how internal consistency and the no-real-secrets
rule were enforced.

## Source of truth

Every artefact derives from a single fact sheet, `honeypot/identity.py`. It pins the
hostname (`web-prod-03`), FQDN, the user set (`dwilson`, `svc-deploy`, `pmartin`,
`postgres`), the lab subnet (`10.20.4.0/24`, host `.13`, DB `.41`, gateway `.1`),
the software stack (Ubuntu 20.04.6, nginx 1.18.0, PostgreSQL 12.17, Docker 24.0.7,
Python 3.8.10, app `meridian-portal 2.4.1`) and the timeline (build 2024-01-08,
last deploy 2024-03-04, capture 2024-03-07). `generate_decoys.py` reads those
constants and writes every file, so a single edit to the fact sheet propagates
everywhere and contradictions are impossible by construction.

## Two-tier provenance

The inventory tags each artefact as `manual` or `llm-generated`:

* **manual** artefacts are mechanical and were authored directly from the facts:
  `/etc/passwd`, the credentials/known-hosts/release.env placeholder files, the
  `.bash_history`, the auth log, and the banner. These have a rigid format where a
  language model adds no value and could introduce format errors.

* **llm-generated** artefacts are the *prose* pieces where natural, human-sounding
  writing matters: the two operations tickets (`OPS-4471`, `OPS-4488`), the
  `handover.md` notes, the `README-onboarding.md`, and the narrated nginx / app-log
  / database.yml content. For these the language model produced the believable
  wording; the structured facts inside were then overwritten from `identity.py`.

## LLM prompting workflow (for the llm-generated artefacts)

1. **System framing.** The model was told it was writing internal operations
   documents for one fictional Linux web host, given the fact sheet above, and
   instructed to use *only* those facts, invent no new hostnames/IPs/versions, and
   insert no real secrets.

2. **Per-artefact prompts.** Example (handover note):
   > "Write a short operations handover note that an ops engineer named David Wilson
   > (`dwilson`) would leave for a teammate about a host `web-prod-03` running
   > `meridian-portal 2.4.1` behind nginx with a PostgreSQL 12.17 database on
   > 10.20.4.41. Mention day-to-day restart commands, two gotchas, and one open
   > ticket. Keep it terse and practical. Do not include any real credentials."

   The tickets used a similar prompt asking for one resolved and one open incident
   that reference the same DB host, app version and log paths.

3. **Manual curation pass.** Each draft was then:
   * checked line by line against `identity.py` (any drifted hostname / IP / version
     was corrected; the model occasionally invented a plausible-but-wrong port or a
     second hostname, which was removed);
   * cross-referenced against the other artefacts so the tickets, the handover note
     and the logs tell *one* story (OPS-4471 in the ticket folder is the same backup
     issue mentioned in the handover gotchas; OPS-4488 is the same 502 issue);
   * stripped of anything resembling a real secret. Where a credential *had* to be
     present for realism, it was replaced with an obvious placeholder string.

4. **Mechanisation.** After curation the final wording was committed into
   `generate_decoys.py` with the fact tokens replaced by `identity.py` references
   (e.g. `{ID.DB_IP}` rather than a hard-coded `10.20.4.41`). Regenerating is now
   deterministic and stays consistent forever.

## How "no real secrets / PII" was guaranteed

* All names are invented; `David Wilson` / `pmartin` are not real people.
* All IPs are RFC1918 private (`10.20.0.0/16`); the domain ends in the reserved
  `.internal` suffix, so nothing resolves or routes publicly.
* Every password, token, key and host key is a labelled placeholder containing
  strings like `lab_placeholder`, `CHANGEME`, `NOT-REAL` or `PLACEHOLDER`. There is
  no valid key material anywhere; the SSH keys in `known_hosts` are deliberately
  malformed.
* `release.env` and `creds-temp.txt` are the two artefacts most likely to look like
  a real secret leak, and both carry an explicit "SYNTHETIC LAB DATA" comment.

## Consistency self-check

`analysis/consistency_check.py` re-reads every generated artefact and asserts that
the hostname, login user, DB IP, app version and PostgreSQL version from
`identity.py` appear where expected and that no contradictory hostname or IP leaks
in. It runs as part of `run_all` and fails loudly if any artefact drifts.
