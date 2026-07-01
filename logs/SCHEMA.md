# Session event schema (v1.0)

Structured logs live in `logs/sessions.jsonl`: one JSON object per line (JSON
Lines). Every interaction with the honeypot emits one event. A whole session is
the set of events sharing a `session_id`, ordered by `seq`. This schema is the
minimal set of fields needed to reconstruct and compare sessions
(`analysis/reconstruct_session.py` rebuilds a full session from these fields
alone, with no raw transcript).

## Event object

| field | type | meaning |
|-------|------|---------|
| `schema` | string | schema version, currently `"1.0"` |
| `ts` | string | event time, ISO-8601 UTC (e.g. `2026-...T14:46:10.200011+00:00`) |
| `session_id` | string | 12-hex id; groups all events of one TCP connection |
| `seq` | int | 1-based per-session sequence number (ordering key) |
| `event_type` | enum | `connect` \| `command` \| `file_access` \| `disconnect` |
| `profile` | enum | decoy strategy in force: `rich` \| `minimal` |
| `src_ip` | string | client address (always `127.0.0.1` in the lab) |
| `src_port` | int | client ephemeral port (distinguishes concurrent clients) |
| `client_label` | string\|null | playbook id that produced the session (test metadata; null on the `connect` event because it is sent on the first client line) |
| `cwd` | string | working directory at the time of the event |
| `command` | string\|null | command name for `command` events, else null |
| `args` | array | command arguments (may be empty) |
| `file_accessed` | string\|null | absolute decoy path read, on `file_access` events |
| `output_bytes` | int | size of the response (or file) returned, in bytes |

### Event-type-specific extra fields

| event_type | extra fields |
|------------|--------------|
| `connect` | `banner_profile` (which banner was shown) |
| `command` | `recognized` (bool: was the command in the supported set) |
| `disconnect` | `dwell_seconds` (total session duration), `commands` (count issued) |

## What is captured

* Every command line the client sends (name + args), in order.
* Every decoy file the attacker actually reads (a `file_access` event in
  addition to the `cat`/`history` command event), with byte size.
* Session boundaries (`connect`/`disconnect`), dwell time, working directory at
  each step, and source ip:port.
* The active decoy strategy (`profile`) so rich vs minimal runs are separable.

## What is intentionally excluded

* No raw packet capture, no terminal control bytes, no keystroke timing beyond
  per-event timestamps. We log at the command/file granularity, which is enough
  for behavioural analysis and keeps the logs small and readable.
* No real client identity: in the lab the source is always loopback. In a real
  deployment the source IP would be meaningful, but no other client fingerprint
  (user agent, key material) is stored, by design, for data minimisation.
* No content the attacker *types into a file* (the shell is read-only; there is
  nothing to capture), and no honeypot-side secrets (there are none).

## Reconstruction guarantee

Given only the JSONL stream, for any `session_id` you can recover: the ordered
command sequence, every artefact read and its size, the dwell time, the path the
attacker walked (via `cwd`), and the decoy strategy. See
`evidence/sample_session_reconstruction.txt` for a worked example produced by
`analysis/reconstruct_session.py`.
