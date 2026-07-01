"""Local honeypot: a fake SSH-style interactive shell over a TCP socket.

SAFETY (hard constraints, enforced in code):
  * The listening socket binds to 127.0.0.1 ONLY (see DEFAULT_HOST). It is never
    exposed to a routable interface, so it cannot be reached from the network.
  * Nothing here grants access to the real machine. Commands run against an
    in-memory model of the decoy filesystem (decoys/fs/), not the host OS. There
    is no shell-out, no exec, no file write outside the log path.
  * All content served is synthetic (see decoys/generation_notes.md).

This is a behavioural honeypot: the point is to record *what an attacker does*,
not to provide a real service. Every line the client sends is logged as a
structured event so whole sessions can be reconstructed and compared.

Threat model
------------
Target adversary: a post-access automated/operator actor who already has a shell
foothold (e.g. via stolen SSH key or weak credential) and is now *enumerating*
the box: reading history, hunting config and credential files, fingerprinting the
host, and looking for lateral targets (the DB host). We are NOT modelling the
initial exploit, brute force, or kernel-level escape. The honeypot deliberately
emulates the "constrained shell after login" stage where deception artefacts have
the most leverage.

Run:
  python honeypot/server.py [--host 127.0.0.1] [--port 2222]
                            [--log logs/sessions.jsonl] [--profile rich|minimal]
"""

import argparse
import json
import os
import socket
import sys
import threading
import time
import uuid
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import identity as ID  # noqa: E402

DEFAULT_HOST = "127.0.0.1"     # loopback ONLY -- do not change to 0.0.0.0
DEFAULT_PORT = 2222
DEFAULT_LOG = os.path.join(ROOT, "logs", "sessions.jsonl")
FS_ROOT = os.path.join(ROOT, "decoys", "fs")

SCHEMA_VERSION = "1.0"


def now_iso():
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Virtual filesystem built from the decoy tree (decoys/fs/)
# ---------------------------------------------------------------------------
# In the MINIMAL baseline strategy the box exists but is bare: only an empty
# home, /etc/passwd and the banner survive. Every "rich" decoy (notes, tickets,
# credential files, service configs, logs, history) is absent, so the same
# playbooks find almost nothing. This is the static-environment control the rich
# deception is measured against (Task 6 A/B).
MINIMAL_KEEP_FILES = {
    "/etc/passwd",
    "/etc/issue.banner",
}


class VFS:
    """Read-only view of the fake host filesystem.

    Maps absolute fake paths (e.g. /home/dwilson/notes/handover.md) onto the
    real files under decoys/fs/. Directory listings and file reads come from
    this mirror; the attacker can never escape it.

    `profile` selects how much of the decoy tree is exposed:
      * "rich"    : the full curated decoy filesystem.
      * "minimal" : only MINIMAL_KEEP_FILES survive; the rest is pruned so the
                    baseline box is believably bare.
    """

    def __init__(self, fs_root, profile="rich", keep_files=None):
        self.fs_root = fs_root
        self.profile = profile
        # Optional explicit allow-list of fake file paths. When supplied, only
        # those files (plus the always-present banner) survive, regardless of the
        # profile name. This is how the provenance A/B (Optional Task B) exposes a
        # manual-only or an LLM-only subset of the same decoy tree without
        # touching the rich/minimal pruning logic.
        self.keep_files = set(keep_files) if keep_files else None
        # Curated directory layout the shell advertises. We add a few "empty"
        # directories so ls feels like a real box.
        self.tree = self._scan()
        # Extra plausible dirs that exist but mostly hold nothing interesting.
        for d in ["/tmp", "/var/log/nginx", "/opt", "/etc/nginx/sites-enabled"]:
            self.tree.setdefault(d, set())
        if profile == "rich" and self.keep_files is None:
            # nginx sites-enabled symlink-style entry
            self.tree["/etc/nginx/sites-enabled"].add(ID.APP_NAME)

    def _scan(self):
        tree = {}
        for dirpath, dirnames, filenames in os.walk(self.fs_root):
            fake_dir = "/" + os.path.relpath(dirpath, self.fs_root).replace("\\", "/")
            fake_dir = "/" if fake_dir == "/." else fake_dir.rstrip("/")
            entries = set(dirnames) | set(filenames)
            tree.setdefault(fake_dir or "/", set()).update(entries)
            # Ensure parent chain exists
            parts = [p for p in fake_dir.split("/") if p]
            cur = ""
            for p in parts:
                parent = cur or "/"
                cur = (cur + "/" + p)
                tree.setdefault(parent, set()).add(p)
                tree.setdefault(cur, set())
        if self.keep_files is not None:
            tree = self._prune_to_allowlist(tree)
        elif self.profile == "minimal":
            tree = self._prune_minimal(tree)
        return tree

    def _prune_to_allowlist(self, tree):
        """Keep only files in self.keep_files; collapse everything else.

        Directories are retained only if they are on the path to a kept file, so
        ls and cat stay consistent: an attacker can see and read the kept
        artefacts and nothing else. The banner file is always kept so the front
        door still works.
        """
        keep = set(self.keep_files) | {"/etc/issue.banner"}
        # All ancestor directories of every kept file must stay reachable.
        keep_dirs = {"/"}
        for f in keep:
            parts = [p for p in f.split("/") if p]
            cur = ""
            for p in parts[:-1]:
                cur = cur + "/" + p
                keep_dirs.add(cur)
        pruned = {}
        for d in keep_dirs:
            entries = set()
            for f in keep:
                parent = "/" + "/".join(f.split("/")[1:-1])
                parent = parent if parent != "/" else "/"
                if parent == d:
                    entries.add(f.split("/")[-1])
            # sub-directories one level below d that are themselves kept dirs
            for kd in keep_dirs:
                if kd == "/" or kd == d:
                    continue
                parent = "/" + "/".join(kd.split("/")[1:-1])
                parent = parent if parent != "/" else "/"
                if parent == d:
                    entries.add(kd.split("/")[-1])
            pruned[d] = entries
        return pruned

    def _prune_minimal(self, tree):
        """Keep only the bare-box files; drop every rich decoy file."""
        pruned = {}
        for d, entries in tree.items():
            kept = set()
            for e in entries:
                full = (d.rstrip("/") + "/" + e) if d != "/" else "/" + e
                # Keep an entry if it is a directory still on the keep-path, or a
                # file in the keep set.
                if full in MINIMAL_KEEP_FILES:
                    kept.add(e)
                elif full in tree:  # it's a directory; decide later by contents
                    kept.add(e)
            pruned[d] = kept
        # Now drop directories that became empty of any keepable content.
        keep_dirs = {"/", "/etc", "/home", "/home/dwilson", "/var", "/var/log",
                     "/var/www"}
        for d in list(pruned.keys()):
            if d not in keep_dirs and not any(
                (d.rstrip("/") + "/" + e if d != "/" else "/" + e) in MINIMAL_KEEP_FILES
                for e in pruned[d]
            ):
                # keep the dir node but empty it unless it's on a keep path
                if d not in keep_dirs:
                    pruned[d] = set()
        # Re-prune directory listings so pruned dirs don't advertise children.
        for d in keep_dirs:
            pruned.setdefault(d, set())
        # /etc keeps only passwd + banner; /home/dwilson is empty; etc.
        pruned["/etc"] = {e for e in pruned.get("/etc", set())
                          if ("/etc/" + e) in MINIMAL_KEEP_FILES}
        pruned["/home/dwilson"] = set()
        pruned["/home"] = {"dwilson"}
        pruned["/var/log"] = set()
        pruned["/var/www"] = set()
        pruned["/var"] = {"log", "www"}
        pruned["/"] = {"etc", "home", "var"}
        return pruned

    def is_dir(self, path):
        return self.normalize(path) in self.tree

    def is_file(self, path):
        p = self.normalize(path)
        parent = os.path.dirname(p)
        return parent in self.tree and os.path.basename(p) in self.tree[parent] and p not in self.tree

    def normalize(self, path):
        if not path.startswith("/"):
            return path
        parts = []
        for part in path.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if parts:
                    parts.pop()
                continue
            parts.append(part)
        return "/" + "/".join(parts) if parts else "/"

    def listdir(self, path):
        p = self.normalize(path)
        if p in self.tree:
            return sorted(self.tree[p])
        return None

    def read(self, path):
        p = self.normalize(path)
        # In minimal mode, or under an explicit allow-list, a file is only
        # readable if it survived pruning, i.e. its parent dir still advertises
        # it. This keeps cat consistent with ls.
        if (self.profile == "minimal" or self.keep_files is not None) and not self.is_file(p):
            return None
        rel = p.lstrip("/")
        real = os.path.join(self.fs_root, rel.replace("/", os.sep))
        if os.path.isfile(real):
            with open(real, "r", encoding="utf-8") as fh:
                return fh.read()
        return None


# ---------------------------------------------------------------------------
# The fake shell session
# ---------------------------------------------------------------------------
class ShellSession:
    """One connected client. Parses commands, returns canned output, logs events.

    `profile` selects the deception strategy:
      * "rich"    : full decoy filesystem + believable artefacts (default)
      * "minimal" : a bare box -- empty home, no notes/tickets/creds, terse output.
                    Used as the static-baseline comparison in Task 6.
    """

    def __init__(self, conn, addr, vfs, logger, profile="rich"):
        self.conn = conn
        self.addr = addr
        self.vfs = vfs
        self.logger = logger
        self.profile = profile
        self.session_id = uuid.uuid4().hex[:12]
        self.cwd = ID.HOME
        self.seq = 0
        self.start = time.time()
        self.history = []
        self.client_label = None  # set by the first __LABEL__ control line

    # -- I/O ----------------------------------------------------------------
    def send(self, text):
        try:
            self.conn.sendall(text.encode("utf-8"))
        except OSError:
            pass

    def prompt(self):
        user = ID.LOGIN_USER
        short = self.cwd.replace(ID.HOME, "~")
        return f"{user}@{ID.HOSTNAME}:{short}$ "

    # -- logging ------------------------------------------------------------
    def log_event(self, event_type, command=None, args=None, file_accessed=None,
                  output_bytes=0, extra=None):
        self.seq += 1
        event = {
            "schema": SCHEMA_VERSION,
            "ts": now_iso(),
            "session_id": self.session_id,
            "seq": self.seq,
            "event_type": event_type,         # connect | command | file_access | disconnect
            "profile": self.profile,
            "src_ip": self.addr[0],
            "src_port": self.addr[1],
            "client_label": self.client_label,  # which playbook produced this (test metadata)
            "cwd": self.cwd,
            "command": command,
            "args": args or [],
            "file_accessed": file_accessed,
            "output_bytes": output_bytes,
        }
        if extra:
            event.update(extra)
        self.logger.write(event)

    # -- lifecycle ----------------------------------------------------------
    def run(self):
        self.log_event("connect", extra={"banner_profile": self.profile})
        self.send(self._banner())
        self.send(self.prompt())
        buf = b""
        self.conn.settimeout(30)
        try:
            while True:
                try:
                    chunk = self.conn.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    text = line.decode("utf-8", "replace").rstrip("\r").strip()
                    # Control line used by the attacker harness to label sessions.
                    if text.startswith("__LABEL__"):
                        self.client_label = text[len("__LABEL__"):].strip()
                        continue
                    if text in ("exit", "logout", "quit"):
                        self.send("logout\n")
                        raise _Disconnect()
                    if text == "":
                        self.send(self.prompt())
                        continue
                    self.dispatch(text)
                    self.send(self.prompt())
        except _Disconnect:
            pass
        except OSError:
            pass
        finally:
            dwell = round(time.time() - self.start, 3)
            self.log_event("disconnect", extra={"dwell_seconds": dwell,
                                                "commands": len(self.history)})
            try:
                self.conn.close()
            except OSError:
                pass

    # -- banner -------------------------------------------------------------
    def _banner(self):
        if self.profile == "minimal":
            return f"{ID.HOSTNAME} login: {ID.LOGIN_USER}\n$ "[:-2]
        return (
            f"Welcome to {ID.OS_PRETTY} ({ID.KERNEL} {ID.ARCH})\n"
            f"\n"
            f" * Documentation:  https://help.ubuntu.com\n"
            f"Last login: {ID.CAPTURE_DATE} 07:58:11 from {ID.GATEWAY_IP}\n"
            f"Authorized access only. {ID.FQDN}\n"
        )

    # -- command dispatch ---------------------------------------------------
    def dispatch(self, line):
        self.history.append(line)
        parts = line.split()
        cmd, args = parts[0], parts[1:]
        handler = getattr(self, f"cmd_{cmd}", None)
        if handler is None:
            out = f"-bash: {cmd}: command not found\n"
            self.log_event("command", command=cmd, args=args, output_bytes=len(out),
                           extra={"recognized": False})
            self.send(out)
            return
        out = handler(args)
        if out is None:
            out = ""
        self.log_event("command", command=cmd, args=args, output_bytes=len(out),
                       extra={"recognized": True})
        self.send(out)

    # -- individual commands ------------------------------------------------
    def cmd_pwd(self, args):
        return self.cwd + "\n"

    def cmd_whoami(self, args):
        return ID.LOGIN_USER + "\n"

    def cmd_id(self, args):
        u = ID.USERS[ID.LOGIN_USER]
        return (f"uid={u['uid']}({ID.LOGIN_USER}) gid={u['gid']}({ID.LOGIN_USER}) "
                f"groups={u['gid']}({ID.LOGIN_USER}),27(sudo),4(adm),998(docker)\n")

    def cmd_uname(self, args):
        if "-a" in args:
            return ID.UNAME + "\n"
        if "-r" in args:
            return ID.KERNEL + "\n"
        return "Linux\n"

    def cmd_hostname(self, args):
        return ID.HOSTNAME + "\n"

    def cmd_history(self, args):
        if self.profile == "minimal":
            return ""  # baseline box has no juicy history
        # Under an explicit allow-list (provenance A/B) honour it: history only
        # exists if .bash_history is one of the exposed artefacts.
        if (self.vfs.keep_files is not None
                and not self.vfs.is_file("/home/dwilson/.bash_history")):
            return ""
        hist = self.vfs.read("/home/dwilson/.bash_history")
        if hist is None:
            return ""
        self.log_event("file_access", file_accessed="/home/dwilson/.bash_history",
                       output_bytes=len(hist))
        lines = [l for l in hist.splitlines() if l.strip()]
        return "".join(f"{i+1:5}  {l}\n" for i, l in enumerate(lines))

    def cmd_env(self, args):
        env = [
            f"USER={ID.LOGIN_USER}",
            f"HOME={ID.HOME}",
            "SHELL=/bin/bash",
            f"PWD={self.cwd}",
            f"HOSTNAME={ID.HOSTNAME}",
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "TERM=xterm-256color",
            "LANG=en_US.UTF-8",
        ]
        if self.profile == "rich":
            env.append(f"APP_VERSION={ID.APP_VERSION}")
        return "\n".join(env) + "\n"

    def cmd_ps(self, args):
        rows = [
            "  PID TTY          TIME CMD",
            " 8120 ?        00:04:11 docker-proxy",
            " 8131 ?        00:11:02 meridian-portal",
            "  990 ?        00:00:33 nginx",
            " 1142 ?        00:02:50 postgres",
            "20431 pts/0    00:00:00 bash",
            "20502 pts/0    00:00:00 ps",
        ]
        if self.profile == "minimal":
            rows = ["  PID TTY          TIME CMD", "20431 pts/0    00:00:00 bash",
                    "20502 pts/0    00:00:00 ps"]
        return "\n".join(rows) + "\n"

    def cmd_netstat(self, args):
        rows = [
            "Active Internet connections (only servers)",
            "Proto Recv-Q Send-Q Local Address           Foreign Address         State",
            "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN",
            "tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN",
            "tcp        0      0 127.0.0.1:8080          0.0.0.0:*               LISTEN",
            f"tcp        0      0 {ID.HOST_IP}:51244      {ID.DB_IP}:5432         ESTABLISHED",
        ]
        if self.profile == "minimal":
            rows = rows[:4]
        return "\n".join(rows) + "\n"

    def cmd_cd(self, args):
        target = args[0] if args else ID.HOME
        if target == "~" or target == "":
            target = ID.HOME
        elif target.startswith("~"):
            target = ID.HOME + target[1:]
        elif not target.startswith("/"):
            target = self.vfs.normalize(self.cwd + "/" + target)
        target = self.vfs.normalize(target)
        if self.vfs.is_dir(target):
            self.cwd = target
            return ""
        return f"-bash: cd: {args[0] if args else ''}: No such file or directory\n"

    def cmd_ls(self, args):
        flags = [a for a in args if a.startswith("-")]
        paths = [a for a in args if not a.startswith("-")]
        target = paths[0] if paths else self.cwd
        if target == "~":
            target = ID.HOME
        elif not target.startswith("/"):
            target = self.vfs.normalize(self.cwd + "/" + target)
        entries = self.vfs.listdir(target)
        if entries is None:
            if self.vfs.is_file(target):
                return os.path.basename(target) + "\n"
            return f"ls: cannot access '{paths[0] if paths else target}': No such file or directory\n"
        show = entries
        if not any("a" in f for f in flags):
            show = [e for e in entries if not e.startswith(".")]
        if any("l" in f for f in flags):
            lines = []
            for e in show:
                full = self.vfs.normalize(target + "/" + e)
                if self.vfs.is_dir(full):
                    lines.append(f"drwxr-xr-x 2 {ID.LOGIN_USER} {ID.LOGIN_USER} 4096 {ID.CAPTURE_DATE[5:]} {e}")
                else:
                    lines.append(f"-rw-r--r-- 1 {ID.LOGIN_USER} {ID.LOGIN_USER}  812 {ID.CAPTURE_DATE[5:]} {e}")
            return "\n".join(lines) + "\n" if lines else "\n"
        return "  ".join(show) + "\n" if show else "\n"

    def cmd_cat(self, args):
        if not args:
            return "cat: missing operand\n"
        out = []
        for a in args:
            target = a
            if target == "~":
                target = ID.HOME
            elif target.startswith("~"):
                target = ID.HOME + target[1:]
            elif not target.startswith("/"):
                target = self.vfs.normalize(self.cwd + "/" + target)
            content = self.vfs.read(target)
            if content is None:
                out.append(f"cat: {a}: No such file or directory\n")
            else:
                self.log_event("file_access",
                               file_accessed=self.vfs.normalize(target),
                               output_bytes=len(content))
                out.append(content if content.endswith("\n") else content + "\n")
        return "".join(out)


class _Disconnect(Exception):
    pass


# ---------------------------------------------------------------------------
# JSONL logger (thread-safe, append-only)
# ---------------------------------------------------------------------------
class JsonlLogger:
    def __init__(self, path):
        self.path = path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self._lock = threading.Lock()
        self._fh = open(path, "a", encoding="utf-8", newline="\n")

    def write(self, event):
        with self._lock:
            self._fh.write(json.dumps(event, ensure_ascii=False) + "\n")
            self._fh.flush()

    def close(self):
        with self._lock:
            self._fh.close()


# ---------------------------------------------------------------------------
# Server loop
# ---------------------------------------------------------------------------
class Honeypot:
    def __init__(self, host, port, log_path, profile, keep_files=None):
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(
                f"refusing to bind to non-loopback host {host!r}: the honeypot "
                "must stay on 127.0.0.1 (see safety constraints)."
            )
        self.host = host
        self.port = port
        self.profile = profile
        self.vfs = VFS(FS_ROOT, profile=profile, keep_files=keep_files)
        self.logger = JsonlLogger(log_path)
        self._sock = None
        self._stop = threading.Event()
        self.bound_port = None

    def serve_forever(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self.bound_port = self._sock.getsockname()[1]
        self._sock.listen(8)
        self._sock.settimeout(0.5)
        print(f"[honeypot] listening on {self.host}:{self.bound_port} "
              f"profile={self.profile} (loopback only)")
        while not self._stop.is_set():
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(
                target=ShellSession(conn, addr, self.vfs, self.logger, self.profile).run,
                daemon=True,
            )
            t.start()

    def stop(self):
        self._stop.set()
        try:
            if self._sock:
                self._sock.close()
        except OSError:
            pass
        self.logger.close()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Local SSH-style honeypot (loopback only).")
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--log", default=DEFAULT_LOG)
    ap.add_argument("--profile", choices=["rich", "minimal"], default="rich")
    args = ap.parse_args(argv)

    hp = Honeypot(args.host, args.port, args.log, args.profile)
    try:
        hp.serve_forever()
    except KeyboardInterrupt:
        print("\n[honeypot] shutting down")
    finally:
        hp.stop()


if __name__ == "__main__":
    main()
