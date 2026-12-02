#!/usr/bin/env python3
"""credential-shield command line.

  shield.py hook <Event>          run as a Claude Code hook (JSON on stdin)
  shield.py scan <path>...        list what would be masked (never prints values)
  shield.py mask <path>           print the file as Claude would see it
  shield.py filter [--profile P]  mask stdin to stdout
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from credential_shield import __version__  # noqa: E402
from credential_shield.config import load_config  # noqa: E402
from credential_shield.filetypes import profile_for_path  # noqa: E402
from credential_shield.hooks import run_hook  # noqa: E402
from credential_shield.masker import Masker  # noqa: E402

PROFILES = ("auto", "env", "properties", "conf", "yaml", "xml", "json", "netrc", "pgpass", "htpasswd", "text")


def _read(path):
    with open(path, "rb") as fh:
        return fh.read().decode("utf-8", errors="replace")


def _iter_files(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in (".git", "node_modules", ".venv", "venv", "__pycache__", "target", "build", "dist")]
                for f in sorted(files):
                    yield os.path.join(root, f)
        else:
            yield p


def cmd_scan(args):
    cfg = load_config(os.getcwd())
    masker = Masker(cfg)
    total = 0
    for path in _iter_files(args.paths):
        try:
            if os.path.getsize(path) > 4 * 1024 * 1024:
                continue
            raw = open(path, "rb").read()
        except OSError as exc:
            sys.stderr.write("%s: %s\n" % (path, exc))
            continue
        if b"\0" in raw[:8192]:
            continue
        text = raw.decode("utf-8", errors="replace")
        if cfg.is_excluded(path, os.getcwd()):
            continue
        profile = args.profile or profile_for_path(path, text, cfg.profile_override(path, os.getcwd()))
        res = masker.mask(text, profile)
        if not res.count:
            continue
        total += res.count
        print("%s  [%s]  %d value(s)" % (path, profile, res.count))
        for f in res.findings:
            print("  line %-5d %-22s %s" % (f.line, f.kind, f.key or ""))
    if total == 0:
        print("no credentials found")
    return 1 if (total and args.fail) else 0


def cmd_mask(args):
    cfg = load_config(os.getcwd())
    text = _read(args.path)
    profile = args.profile or profile_for_path(args.path, text, cfg.profile_override(args.path, os.getcwd()))
    sys.stdout.write(Masker(cfg).mask(text, profile).text)
    return 0


def cmd_filter(args):
    cfg = load_config(os.getcwd())
    text = sys.stdin.read()
    sys.stdout.write(Masker(cfg).mask(text, args.profile or "text").text)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="credential-shield", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="cmd")

    p = sub.add_parser("hook", help="run as a Claude Code hook")
    p.add_argument("event", nargs="?", help="hook event name (defaults to hook_event_name from stdin)")

    p = sub.add_parser("scan", help="report credentials found in files (values are never printed)")
    p.add_argument("paths", nargs="+")
    p.add_argument("--profile", choices=PROFILES)
    p.add_argument("--fail", action="store_true", help="exit 1 when anything is found")

    p = sub.add_parser("mask", help="print a file with credentials masked")
    p.add_argument("path")
    p.add_argument("--profile", choices=PROFILES)

    p = sub.add_parser("filter", help="mask stdin to stdout")
    p.add_argument("--profile", choices=PROFILES)

    args = parser.parse_args(argv)
    if args.cmd == "hook":
        return run_hook(args.event)
    if args.cmd == "scan":
        return cmd_scan(args)
    if args.cmd == "mask":
        return cmd_mask(args)
    if args.cmd == "filter":
        return cmd_filter(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
