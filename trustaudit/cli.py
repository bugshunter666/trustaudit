"""Command line entry point for trustaudit."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from typing import List, Optional

from . import __version__
from .stores import Finding, Origin, Store, all_stores, audit, source_index
from .x509 import Certificate

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 3


class Parser(argparse.ArgumentParser):
    """Usage errors exit 3, not argparse's default 2, so each code means one thing."""

    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"{self.prog}: {message}", file=sys.stderr)
        raise SystemExit(EXIT_USAGE)


def _cert_line(store: Store, cert: Certificate, origin: Optional[Origin]) -> str:
    bits = [store.kind, cert.label]
    if cert.subject_o:
        bits.append(cert.subject_o)
    where = origin.path if origin else "no source file"
    bits.append(f"from {where}")
    return "  " + "  ".join(bits)


CLIENTS = {
    "system": "curl, wget, git (OpenSSL build), Python without certifi",
    "python": "Python's requests, urllib3 and pip (they ship certifi)",
    "java": "Java and keytool (key store not read by this version)",
    "node": "Node, when NODE_EXTRA_CA_CERTS points at this file",
}


def _origin_counts(store: Store, index) -> dict:
    counts = {"distro": 0, "local": 0, "unknown": 0}
    for cert in store.certs:
        origin = index.get(cert.sha256)
        counts[origin.label if origin else "unknown"] += 1
    return counts


def render(stores: List[Store], findings: List[Finding], show_all: bool, index=None) -> str:
    out = [f"trustaudit {__version__}"]
    total = sum(s.count for s in stores)
    out.append(f"  {len(stores)} stores, {total} roots")
    out.append("")

    if findings:
        out.append("FINDINGS")
        for f in findings:
            mark = {"warning": "!", "notice": "*", "info": "-"}.get(f.severity, "-")
            out.append(f"  {mark} {f.title}")
            if f.cert is not None:
                out.append(f"    {f.cert.label}" + (f" ({f.cert.subject_o})" if f.cert.subject_o else ""))
                out.append(f"    store: {f.store}")
                if f.origin is not None:
                    out.append(f"    origin: {f.origin.path}")
            out.append(f"    {f.detail}")
        out.append("")
    else:
        out.append("FINDINGS")
        out.append("  none: every root has a known origin and none looks like an inspection CA")
        out.append("")

    out.append("STORES")
    for s in stores:
        if s.count:
            out.append(f"  {s.kind:<7} {s.path}  {s.count} roots")
            if index is not None:
                c = _origin_counts(s, index)
                if s.kind == "system":
                    out.append(f"          {c['distro']} from the distribution, "
                               f"{c['local']} added locally, {c['unknown']} with no source file")
                else:
                    out.append(f"          {c['distro'] + c['local']} also present in the system "
                               f"sources, {c['unknown']} only in this store")
        else:
            out.append(f"  {s.kind:<7} {s.path}  not read")
        out.append(f"          {s.description}")
    out.append("")

    out.append("WHO USES WHICH")
    for s in stores:
        client = CLIENTS.get(s.kind)
        if client:
            out.append(f"  {client}")
            out.append(f"      -> {s.path}")
    out.append("  node (default build)")
    out.append("      -> its own built-in root list, not a file on disk; NODE_EXTRA_CA_CERTS appends to it")
    out.append("")

    if show_all:
        out.append("CERTIFICATES")
        for s in stores:
            for cert in s.certs:
                origin = index.get(cert.sha256) if index is not None else None
                where = origin.path if origin else "no source file"
                out.append(f"  {s.kind:<7} {cert.label}  sha256:{cert.sha256[:16]}")
                out.append(f"          from {where}")
        out.append("")
    return "\n".join(out).rstrip()


def as_json(stores: List[Store], findings: List[Finding]) -> dict:
    return {
        "tool": "trustaudit",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "stores": [
            {
                "kind": s.kind,
                "path": s.path,
                "description": s.description,
                "count": s.count,
                "read": bool(s.certs),
            }
            for s in stores
        ],
        "findings": [
            {
                "code": f.code,
                "title": f.title,
                "detail": f.detail,
                "severity": f.severity,
                "store": f.store,
                "cert": f.cert.as_dict() if f.cert else None,
                "origin": {"label": f.origin.label, "path": f.origin.path} if f.origin else None,
            }
            for f in findings
        ],
    }


def snapshot(stores: List[Store]) -> dict:
    return {
        "tool": "trustaudit",
        "version": __version__,
        "saved_at": datetime.now(timezone.utc).isoformat(),
        "stores": [
            {"kind": s.kind, "path": s.path, "certs": [c.as_dict() for c in s.certs]}
            for s in stores
        ],
    }


def diff_snapshot(stores: List[Store], previous: dict) -> dict:
    def flatten(data) -> dict:
        out = {}
        for store in data.get("stores", []):
            for cert in store.get("certs", []):
                out[cert["sha256"]] = {
                    "store": store.get("kind", ""),
                    "label": cert.get("subject_cn") or cert.get("subject_o") or "(no name)",
                }
        return out

    before = flatten(previous)
    after = flatten(snapshot(stores))
    added = [dict(sha256=k, **after[k]) for k in sorted(set(after) - set(before))]
    removed = [dict(sha256=k, **before[k]) for k in sorted(set(before) - set(after))]
    return {"added": added, "removed": removed}


def main(argv: Optional[List[str]] = None) -> int:
    p = Parser(
        prog="trustaudit",
        description="Show which root certificates this machine trusts, which store "
                    "they come from, and which ones do not belong.",
        epilog="Examples:\n"
               "  trustaudit\n"
               "  trustaudit list --all\n"
               "  trustaudit save before.json\n"
               "  trustaudit diff before.json",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = p.add_subparsers(dest="command")

    listing = sub.add_parser("list", help="list certificates")
    listing.add_argument("--all", action="store_true", help="print every certificate")

    save = sub.add_parser("save", help="write a snapshot for later comparison")
    save.add_argument("file")

    diff = sub.add_parser("diff", help="compare against a saved snapshot")
    diff.add_argument("file")

    p.add_argument("--json", action="store_true", help="machine readable output")
    p.add_argument("--all", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--version", action="version", version=f"trustaudit {__version__}")

    args = p.parse_args(argv)

    if args.command == "save":
        stores = all_stores()
        try:
            with open(args.file, "w", encoding="utf-8") as fh:
                json.dump(snapshot(stores), fh, indent=2)
        except OSError as exc:
            print(f"trustaudit: cannot write {args.file}: {exc}", file=sys.stderr)
            return EXIT_USAGE
        print(f"saved {sum(s.count for s in stores)} roots from {len(stores)} stores to {args.file}")
        return EXIT_CLEAN

    if args.command == "diff":
        stores = all_stores()
        try:
            with open(args.file, "r", encoding="utf-8") as fh:
                previous = json.load(fh)
        except (OSError, ValueError) as exc:
            print(f"trustaudit: cannot read {args.file}: {exc}", file=sys.stderr)
            return EXIT_USAGE
        changes = diff_snapshot(stores, previous)
        if args.json:
            print(json.dumps(changes, indent=2))
        else:
            if not changes["added"] and not changes["removed"]:
                print("no change since the snapshot")
            for item in changes["added"]:
                print(f"+ {item['label']}  ({item['store']})  {item['sha256'][:16]}")
            for item in changes["removed"]:
                print(f"- {item['label']}  ({item['store']})  {item['sha256'][:16]}")
        return EXIT_FINDINGS if (changes["added"] or changes["removed"]) else EXIT_CLEAN

    stores = all_stores()
    index = source_index()
    findings = audit(stores, index)
    show_all = bool(getattr(args, "all", False))
    if args.json:
        print(json.dumps(as_json(stores, findings), indent=2, ensure_ascii=False))
    else:
        print(render(stores, findings, show_all, index))

    if not stores:
        print("trustaudit: no trust store found on this machine", file=sys.stderr)
        return EXIT_USAGE
    warnings = [f for f in findings if f.severity == "warning"]
    return EXIT_FINDINGS if warnings else EXIT_CLEAN


if __name__ == "__main__":
    raise SystemExit(main())
