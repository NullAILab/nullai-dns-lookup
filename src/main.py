"""
main.py — DNS Lookup CLI

Subcommands:
    lookup   <domain>  Query multiple DNS record types at once
    reverse  <ip>      Reverse (PTR) lookup
    whois    <domain>  WHOIS registration info
    system   <host>    System resolver (getaddrinfo)

Options:
    --types  A,MX,NS,...   Record types to query (lookup subcommand)
    --json                 Output as JSON
    -q, --quiet            Suppress decorative headers

Usage:
    python main.py lookup example.com
    python main.py lookup example.com --types A,AAAA,MX,TXT
    python main.py reverse 93.184.216.34
    python main.py whois example.com
    python main.py system scanme.nmap.org
    python main.py lookup example.com --json
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

from dns_lookup import (
    lookup, reverse_lookup, whois_lookup, getaddrinfo_lookup,
    _DEFAULT_RECORD_TYPES,
)


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def _separator(title: str = "", width: int = 56) -> str:
    if title:
        pad = (width - len(title) - 2) // 2
        return "─" * pad + f" {title} " + "─" * (width - pad - len(title) - 2)
    return "─" * width


def render_lookup(result, *, quiet: bool) -> None:
    if not quiet:
        print(f"\n{_separator('DNS LOOKUP')}")
        print(f"  Domain : {result.domain}")
        print(_separator())

    if not result.records:
        print("  No records found.")
    else:
        # group by type
        by_type: dict[str, list] = {}
        for r in result.records:
            by_type.setdefault(r.record_type, []).append(r)

        for rtype, records in by_type.items():
            for r in records:
                print(f"  {rtype:<8} {r.ttl:>6}s   {r.value}")

    if result.errors:
        for err in result.errors:
            print(f"  [!] {err}", file=sys.stderr)
    print()


def render_reverse(result, *, quiet: bool) -> None:
    if not quiet:
        print(f"\n{_separator('REVERSE DNS')}")
        print(f"  IP : {result.ip}")
        print(_separator())

    if result.error:
        print(f"  [!] {result.error}")
    elif result.hostnames:
        for h in result.hostnames:
            print(f"  PTR   {h}")
    else:
        print("  No PTR record found.")
    print()


def render_whois(result, *, quiet: bool) -> None:
    if not quiet:
        print(f"\n{_separator('WHOIS')}")
        print(f"  Domain : {result.domain}")
        print(_separator())

    if result.error:
        print(f"  [!] {result.error}")
        print()
        return

    def row(label: str, val) -> None:
        if val:
            if isinstance(val, list):
                for i, v in enumerate(val):
                    print(f"  {label if i == 0 else ' ' * len(label):<22} {v}")
            else:
                print(f"  {label:<22} {val}")

    row("Registrar",       result.registrar)
    row("Created",         result.creation_date)
    row("Expires",         result.expiration_date)
    row("Updated",         result.updated_date)
    row("Organisation",    result.org)
    row("Country",         result.country)
    row("Name servers",    result.name_servers)
    row("Status",          result.status)
    row("Emails",          result.emails)
    print()


def render_system(host: str, addrs: list[str], *, quiet: bool) -> None:
    if not quiet:
        print(f"\n{_separator('SYSTEM RESOLVER')}")
        print(f"  Host : {host}")
        print(_separator())
    for addr in addrs:
        print(f"  {addr}")
    print()


# ---------------------------------------------------------------------------
# JSON output
# ---------------------------------------------------------------------------

def output_json(obj) -> None:
    if hasattr(obj, "__dataclass_fields__"):
        print(json.dumps(asdict(obj), default=str, indent=2))
    else:
        print(json.dumps(obj, default=str, indent=2))


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dns-lookup",
        description="DNS and WHOIS lookup toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("--json",  action="store_true", help="Output as JSON")
    p.add_argument("-q", "--quiet", action="store_true", help="Suppress headers")

    sub = p.add_subparsers(dest="command", required=True)

    # lookup
    lu = sub.add_parser("lookup", help="Query DNS records")
    lu.add_argument("domain")
    lu.add_argument(
        "--types", default=",".join(_DEFAULT_RECORD_TYPES),
        help=f"Comma-separated record types (default: {','.join(_DEFAULT_RECORD_TYPES)})"
    )

    # reverse
    rev = sub.add_parser("reverse", help="Reverse (PTR) DNS lookup")
    rev.add_argument("ip", help="IPv4 or IPv6 address")

    # whois
    who = sub.add_parser("whois", help="WHOIS registration lookup")
    who.add_argument("domain")

    # system
    sys_p = sub.add_parser("system", help="System resolver (getaddrinfo)")
    sys_p.add_argument("host")

    return p


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "lookup":
        rtypes = tuple(t.strip().upper() for t in args.types.split(",") if t.strip())
        result = lookup(args.domain, record_types=rtypes)
        if args.json:
            output_json(result)
        else:
            render_lookup(result, quiet=args.quiet)

    elif args.command == "reverse":
        result = reverse_lookup(args.ip)
        if args.json:
            output_json(result)
        else:
            render_reverse(result, quiet=args.quiet)

    elif args.command == "whois":
        result = whois_lookup(args.domain)
        if args.json:
            output_json(result)
        else:
            render_whois(result, quiet=args.quiet)

    elif args.command == "system":
        addrs = getaddrinfo_lookup(args.host)
        if args.json:
            print(json.dumps({"host": args.host, "addresses": addrs}, indent=2))
        else:
            render_system(args.host, addrs, quiet=args.quiet)


if __name__ == "__main__":
    main()
