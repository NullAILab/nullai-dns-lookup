"""
dns_lookup.py — DNS and WHOIS lookup library.

Wraps dnspython for multi-record queries and python-whois for registrar
information. All query functions return plain dataclass results so they
can be consumed programmatically or rendered by the CLI.
"""

from __future__ import annotations

import socket
import ipaddress
from dataclasses import dataclass, field
from typing import Optional

try:
    import dns.resolver
    import dns.reversename
    import dns.exception
except ImportError:
    raise ImportError(
        "dnspython not found. Install with:  pip install dnspython"
    )

try:
    import whois as _whois
    _WHOIS_AVAILABLE = True
except ImportError:
    _WHOIS_AVAILABLE = False


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------

@dataclass
class DnsRecord:
    record_type: str
    value: str
    ttl: int = 0


@dataclass
class DnsResult:
    domain: str
    records: list[DnsRecord] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass
class ReverseResult:
    ip: str
    hostnames: list[str] = field(default_factory=list)
    error: Optional[str] = None


@dataclass
class WhoisResult:
    domain: str
    registrar: Optional[str] = None
    creation_date: Optional[str] = None
    expiration_date: Optional[str] = None
    updated_date: Optional[str] = None
    name_servers: list[str] = field(default_factory=list)
    status: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    org: Optional[str] = None
    country: Optional[str] = None
    error: Optional[str] = None


# ---------------------------------------------------------------------------
# DNS query helpers
# ---------------------------------------------------------------------------

_DEFAULT_RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA")

_RESOLVER = dns.resolver.Resolver()
_RESOLVER.timeout = 5
_RESOLVER.lifetime = 10


def query_record(domain: str, rtype: str) -> list[DnsRecord]:
    """Return all records of *rtype* for *domain*, or [] on NXDOMAIN/NoAnswer."""
    records: list[DnsRecord] = []
    try:
        answers = _RESOLVER.resolve(domain, rtype)
        for rdata in answers:
            records.append(DnsRecord(
                record_type=rtype,
                value=rdata.to_text(),
                ttl=int(answers.rrset.ttl),
            ))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
            dns.resolver.NoNameservers, dns.exception.Timeout):
        pass
    except Exception as exc:
        records.append(DnsRecord(record_type=rtype, value=f"[error: {exc}]"))
    return records


def lookup(domain: str, record_types: tuple[str, ...] = _DEFAULT_RECORD_TYPES) -> DnsResult:
    """
    Query multiple record types for *domain* in one call.

    Args:
        domain:       Hostname or domain name.
        record_types: Tuple of DNS record type strings to query.

    Returns:
        DnsResult with all records found across the requested types.
    """
    result = DnsResult(domain=domain)
    for rtype in record_types:
        result.records.extend(query_record(domain, rtype))
    return result


def reverse_lookup(ip_str: str) -> ReverseResult:
    """
    Perform a PTR (reverse DNS) lookup on *ip_str*.

    Accepts dotted-decimal IPv4 or colon-notation IPv6.
    """
    result = ReverseResult(ip=ip_str)
    try:
        # Validate the address first
        ipaddress.ip_address(ip_str)
        rev_name = dns.reversename.from_address(ip_str)
        answers = _RESOLVER.resolve(rev_name, "PTR")
        result.hostnames = [str(r) for r in answers]
    except ValueError as exc:
        result.error = f"Invalid IP address: {exc}"
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        result.error = "No PTR record found"
    except dns.resolver.NoNameservers:
        result.error = "No nameservers could be reached"
    except dns.exception.Timeout:
        result.error = "Query timed out"
    except Exception as exc:
        result.error = str(exc)
    return result


def getaddrinfo_lookup(host: str) -> list[str]:
    """
    Use the system resolver (getaddrinfo) to resolve *host*.
    Returns a list of IP address strings (may include both v4 and v6).
    """
    try:
        infos = socket.getaddrinfo(host, None)
        return list(dict.fromkeys(info[4][0] for info in infos))
    except socket.gaierror as exc:
        return [f"[error: {exc}]"]


# ---------------------------------------------------------------------------
# WHOIS
# ---------------------------------------------------------------------------

def whois_lookup(domain: str) -> WhoisResult:
    """Return WHOIS registration data for *domain*."""
    result = WhoisResult(domain=domain)

    if not _WHOIS_AVAILABLE:
        result.error = "python-whois not installed (pip install python-whois)"
        return result

    try:
        w = _whois.whois(domain)

        def _str(val) -> Optional[str]:
            if val is None:
                return None
            if isinstance(val, list):
                val = val[0] if val else None
            return str(val).strip() if val else None

        def _list(val) -> list[str]:
            if val is None:
                return []
            if isinstance(val, str):
                return [val.strip()]
            return [str(v).strip() for v in val if v]

        result.registrar       = _str(w.registrar)
        result.creation_date   = _str(w.creation_date)
        result.expiration_date = _str(w.expiration_date)
        result.updated_date    = _str(w.updated_date)
        result.name_servers    = _list(w.name_servers)
        result.status          = _list(w.status)
        result.emails          = _list(w.emails)
        result.org             = _str(w.org)
        result.country         = _str(w.country)

    except Exception as exc:
        result.error = str(exc)

    return result
