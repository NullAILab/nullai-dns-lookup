# Architecture Notes — DNS Lookup CLI

## Library choice: dnspython

`socket.getaddrinfo` only resolves A/AAAA records through the OS resolver and
does not expose TTLs, MX preferences, SOA fields, or TXT strings. dnspython
queries resolvers directly and gives us typed RRset objects with full control
over record type, TTL, and raw rdata. It also supports custom resolver
configuration (alternative nameservers, timeout, lifetime).

`python-whois` is the de facto standard for WHOIS parsing — it normalises the
wildly inconsistent WHOIS output formats from hundreds of registrars into a
consistent object. It is kept optional so the core DNS tool works without it.

## Dataclass-first design

All query functions return dataclasses (DnsResult, ReverseResult, WhoisResult).
This means:
- The CLI renderer and a future JSON exporter share the same data model
- `dataclasses.asdict()` gives free JSON serialisation
- Unit tests can assert on fields without parsing formatted strings

## --json flag

Adding `--json` separates rendering from data. Any downstream tool can pipe
to `jq` or import results directly. The renderer is just one of many possible
consumers of the query layer.

## Error handling strategy

DNS queries fail in many expected ways: NXDOMAIN, NoAnswer, NoNameservers,
Timeout. These are not exceptions — they are valid domain states. The design
captures them as `error` fields in the result rather than raising, so a bulk
lookup of many domains does not abort on the first failure.

## Reverse DNS

`dns.reversename.from_address(ip)` converts `93.184.216.34` to
`34.216.184.93.in-addr.arpa` automatically. The PTR query returns the
canonical hostname(s) registered for that address.
