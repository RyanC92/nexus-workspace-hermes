"""Egress policy: which destinations a device host may name.

Deny-by-default SSRF guard for user-supplied device destinations. It is called
when a device is created and must be called again every time a connection is
opened, because a DNS answer trusted once can be rebound later:

* a literal IPv4/IPv6 address is checked directly, and legacy/ambiguous numeric
  forms (2130706433, 0x7f.0.0.1, 127.1) are refused outright;
* a hostname is resolved with socket.getaddrinfo twice, and every address from
  either lookup must pass the address policy, so a flip from a public to a
  private answer is refused while round-robin public answers stay usable;
* every A/AAAA answer must be globally routable, unless the address (or the
  hostname itself) is listed in NEXUS_EGRESS_ALLOWLIST;
* RFC1918, loopback, link-local, CGNAT, ULA and cloud-metadata ranges are
  always refused unless explicitly allowlisted;
* only the protocol's whitelisted ports may be targeted.

Create-time validation is not enough on its own. A name validated while it
answered a public address can be rebound later, so the connection path must
call :func:`resolve_validated_address` at use time and dial the address it
returns instead of resolving again. Pass `stored=` the create-time validated
answer set to refuse any answer that changed since the device was saved.

NEXUS_EGRESS_ALLOWLIST is a comma-separated list, read on every call:

* an IP literal (10.0.0.21) allows exactly that address;
* a CIDR network (10.0.0.0/24, fd00::/8) allows its addresses. Entries are
  parsed strictly: 10.0.0.1/8 (host bits set) is a configuration error, not a
  silent 10.0.0.0/8. A bare IP still works as a single-address network;
* a hostname (jump.internal) allows that name even when the app container
  cannot resolve it (split-horizon DNS). If it does resolve, every address
  must still pass the address policy.

Allowlisting a hostname therefore does not authorise its private addresses:
add the address or CIDR as well. That keeps a name that later resolves into
the intranet from smuggling SSRF past the guard.

validate_allowlist_config() fails fast in production (NEXUS_ENV=production) on
entries that are neither an IP/CIDR nor a syntactically valid hostname, the
same way a missing NEXUS_SECRET_KEY or NEXUS_TOTP_KEK does.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket

ALLOWLIST_ENV = 'NEXUS_EGRESS_ALLOWLIST'

# Shared with app.main.valid_host: one definition for host syntax.
HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$')

# Characters that can never appear in a hostname destination.
_URL_JUNK = frozenset('/@?#\\')

# Destination ports NEXUS may target per protocol. Anything else is refused.
PROTOCOL_PORTS: dict[str, frozenset[int]] = {
    'SSH': frozenset({22}),
    'SFTP': frozenset({22}),
    'RDP': frozenset({3389}),
    'VNC': frozenset({5900, 5901, 5902, 5903}),
    'RUSTDESK': frozenset({21115, 21116, 21117, 21118, 21119}),
    'GUACAMOLE': frozenset({8080, 8443}),
}

# Ranges that must never be reached, independent of what is_global reports.
# Kept explicit for review: metadata endpoints, CGNAT and reserved space.
_BLOCKED_NETWORKS = tuple(ipaddress.ip_network(network, strict=False) for network in (
    '0.0.0.0/8',
    '10.0.0.0/8',
    '100.64.0.0/10',        # CGNAT, includes some cloud metadata services
    '127.0.0.0/8',
    '169.254.0.0/16',       # link-local, includes 169.254.169.254
    '172.16.0.0/12',
    '192.0.0.0/24',
    '192.0.2.0/24',
    '192.168.0.0/16',
    '198.18.0.0/15',
    '198.51.100.0/24',
    '203.0.113.0/24',
    '224.0.0.0/4',
    '240.0.0.0/4',
    '255.255.255.255/32',
    '::/128',
    '::1/128',
    '100::/64',
    '2001:db8::/32',
    'fc00::/7',             # unique-local, includes fd00:ec2::254
    'fe80::/10',
    'ff00::/8',
    '64:ff9b::/96',         # NAT64: could translate to a blocked IPv4
))


def _allowlist_entries() -> tuple[str, ...]:
    """Parse NEXUS_EGRESS_ALLOWLIST at call time (empty by default)."""
    raw = os.environ.get(ALLOWLIST_ENV, '')
    entries = []
    for item in raw.split(','):
        entry = item.strip().lower().rstrip('.')
        if entry:
            entries.append(entry)
    return tuple(entries)


def validate_allowlist_config() -> tuple[str, ...]:
    """Return malformed allowlist entries; raise in production.

    A valid entry is an IP literal, a CIDR network without host bits, or a
    syntactically valid hostname. Development and test tolerate (ignore)
    malformed entries; a production deployment refuses to start, matching the
    NEXUS_SECRET_KEY / NEXUS_TOTP_KEK fail-fast gates.
    """
    malformed = []
    for entry in _allowlist_entries():
        try:
            ipaddress.ip_network(entry, strict=True)
            continue
        except ValueError:
            pass
        if HOSTNAME_RE.match(entry):
            continue
        malformed.append(entry)
    if malformed and os.environ.get('NEXUS_ENV') == 'production':
        raise RuntimeError(
            'NEXUS_EGRESS_ALLOWLIST has malformed entries (%s); use IPs, CIDR '
            'networks without host bits, or hostnames, comma-separated'
            % ', '.join(malformed))
    return tuple(malformed)


def is_host_allowed(host: object) -> bool:
    """True when host is explicitly allowlisted by name, IP literal or CIDR."""
    if not isinstance(host, str):
        return False
    name = host.strip().lower().rstrip('.')
    if not name:
        return False
    entries = _allowlist_entries()
    if name in entries:
        return True
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        return False
    for entry in entries:
        try:
            network = ipaddress.ip_network(entry, strict=True)
        except ValueError:
            continue
        if address.version == network.version and address in network:
            return True
    return False


def protocol_ports(protocol: object) -> frozenset[int] | None:
    """Whitelisted destination ports for a protocol, or None when unknown."""
    if not isinstance(protocol, str):
        return None
    return PROTOCOL_PORTS.get(protocol.strip().upper())


def is_port_allowed(protocol: object, port: object) -> bool:
    """True when port is in the protocol's whitelist; unknown protocols deny."""
    ports = protocol_ports(protocol)
    if ports is None:
        return False
    if isinstance(port, bool):
        return False
    try:
        number = int(port)
    except (TypeError, ValueError):
        return False
    if not 1 <= number <= 65535:
        return False
    return number in ports


def is_ambiguous_ip_literal(value: object) -> bool:
    """True for legacy numeric IPv4 forms that resolve to a dotted address.

    socket.inet_aton accepts 2130706433, 0x7f.0.0.1 and 127.1 while ipaddress
    refuses them, which is exactly the ambiguity an SSRF filter must not
    inherit.
    """
    if not isinstance(value, str) or not value:
        return False
    try:
        ipaddress.ip_address(value)
        return False
    except ValueError:
        pass
    try:
        socket.inet_aton(value)
    except OSError:
        return False
    return True


def _address_allowed(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if is_host_allowed(str(address)):
        return True
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return _address_allowed(address.ipv4_mapped)
    if any(address.version == network.version and address in network
           for network in _BLOCKED_NETWORKS):
        return False
    return address.is_global


def _resolve(host: str) -> frozenset[str]:
    """All unique A/AAAA addresses for host, as strings."""
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    addresses = set()
    for family, _socktype, _proto, _canonname, sockaddr in infos:
        if family in (socket.AF_INET, socket.AF_INET6):
            addresses.add(sockaddr[0].split('%', 1)[0])
    return frozenset(addresses)


def _validate_destination(host, protocol=None, port=None):
    """Shared syntax and address-policy checks: (value, literal) or None.

    Checks everything that does not need DNS: string shape, URL junk, ambiguous
    numeric IPv4 forms, protocol/port whitelist, and (for an address literal)
    the allowlist/blocked-range policy. Used by both the create-time and the
    use-time validators so the two cannot drift apart.
    """
    if not isinstance(host, str):
        return None
    value = host.strip()
    if not value or len(value) > 255:
        return None
    if any(ch.isspace() or ch in _URL_JUNK for ch in value):
        return None
    if protocol is not None:
        if protocol_ports(protocol) is None:
            return None
        if port is not None and not is_port_allowed(protocol, port):
            return None
    elif port is not None:
        return None
    if is_ambiguous_ip_literal(value):
        return None
    try:
        literal = ipaddress.ip_address(value)
    except ValueError:
        literal = None
    if literal is not None and not _address_allowed(literal):
        return None
    return value, literal


def resolve_validated_answers(host: object, protocol: object = None,
                               port: object = None):
    """Return the create-time validated answer set, or None when refused.

    For an address literal the set is that one address. For a hostname every
    A/AAAA answer from two consecutive lookups must pass the address policy
    (a public answer followed by a private one is a rebinding attempt, while
    unrelated public round-robin answers are fine), and both lookups' answers
    are returned so the caller can persist them on the device for the
    connection-time stored= comparison.

    An unresolvable hostname is accepted only when the name itself is
    allowlisted (split-horizon DNS); it returns an empty tuple because no
    address was validated. None means the destination is refused.

    Persist None, not an empty collection, for a split-horizon name: passing
    stored=None to :func:`resolve_validated_address` re-resolves under the
    policy, while stored=[] refuses every answer because none can match.
    """
    checked = _validate_destination(host, protocol, port)
    if checked is None:
        return None
    value, literal = checked
    if literal is not None:
        return (str(literal),)

    try:
        first = _resolve(value)
        second = _resolve(value)
    except (socket.gaierror, OSError, UnicodeError):
        # Unresolvable here. Only a static allowlist entry for the name may
        # keep it usable; the connection path must validate again.
        return () if is_host_allowed(value) else None
    answers = first | second
    if not answers:
        return None
    validated = []
    for candidate in answers:
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            return None
        if not _address_allowed(address):
            return None
        validated.append(str(address))
    return tuple(sorted(validated))


def resolve_and_validate(host: object, protocol: object = None, port: object = None) -> bool:
    """True when host may be used as an egress destination.

    protocol (canonical NEXUS protocol name) and port are optional at the
    create-time call, which validates a host only; a caller that knows the
    destination port must pass both so the per-protocol whitelist applies.
    """
    return resolve_validated_answers(host, protocol, port) is not None


def resolve_validated_address(host, protocol=None, port=None, stored=None):
    """Resolve at connection time and return the single address to dial.

    This is the use-time companion to :func:`resolve_and_validate`. It
    validates exactly like the create-time check (syntax, ambiguous numeric
    forms, allowlist, blocked ranges, protocol/port whitelist), resolves the
    name once, and returns the address the caller must connect to. The caller
    MUST dial the returned literal and MUST NOT resolve the name again, or a
    name that was public at create time can be rebound into the intranet
    between the check and the connection.

    stored is the set of addresses validated when the device was saved, or
    None when none could be validated (an allowlisted split-horizon name).
    None skips the comparison and re-resolves under the policy; an empty
    collection is stricter and refuses every answer. When given, every current
    answer must still pass the address policy and the returned dial address
    must be in that set: public round-robin changes are tolerated, but a name
    that newly answers private space, or answers only addresses it never
    answered when saved, is refused. Returns None when the destination is
    refused or a name does not resolve (nothing validated to dial).
    """
    checked = _validate_destination(host, protocol, port)
    if checked is None:
        return None
    value, literal = checked
    if literal is not None:
        return str(literal)

    try:
        answers = _resolve(value)
    except (socket.gaierror, OSError, UnicodeError):
        return None
    if not answers:
        return None
    expected = None
    if stored is not None:
        expected = set()
        for item in stored:
            try:
                expected.add(str(ipaddress.ip_address(str(item))))
            except ValueError:
                return None
    validated = []
    for candidate in sorted(answers):
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            return None
        if not _address_allowed(address):
            return None
        validated.append(address)
    if expected is not None:
        # Round-robin DNS may add public answers at any time; dial one that was
        # validated when the device was saved rather than trusting a new one.
        dialable = [address for address in validated if str(address) in expected]
        if not dialable:
            return None
        return str(dialable[0])
    return str(validated[0])
