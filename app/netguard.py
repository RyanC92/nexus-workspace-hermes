"""Outbound target validation for user-supplied device hosts.

A device hostname is attacker-controlled input that the future connection
broker will dial from inside the container network. Without a guard it becomes
a server-side request forgery (SSRF) pivot into loopback-only services, the
Docker network and cloud metadata endpoints.

validate_device_host() fails closed: names that do not resolve are rejected,
every resolved address is checked, and the optional NEXUS_ALLOWED_HOSTS
allowlist can only narrow the set of targets. Private RFC 1918 ranges remain
allowed because remote-access targets normally live there; link-local and
metadata ranges are never allowed.
"""
import ipaddress
import os
import socket

# Never permitted, in any environment, even via the allowlist.
ALWAYS_BLOCKED_NETWORKS = (
    ipaddress.ip_network('169.254.0.0/16'),  # link-local, includes 169.254.169.254
    ipaddress.ip_network('fe80::/10'),  # IPv6 link-local
)
UNSPECIFIED_NETWORKS = (
    ipaddress.ip_network('0.0.0.0/32'),
    ipaddress.ip_network('::/128'),
)
LOOPBACK_NETWORKS = (
    ipaddress.ip_network('127.0.0.0/8'),
    ipaddress.ip_network('::1/128'),
)
METADATA_HOSTNAMES = frozenset({
    'metadata',
    'metadata.google.internal',
    'metadata.goog',
    'metadata.azure.internal',
    'instance-data',
    'instance-data.ec2.internal',
})
MAX_HOST_LENGTH = 255


def _normalized(host):
    value = (host or '').strip().lower()
    # Accept IP, hostname or URL: strip any scheme/path/port the caller may
    # have pasted so the validator always sees a bare host.
    if '://' in value:
        try:
            from urllib.parse import urlsplit
            value = (urlsplit(value).hostname or '').strip().lower()
        except ValueError:
            value = value.split('://', 1)[-1].split('/', 1)[0]
    if value.startswith('['):
        end = value.find(']')
        if end != -1:
            value = value[1:end]
    elif value.count(':') == 1:
        name, _, port = value.partition(':')
        if port.isdigit():
            value = name
    # Strip a trailing path if a bare host/path was supplied.
    value = value.split('/', 1)[0]
    return value.rstrip('.')


def _is_metadata_name(value):
    return any(value == name or value.endswith('.' + name) for name in METADATA_HOSTNAMES)


def _literal_ip(value):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _unwrap(ip):
    """Map ::ffff:a.b.c.d back to IPv4 so range checks cannot be bypassed."""
    return getattr(ip, 'ipv4_mapped', None) or ip


def _resolve(value):
    infos = socket.getaddrinfo(value, None, type=socket.SOCK_STREAM)
    addresses = []
    for info in infos:
        raw = info[4][0].split('%', 1)[0]
        try:
            addresses.append(_unwrap(ipaddress.ip_address(raw)))
        except ValueError:
            continue
    return addresses


def _allowlist():
    raw = os.environ.get('NEXUS_ALLOWED_HOSTS', '')
    names, networks = set(), []
    for entry in raw.split(','):
        entry = entry.strip().lower()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            names.add(entry.rstrip('.'))
    return names, networks


def _loopback_allowed():
    # Loopback targets are a local-development convenience only. Production
    # (NEXUS_ENV=production) always rejects them.
    return os.environ.get('NEXUS_ENV', 'development') != 'production'


def validate_device_host(host, *, resolve=True):
    """Validate a device target before storing or dialling it.

    Returns (allowed, reason). reason is a stable code that is safe to audit
    and never contains the host itself. Checks run in this order: metadata
    hostnames, resolution (fail closed), link-local/unspecified ranges (always
    blocked), loopback (development only) and the optional exact-name/CIDR
    allowlist.

    Callers must invoke this again immediately before opening a connection:
    DNS can be re-pointed after the record was saved (DNS rebinding).
    """
    value = _normalized(host)
    if not value:
        return False, 'empty'
    if len(value) > MAX_HOST_LENGTH:
        return False, 'too_long'
    if _is_metadata_name(value):
        return False, 'metadata_hostname'

    names, networks = _allowlist()
    name_allowed = value in names
    literal = _literal_ip(value)
    addresses = [literal] if literal else []
    if not addresses and resolve:
        try:
            addresses = _resolve(value)
        except (socket.gaierror, OSError, UnicodeError):
            if not name_allowed:
                return False, 'unresolvable'
            addresses = []
    if not addresses and not name_allowed:
        return False, 'unresolvable'

    for address in addresses:
        address = _unwrap(address)
        if any(address in network for network in ALWAYS_BLOCKED_NETWORKS):
            return False, 'link_local'
        if any(address in network for network in UNSPECIFIED_NETWORKS):
            return False, 'unspecified'
        if address.is_loopback or any(address in network for network in LOOPBACK_NETWORKS):
            if not _loopback_allowed():
                return False, 'loopback'
    if names or networks:
        if not name_allowed and not any(address in network for address in addresses for network in networks):
            return False, 'not_allowlisted'
    return True, ''
