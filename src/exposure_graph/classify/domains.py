"""Domain normalization so different sources meet on the same service node.

A welcome email from `no-reply@email.spotify.com`, a saved password for
`https://accounts.spotify.com/`, and a cookie on `.spotify.com` all describe
one account: `service:spotify.com`.

`registrable_domain` approximates eTLD+1 without the full Public Suffix List.
It knows the common multi-part suffixes; a rare suffix just yields a slightly
wrong key, which costs a missed link in the graph, not a wrong finding.
"""

from __future__ import annotations

import ipaddress
import urllib.parse

MULTI_PART_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "org.nz", "co.jp", "ne.jp", "or.jp", "ac.jp",
    "co.in", "net.in", "org.in", "co.za", "co.kr", "co.il",
    "com.br", "com.mx", "com.ar", "com.co", "com.sg", "com.hk", "com.tw", "com.cn",
    "com.tr", "com.my", "com.ph", "com.vn", "com.pk", "com.ng", "com.eg", "com.sa",
})

# Services whose account is the user's identity provider: a credential or
# session for one of these domains is a credential for the connected account.
IDENTITY_PROVIDERS: dict[str, str] = {
    "google.com": "google",
    "gmail.com": "google",
    "googlemail.com": "google",
    "live.com": "microsoft",
    "microsoft.com": "microsoft",
    "microsoftonline.com": "microsoft",
    "outlook.com": "microsoft",
    "hotmail.com": "microsoft",
    "office.com": "microsoft",
    "apple.com": "apple",
    "icloud.com": "apple",
}


def host_of(value: str) -> str:
    """The lowercase host of a URL, email address, cookie domain, or bare host."""
    v = (value or "").strip().lower()
    if not v:
        return ""
    if "://" in v:
        try:
            v = urllib.parse.urlsplit(v).hostname or ""
        except ValueError:
            return ""
    elif "@" in v:
        v = v.rsplit("@", 1)[1]
    v = v.strip().strip(".").rstrip(">")
    if v.startswith("[") or v.count(":") > 1:  # IPv6 literal
        return v.strip("[]")
    return v.split(":", 1)[0].split("/", 1)[0]


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def registrable_domain(value: str) -> str:
    """Approximate eTLD+1: `mail.example.co.uk` → `example.co.uk`. Empty if none."""
    host = host_of(value)
    if not host or is_ip(host) or "." not in host:
        return host
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def service_node_id(value: str) -> str:
    """Graph node id for the third-party account at this domain."""
    return f"service:{registrable_domain(value)}"


def identity_provider(value: str) -> str | None:
    """'google', 'microsoft' or 'apple' when the domain belongs to an identity provider."""
    return IDENTITY_PROVIDERS.get(registrable_domain(value))
