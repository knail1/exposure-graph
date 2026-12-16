"""Merge collector results into one exposure graph and link what the sources can't link alone.

Most cross-source links happen by id: the Gmail collector's `service:spotify.com`
and the Chrome collector's `service:spotify.com` are the same node. This module
adds the links no single collector can see:

- Identity providers. A saved password or a session for google.com is a key to
  the user's Google account, and that account is the connected mailbox and
  Drive. So `service:google.com` gets a CONTROLS edge to every connected Google
  account (likewise Microsoft). We don't read saved usernames, so with several
  Google accounts we can't tell which one a password belongs to; each gets the
  edge. That overstates reach slightly, never understates it.
- The person. `person:self` is the root for display (CONTROLS edges to accounts
  and devices). It never carries findings, so it's never an attack entry point.
"""

from __future__ import annotations

from typing import Sequence

from ..classify.domains import IDENTITY_PROVIDERS
from ..model import CollectorResult
from .model import Edge, EdgeType, Graph, Node, NodeType

PERSON_ID = "person:self"


def build_graph(results: Sequence[CollectorResult]) -> tuple[Graph, list[str]]:
    """Return the merged graph and plain-language warnings about dropped or patched data."""
    g = Graph()
    g.add_node(Node(PERSON_ID, NodeType.PERSON, "You"))
    warnings: list[str] = []

    for r in results:  # all nodes first, so edges may cross collectors
        for n in r.nodes:
            try:
                g.add_node(n)
            except ValueError as e:
                warnings.append(f"{r.source}: {e}")
    for r in results:
        for e in r.edges:
            try:
                g.add_edge(e)
            except (KeyError, ValueError) as err:
                warnings.append(f"{r.source}: dropped an edge ({err})")
    for r in results:
        for f in r.findings:
            if f.asset not in g:
                g.add_node(Node(f.asset, NodeType.SETTING, f.title, {"placeholder": True}))
                warnings.append(f"{r.source}: a finding pointed at an unknown node; added a placeholder")

    _link_identity_providers(g)
    _link_person(g)
    return g, warnings


def _link_identity_providers(g: Graph) -> None:
    for provider in sorted(set(IDENTITY_PROVIDERS.values())):
        accounts = [n.id for n in g.nodes_of(NodeType.EMAIL_ACCOUNT) if n.id.startswith(f"email:{provider}:")]
        if not accounts:
            continue
        for domain, p in sorted(IDENTITY_PROVIDERS.items()):
            service = f"service:{domain}"
            if p != provider or service not in g:
                continue
            g.nodes[service].attrs["identity_provider"] = provider
            for account in accounts:
                g.add_edge(Edge(service, account, EdgeType.CONTROLS, {"via": "identity_provider"}))


def _link_person(g: Graph) -> None:
    for n in list(g.nodes.values()):
        if n.type in (NodeType.EMAIL_ACCOUNT, NodeType.DEVICE):
            g.add_edge(Edge(PERSON_ID, n.id, EdgeType.CONTROLS, {"via": "owner"}))
