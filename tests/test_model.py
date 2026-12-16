import pytest

from exposure_graph.graph.model import Edge, EdgeType, Graph, Node, NodeType
from exposure_graph.model import (
    Breadth, CollectorResult, Effort, Finding, Remediation, Severity, SourceStatus,
)


def finding(**kw):
    base = dict(
        source="macos", exposure_type="filevault_off", title="Disk encryption is off",
        asset="device:local", sensitivity=0.9, breadth=Breadth.LOCAL, exploitability=0.9,
        remediation=Remediation("Turn on FileVault", "x-apple.systempreferences:x", Effort.MEDIUM),
    )
    base.update(kw)
    return Finding(**base)


def test_risk_is_product_and_severity_follows():
    f = finding()
    assert f.risk == pytest.approx(0.9 * 0.6 * 0.9)
    assert f.severity == Severity.HIGH
    assert finding(sensitivity=1.0, breadth=Breadth.PUBLIC, exploitability=1.0).severity == Severity.CRITICAL
    assert finding(sensitivity=0.1, breadth=Breadth.PRIVATE, exploitability=0.1).severity == Severity.INFO


def test_id_is_stable_and_ignores_presentation():
    a = finding()
    b = finding(title="Different words", sensitivity=0.5, evidence={"n": 1})
    assert a.id == b.id
    assert finding(key="other").id != a.id
    assert finding(asset="device:other").id != a.id


def test_every_finding_needs_a_fix_and_valid_ranges():
    with pytest.raises(ValueError, match="remediation"):
        finding(remediation=Remediation(""))
    with pytest.raises(ValueError, match="sensitivity"):
        finding(sensitivity=1.5)
    with pytest.raises(ValueError, match="title"):
        finding(title="")


def test_finding_and_result_round_trip():
    r = CollectorResult("macos", findings=[finding(evidence={"state": "off"})],
                        nodes=[Node("device:local", NodeType.DEVICE, "Mac")], stats={"checks": 3})
    r.degrade("TCC: Full Disk Access not granted")
    assert r.status == SourceStatus.PARTIAL
    back = CollectorResult.from_dict(r.to_dict())
    assert back.findings[0].to_dict() == r.findings[0].to_dict()
    assert back.nodes[0].type == NodeType.DEVICE and back.notes == r.notes


def test_graph_merges_nodes_and_attrs():
    g = Graph()
    g.add_node(Node("service:spotify.com", NodeType.SERVICE_ACCOUNT, "",
                    {"first_seen": 200.0, "last_seen": 300.0, "evidence": ["signup"], "leaked": False}))
    g.add_node(Node("service:spotify.com", NodeType.SERVICE_ACCOUNT, "spotify.com",
                    {"first_seen": 100.0, "last_seen": 250.0, "evidence": ["reset"], "leaked": True}))
    n = g.nodes["service:spotify.com"]
    assert n.label == "spotify.com"
    assert n.attrs == {
        "first_seen": 100.0, "last_seen": 300.0, "evidence": ["signup", "reset"], "leaked": True,
    }
    with pytest.raises(ValueError, match="both"):
        g.add_node(Node("service:spotify.com", NodeType.FILE))


def test_graph_edges_need_both_ends_and_dedupe():
    g = Graph()
    g.add_node(Node("email:google:1", NodeType.EMAIL_ACCOUNT))
    with pytest.raises(KeyError):
        g.add_edge(Edge("email:google:1", "service:x.com", EdgeType.RECOVERS))
    g.add_node(Node("service:x.com", NodeType.SERVICE_ACCOUNT))
    g.add_edge(Edge("email:google:1", "service:x.com", EdgeType.RECOVERS, {"messages": 2}))
    g.add_edge(Edge("email:google:1", "service:x.com", EdgeType.RECOVERS, {"messages": 5}))
    assert len(g.edges) == 1 and g.edges[0].attrs["messages"] == 5
    assert [e.dst for e in g.out_edges("email:google:1")] == ["service:x.com"]
    assert Graph.from_dict(g.to_dict()).to_dict() == g.to_dict()
