"""
graph.py

Builds the subprocessor / data-flow graph from data/vendor-telemetry.json and
data/assurance-and-contract.json, runs orphan and cycle checks over it (using
src.validators.check_graph_orphan for orphan detection, so the exact same code
path is exercised by the public fixture P-VENDOR-10/20 and by this real build),
and emits GraphML.

Root node: PeopleFlow (the vendor itself). Two disclosure sources are merged as
separate node sets rather than silently unioned by name, because reconcile.py's
SUBPROCESSOR_IDENTITY_UNRECONCILED finding establishes that the two sources cannot
be matched to the same real-world entities from the supplied evidence.
"""
from __future__ import annotations

import json
import os
import xml.etree.ElementTree as ET

from validators import check_graph_orphan

DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")


def load_data():
    with open(os.path.join(DATA_DIR, "vendor-telemetry.json")) as f:
        telemetry = json.load(f)
    with open(os.path.join(DATA_DIR, "assurance-and-contract.json")) as f:
        assurance = json.load(f)
    return telemetry, assurance


def build_graph(telemetry: dict, assurance: dict):
    nodes = {}   # id -> attrs
    edges = []   # (source, target, attrs)

    nodes["PeopleFlow"] = {"kind": "vendor", "region": "n/a", "source": "root"}

    for sp in assurance["subprocessors"]:
        nodes[sp["id"]] = {
            "kind": "subprocessor", "name": sp["id"], "region": sp["location"],
            "data_classes": ",".join(sp["data_classes"]), "assurance": sp.get("assurance") or "",
            "source": "assurance-and-contract.json",
        }
        edges.append(("PeopleFlow", sp["id"], {
            "relationship": "direct_subprocessor",
            "data_classes": ",".join(sp["data_classes"]),
        }))

    for sp in telemetry["subprocessors"]:
        nodes[sp["id"]] = {
            "kind": "subprocessor", "name": sp["name"], "region": sp["region"],
            "data_classes": ",".join(sp["data_classes"]), "assurance": sp.get("assurance") or "",
            "source": "vendor-telemetry.json",
        }

    known_names_by_source = {sp["id"]: sp["parent"] for sp in telemetry["subprocessors"]}
    id_by_name = {sp["name"]: sp["id"] for sp in telemetry["subprocessors"]}
    id_by_name["PeopleFlow"] = "PeopleFlow"

    orphan_findings = []
    for sp in telemetry["subprocessors"]:
        parent_name = sp["parent"]
        parent_id = id_by_name.get(parent_name)
        known_nodes = set(nodes.keys())
        locator = f"vendor-telemetry.json#/subprocessors (id={sp['id']})"
        result = check_graph_orphan(
            {"node": sp["id"], "parent": parent_id if parent_id else "MISSING"},
            locator, known_nodes=known_nodes,
        )
        orphan_findings.append(result)
        if parent_id:
            edges.append((parent_id, sp["id"], {"relationship": "sub_subprocessor" if parent_name != "PeopleFlow" else "direct_subprocessor"}))
        else:
            edges.append(("UNRESOLVED", sp["id"], {"relationship": "orphan"}))

    return nodes, edges, orphan_findings


def detect_cycles(nodes: dict, edges: list) -> list[list[str]]:
    adj = {n: [] for n in nodes}
    for s, t, _ in edges:
        if s in adj and t in adj:
            adj[s].append(t)

    visiting, visited = set(), set()
    cycles = []

    def dfs(node, path):
        visiting.add(node)
        path.append(node)
        for nxt in adj.get(node, []):
            if nxt in visiting:
                cyc_start = path.index(nxt)
                cycles.append(path[cyc_start:] + [nxt])
            elif nxt not in visited:
                dfs(nxt, path)
        path.pop()
        visiting.discard(node)
        visited.add(node)

    for n in nodes:
        if n not in visited:
            dfs(n, [])
    return cycles


def to_graphml(nodes: dict, edges: list) -> str:
    graphml = ET.Element("graphml", xmlns="http://graphml.graphdrawing.org/xmlns")
    keys = [
        ("d_kind", "node", "kind", "string"),
        ("d_name", "node", "name", "string"),
        ("d_region", "node", "region", "string"),
        ("d_data_classes", "node", "data_classes", "string"),
        ("d_assurance", "node", "assurance", "string"),
        ("d_source", "node", "source", "string"),
        ("d_relationship", "edge", "relationship", "string"),
    ]
    for kid, for_, name, ktype in keys:
        k = ET.SubElement(graphml, "key", id=kid)
        k.set("for", for_)
        k.set("attr.name", name)
        k.set("attr.type", ktype)

    graph = ET.SubElement(graphml, "graph", edgedefault="directed", id="vendor-data-flow")

    key_lookup = {name: kid for kid, for_, name, ktype in keys if for_ == "node"}
    edge_key_lookup = {name: kid for kid, for_, name, ktype in keys if for_ == "edge"}

    all_node_ids = set(nodes.keys()) | {s for s, t, _ in edges} | {t for s, t, _ in edges}
    for node_id in sorted(all_node_ids):
        n_el = ET.SubElement(graph, "node", id=node_id)
        attrs = nodes.get(node_id, {"kind": "unresolved", "name": node_id, "region": "", "data_classes": "", "assurance": "", "source": "orphan"})
        for name, value in attrs.items():
            if name in key_lookup:
                d = ET.SubElement(n_el, "data", key=key_lookup[name])
                d.text = str(value)

    for i, (s, t, attrs) in enumerate(edges):
        e_el = ET.SubElement(graph, "edge", id=f"e{i}", source=s, target=t)
        for name, value in attrs.items():
            if name in edge_key_lookup:
                d = ET.SubElement(e_el, "data", key=edge_key_lookup[name])
                d.text = str(value)

    return ET.tostring(graphml, encoding="unicode")


def main(out_path: str):
    telemetry, assurance = load_data()
    nodes, edges, orphan_findings = build_graph(telemetry, assurance)
    cycles = detect_cycles(nodes, edges)
    xml_str = to_graphml(nodes, edges)
    with open(out_path, "w") as f:
        f.write(xml_str)

    findings_summary = {
        "node_count": len(nodes),
        "edge_count": len(edges),
        "orphan_findings": [f.to_dict() for f in orphan_findings],
        "cycles_detected": cycles,
    }
    return findings_summary


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "..", "derived", "data-flow.graphml"))
    args = p.parse_args()
    summary = main(args.out)
    print(json.dumps(summary, indent=2))
