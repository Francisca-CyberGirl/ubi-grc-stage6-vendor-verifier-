#!/usr/bin/env python3
"""
cli.py - single entrypoint for the vendor-verifier pipeline.

Usage:
    python3 src/cli.py reconcile --out <path>     # evidence-verdicts.json
    python3 src/cli.py graph     --out <path>     # data-flow.graphml
    python3 src/cli.py decide    --verdicts <path> --out <path>  # decision.json
    python3 src/cli.py all       --outdir <dir>   # runs all three into <dir>
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import reconcile  # noqa: E402
import graph as graph_mod  # noqa: E402
import decision as decision_mod  # noqa: E402


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="command", required=True)

    p_rec = sub.add_parser("reconcile")
    p_rec.add_argument("--out", required=True)

    p_graph = sub.add_parser("graph")
    p_graph.add_argument("--out", required=True)

    p_dec = sub.add_parser("decide")
    p_dec.add_argument("--verdicts", required=True)
    p_dec.add_argument("--graph-summary", required=False)
    p_dec.add_argument("--out", required=True)

    p_all = sub.add_parser("all")
    p_all.add_argument("--outdir", required=True)

    args = p.parse_args()

    if args.command == "reconcile":
        result = reconcile.main(args.out)
        print(json.dumps(result["summary"], indent=2))

    elif args.command == "graph":
        summary = graph_mod.main(args.out)
        print(json.dumps({k: v for k, v in summary.items() if k != "orphan_findings"}, indent=2))

    elif args.command == "decide":
        with open(args.verdicts) as f:
            verdicts = json.load(f)
        graph_summary = None
        if args.graph_summary and os.path.exists(args.graph_summary):
            with open(args.graph_summary) as f:
                graph_summary = json.load(f)
        result = decision_mod.decide(verdicts, graph_summary)
        with open(args.out, "w") as f:
            json.dump(result, f, indent=2)
        print(json.dumps({"decision": result["decision"], "condition_count": len(result["conditions"])}, indent=2))

    elif args.command == "all":
        os.makedirs(args.outdir, exist_ok=True)
        verdicts_path = os.path.join(args.outdir, "evidence-verdicts.json")
        graph_path = os.path.join(args.outdir, "data-flow.graphml")
        graph_summary_path = os.path.join(args.outdir, "graph-summary.json")
        decision_path = os.path.join(args.outdir, "decision.json")

        rec_result = reconcile.main(verdicts_path)
        graph_summary = graph_mod.main(graph_path)
        with open(graph_summary_path, "w") as f:
            json.dump(graph_summary, f, indent=2)

        with open(verdicts_path) as f:
            verdicts = json.load(f)
        decision_result = decision_mod.decide(verdicts, graph_summary)
        with open(decision_path, "w") as f:
            json.dump(decision_result, f, indent=2)

        print(json.dumps({
            "evidence_verdicts_summary": rec_result["summary"],
            "graph_nodes": graph_summary["node_count"],
            "graph_edges": graph_summary["edge_count"],
            "cycles_detected": len(graph_summary["cycles_detected"]),
            "decision": decision_result["decision"],
            "conditions": len(decision_result["conditions"]),
        }, indent=2))


if __name__ == "__main__":
    main()
