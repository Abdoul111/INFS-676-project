"""Command line entry point.

    python -m twin run                      # full experiment, auto-selected lab
    python -m twin run -s S01 S13 -r 1      # a quick subset
    python -m twin list                     # scenario catalog
    python -m twin lab up|down --backend kind
"""

import argparse
import json
import sys

from . import cluster as lab
from .scenario import load_all


def main(argv=None):
    parser = argparse.ArgumentParser(prog="twin", description="Cloud Security Digital Twin experiment")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run the prediction-vs-ground-truth experiment")
    run.add_argument("-s", "--scenarios", nargs="*", help="scenario ids or prefixes (default: all)")
    run.add_argument("-r", "--repetitions", type=int, default=3)
    run.add_argument("-b", "--backend", default="auto", choices=["auto", "kind", "k3s-docker", "existing"])
    run.add_argument("--kubeconfig", help="kubeconfig for --backend existing")
    run.add_argument("--context")
    run.add_argument("-o", "--output", help="results/<name> (default: timestamp-backend)")
    run.add_argument("--keep-cluster", action="store_true")

    sub.add_parser("list", help="list scenarios")

    lab_parser = sub.add_parser("lab", help="start or stop a lab cluster")
    lab_parser.add_argument("action", choices=["up", "down"])
    lab_parser.add_argument("-b", "--backend", default="kind", choices=["kind", "k3s-docker"])

    args = parser.parse_args(argv)
    if args.command == "list":
        for scenario in load_all():
            meta = scenario.meta
            print(f"{scenario.id:<28} {meta['family']:<12} {', '.join(meta.get('mitre', []))}\n"
                  f"    {meta['title']}")
        return 0
    if args.command == "lab":
        if args.action == "up":
            kubeconfig, dataplane = lab.up(args.backend)
            print(json.dumps({"kubeconfig": str(kubeconfig), "dataplane": dataplane}))
        else:
            lab.down(args.backend)
        return 0
    from .runner import run as run_experiment

    run_experiment(args.scenarios, args.repetitions, args.backend, args.kubeconfig, args.context,
                   args.output, args.keep_cluster)
    return 0


if __name__ == "__main__":
    sys.exit(main())
