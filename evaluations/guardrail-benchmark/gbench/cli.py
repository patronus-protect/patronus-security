"""The `gbench` command: every job of the guardrail benchmark behind one entry point.

    gbench list                                  configurations and what they run on
    gbench speed --gateway aisix                 every configuration on 4 and 8 vCPU (latency per length band, 1/4/16 clients)
    gbench speed --config O4 --vcpus 4           one configuration on one CPU size
    gbench report [--gateway aisix]              reports/speed.md (or reports/aisix.md) from results/
    gbench quality --config O5 --cases work/public-cases.jsonl     optional: detection quality through ark-api
    gbench data public|workload|sample

`loadgen` and `mock-llm` are containers of the speed runs (docker compose starts them).
A command's own options are read from its module, which is imported only when the command is chosen,
so `gbench list` needs none of the heavy dependencies.
"""
from __future__ import annotations

import argparse
import importlib
import sys
from typing import Sequence

from . import configs

# command -> (module with add_arguments/run, one-line help)
COMMANDS = {
    "quality": ("quality", "optional: detection quality of one configuration on a case file, through ark-api"),
    "speed": ("suite", "measure every configuration end to end over HTTP on 4 and 8 vCPU: latency per length band, throughput at 1/4/16 clients (docker compose)"),
    "report": ("report", "write the reports from the results"),
    "data": ("datasets", "build the public cases, the speed workload and the latency sample"),
    "loadgen": ("loadgen", "the load generator (a speed-run container)"),
    "mock-llm": ("mock_llm", "the mock upstream model (a speed-run container)"),
}


def listing() -> str:
    """The configurations (id, title, report part) and what is not measured."""
    rows = [(cid, base["title"], configs.PARTS[configs.part(cid)][0]) for cid, base in configs.ALL.items()]
    width = [max(len(r[i]) for r in rows) for i in range(2)]
    lines = ["  ".join(c.ljust(w) for c, w in zip(r, width)) + "  " + r[2] for r in rows]
    return "\n".join(lines + ["", configs.NOT_MEASURED, "The commercial configurations need HF_TOKEN with access to their "
                               "extensions and the signed licence file in GBENCH_LICENCE."])


def build_parser(selected: str | None = None) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="gbench", description="Patronus guardrail benchmark")
    sub = p.add_subparsers(dest="command", required=True, metavar="<command>")
    sub.add_parser("list", help="the configurations and what is not measured")
    for name, (module, help_) in COMMANDS.items():
        sp = sub.add_parser(name, help=help_)
        if name == selected:
            importlib.import_module(f"{__package__}.{module}").add_arguments(sp)
    return p


def main(argv: Sequence[str] | None = None) -> None:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser(argv[0] if argv else None)
    args = vars(parser.parse_args(argv))
    command = args.pop("command")
    if command == "list":
        print(listing())
        return
    try:
        if "config" in args:
            args["config"] = configs.resolve(args["config"])
        if args.get("configs"):
            args["configs"] = [configs.resolve(c) for c in args["configs"]]
    except KeyError as e:
        parser.error(e.args[0])
    importlib.import_module(f"{__package__}.{COMMANDS[command][0]}").run(argparse.Namespace(**args))
