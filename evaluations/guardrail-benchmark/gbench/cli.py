"""The `gbench` command: every job of the guardrail benchmark behind one entry point.

    gbench list                                  configurations and what they run on
    gbench speed --gateway aisix                 every configuration on 4 and 8 vCPU (latency per length band, 1/4/16 clients)
    gbench speed --config O4 --vcpus 4           one configuration on one CPU size
    gbench report [--gateway aisix]              reports/summary.md and speed.md (and reports/aisix.md) from results/
    gbench quality --config O2 --cases work/public-cases.jsonl     optional: detection quality of one configuration
    gbench data public|workload|sample|seal ...

`service`, `loadgen` and `mock-llm` are the containers of the speed runs (docker compose starts them).
A command's own options are read from its module, which is imported only when the command is chosen,
so `gbench list` needs none of the heavy dependencies.
"""
from __future__ import annotations

import argparse
import importlib
import json
import sys
from typing import Sequence

from . import configs

# command -> (module with add_arguments/run, one-line help)
COMMANDS = {
    "quality": ("direct", "optional: measure detection quality on a case file, in-process (resumes a partial result)"),
    "speed": ("suite", "measure every configuration end to end over HTTP on 4 and 8 vCPU: latency per length band, throughput at 1/4/16 clients (docker compose)"),
    "report": ("report", "write the reports and charts from the results"),
    "data": ("datasets", "build the public cases and the speed workload, seal a private case file"),
    "service": ("service", "the Python guardrail service (a speed-run container)"),
    "loadgen": ("loadgen", "the load generator (a speed-run container)"),
    "mock-llm": ("mock_llm", "the mock upstream model (a speed-run container)"),
}


def listing() -> str:
    """The configurations (id, title, devices and precisions, licence) and the combinations not run."""
    rows = [("ID", "TITLE", "RUNS ON (precisions)", "HF TOKEN")]
    for cid, base in configs.ALL.items():
        runs = "  ".join(f"{d}: {', '.join(ps)}" for d, ps in configs.runs(cid).items())
        rows.append((cid, base["title"], runs, "no" if base["kind"] in ("wolf_onnx", "ark_core") else "licensed"))
    width = [max(len(r[i]) for r in rows) for i in range(3)]
    lines = ["  ".join(c.ljust(w) for c, w in zip(r, width)) + "  " + r[3] for r in rows]
    lines += ["", "Not supported:"] + [f"  {name}: {why}" for name, why in configs.UNSUPPORTED.items()]
    lines += ["", "Licensed configurations need HF_TOKEN with access to the licensed models; "
                  "`--config` takes an id or a title."]
    return "\n".join(lines)


def build_parser(selected: str | None = None) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="gbench", description="Patronus guardrail benchmark")
    sub = p.add_subparsers(dest="command", required=True, metavar="<command>")
    sub.add_parser("list", help="the configurations, their devices and precisions, and what is not supported")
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
    module = importlib.import_module(f"{__package__}.{COMMANDS[command][0]}")
    result = module.run(argparse.Namespace(**args))
    if command == "quality":
        from . import metrics
        print(json.dumps(metrics.summarize(result), indent=1, default=str))
