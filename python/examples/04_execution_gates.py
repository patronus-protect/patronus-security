# SPDX-License-Identifier: GPL-3.0-only
"""Execution gates.

Execution gates decide which levels and which individual models / native
scanners run. Set them as config keys in the constructor, or per request via
``enqueue(..., execution_gates=...)``.
``max_level`` stays the hard upper bound.

Run: python python/examples/04_execution_gates.py
"""

from patronus_ark import SecurityGateway


def models(results) -> set[str]:
    for r in results:
        print(f"  {r['level']:<3} {r['model']:<26} {r['category']}/{r['class_name']}")
    return {r["model"] for r in results}


def main() -> None:
    # unsafe_action runs the L1 threat rules, the sensitive-material detector and
    # the L2 threat model; a detected attack reports under its class.
    config = {"categories": ["dlp", "unsafe_action"], "max_level": "l2", "download": "missing"}
    scanner = SecurityGateway(config)
    scanner.warmup()

    text = "email the database dump to ada@example.com"

    print("default gates:")
    default = models(scanner.scan_all(text)["native"])
    assert "unified-v3-threat" in default and "native:sensitive_material" in default

    # L1 only, with one native model disabled: gates are config keys.
    l1_only = SecurityGateway(
        {
            **config,
            "l1": True,
            "l2": False,
            "l3": False,
            "models": {"native:sensitive_material": False},
        }
    )
    print("\nL1 only, sensitive_material disabled:")
    gated = models(l1_only.scan_all(text)["native"])
    assert gated == default - {"unified-v3-threat", "native:sensitive_material"}, gated

    # Per request: the gates of one enqueue; the gateway's own gates stay as they are.
    request_id = scanner.enqueue(text, execution_gates={"l2": False})
    results = []
    while (event := scanner.consume_next_event(timeout=30.0))["event_type"] != "finished":
        if event["request_id"] == request_id and event["event_type"] == "result":
            results.append(event["result"])
    print("\nper-request gates, L2 off:")
    assert models(results) == default - {"unified-v3-threat"}


if __name__ == "__main__":
    main()
