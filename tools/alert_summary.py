"""Summarise a Wazuh alerts.json export for an incident report.

Usage:
    python tools/alert_summary.py alerts.json
    python tools/alert_summary.py alerts.json --min-level 10 --format markdown -o summary.md

Wazuh writes one JSON alert per line to /var/ossec/logs/alerts/alerts.json on the manager.
Copy that file (or a slice of it) off the manager and run this script on the copy.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger("alert_summary")

LAB_RULES = range(100100, 100200)


@dataclass(frozen=True)
class Alert:
    timestamp: str
    rule_id: int
    level: int
    description: str
    agent: str
    techniques: tuple[str, ...] = ()


@dataclass
class Summary:
    total: int = 0
    skipped_lines: int = 0
    first_seen: str | None = None
    last_seen: str | None = None
    by_rule: Counter[tuple[int, str]] = field(default_factory=Counter)
    by_agent: Counter[str] = field(default_factory=Counter)
    by_technique: Counter[str] = field(default_factory=Counter)
    lab_rules_fired: set[int] = field(default_factory=set)


def parse_alert(raw: dict) -> Alert:
    """Turn one decoded alert into an ``Alert``. Raises ``ValueError`` if required fields are missing."""
    try:
        rule = raw["rule"]
        rule_id = int(rule["id"])
        level = int(rule["level"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"alert without a valid rule id or level: {exc}") from exc
    techniques = rule.get("mitre", {}).get("id", [])
    if isinstance(techniques, str):
        techniques = [techniques]
    return Alert(
        timestamp=str(raw.get("timestamp", "")),
        rule_id=rule_id,
        level=level,
        description=str(rule.get("description", "")),
        agent=str(raw.get("agent", {}).get("name", "unknown")),
        techniques=tuple(str(t) for t in techniques),
    )


def read_alerts(lines: Iterable[str], summary: Summary) -> Iterator[Alert]:
    """Parse alerts line by line, counting lines that are not valid alerts instead of stopping."""
    for number, line in enumerate(lines, 1):
        line = line.strip()
        if not line:
            continue
        try:
            yield parse_alert(json.loads(line))
        except (json.JSONDecodeError, ValueError) as exc:
            summary.skipped_lines += 1
            logger.warning("line %d skipped: %s", number, exc)


def summarise(lines: Iterable[str], min_level: int = 0) -> Summary:
    summary = Summary()
    for alert in read_alerts(lines, summary):
        if alert.level < min_level:
            continue
        summary.total += 1
        summary.by_rule[(alert.rule_id, alert.description)] += 1
        summary.by_agent[alert.agent] += 1
        summary.by_technique.update(alert.techniques)
        if alert.rule_id in LAB_RULES:
            summary.lab_rules_fired.add(alert.rule_id)
        if alert.timestamp:
            summary.first_seen = min(filter(None, [summary.first_seen, alert.timestamp]))
            summary.last_seen = max(filter(None, [summary.last_seen, alert.timestamp]))
    return summary


def to_markdown(summary: Summary, top: int = 10) -> str:
    lines = [
        "## Alert summary",
        "",
        f"- Alerts: {summary.total}",
        f"- Time range: {summary.first_seen or 'n/a'} to {summary.last_seen or 'n/a'}",
        f"- Lab rules that fired: {', '.join(map(str, sorted(summary.lab_rules_fired))) or 'none'}",
        f"- Lines skipped: {summary.skipped_lines}",
        "",
        "| Rule | Description | Count |",
        "|---|---|---|",
    ]
    lines += [f"| {rid} | {desc} | {n} |" for (rid, desc), n in summary.by_rule.most_common(top)]
    lines += ["", "| ATT&CK technique | Alerts |", "|---|---|"]
    lines += [f"| {t} | {n} |" for t, n in summary.by_technique.most_common(top)]
    lines += ["", "| Agent | Alerts |", "|---|---|"]
    lines += [f"| {a} | {n} |" for a, n in summary.by_agent.most_common(top)]
    return "\n".join(lines) + "\n"


def to_json(summary: Summary) -> str:
    return json.dumps(
        {
            "total": summary.total,
            "skipped_lines": summary.skipped_lines,
            "first_seen": summary.first_seen,
            "last_seen": summary.last_seen,
            "lab_rules_fired": sorted(summary.lab_rules_fired),
            "by_rule": [{"rule_id": r, "description": d, "count": n} for (r, d), n in summary.by_rule.most_common()],
            "by_technique": dict(summary.by_technique.most_common()),
            "by_agent": dict(summary.by_agent.most_common()),
        },
        indent=2,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Summarise a Wazuh alerts.json export.")
    parser.add_argument("alerts", type=Path, help="path to alerts.json (one JSON alert per line)")
    parser.add_argument("--min-level", type=int, default=0, help="ignore alerts below this level (0-16)")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    parser.add_argument("-o", "--output", type=Path, help="write to a file instead of stdout")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")

    if not 0 <= args.min_level <= 16:
        print("error: --min-level must be between 0 and 16", file=sys.stderr)
        return 2
    try:
        with args.alerts.open(encoding="utf-8") as handle:
            summary = summarise(handle, args.min_level)
    except OSError as exc:
        print(f"error: cannot read {args.alerts}: {exc}", file=sys.stderr)
        return 2

    text = to_markdown(summary) if args.format == "markdown" else to_json(summary)
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text, end="" if text.endswith("\n") else "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
