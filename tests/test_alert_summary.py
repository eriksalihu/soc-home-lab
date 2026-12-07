import json
from pathlib import Path

import pytest

from tools.alert_summary import main, parse_alert, summarise

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "alerts-sample.json"


def lines() -> list[str]:
    return SAMPLE.read_text(encoding="utf-8").splitlines()


def test_summary_of_sample_file() -> None:
    summary = summarise(lines())
    assert summary.total == 5
    assert summary.skipped_lines == 1
    assert summary.lab_rules_fired == {100100, 100102, 100104}
    assert summary.by_agent["win11-lab"] == 4
    assert summary.by_technique["T1547.001"] == 1
    assert summary.first_seen == "2026-12-01T09:58:00.000+0000"
    assert summary.last_seen == "2026-12-01T10:05:40.000+0000"


def test_min_level_filters_alerts() -> None:
    summary = summarise(lines(), min_level=10)
    assert summary.total == 3
    assert "ubuntu-lab" not in summary.by_agent


def test_parse_alert_accepts_single_technique_string() -> None:
    alert = parse_alert({"rule": {"id": "1", "level": 3, "mitre": {"id": "T1105"}}})
    assert alert.techniques == ("T1105",)
    assert alert.agent == "unknown"


@pytest.mark.parametrize("raw", [{}, {"rule": {"id": "x", "level": 3}}, {"rule": {"id": "1"}}])
def test_parse_alert_rejects_incomplete_alerts(raw: dict) -> None:
    with pytest.raises(ValueError):
        parse_alert(raw)


def test_cli_markdown(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(SAMPLE), "--min-level", "8"]) == 0
    out = capsys.readouterr().out
    assert "- Alerts: 4" in out
    assert "| 100100 | Lab: PowerShell started with an encoded command line | 1 |" in out


def test_cli_json_to_file(tmp_path: Path) -> None:
    out = tmp_path / "summary.json"
    assert main([str(SAMPLE), "--format", "json", "-o", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["lab_rules_fired"] == [100100, 100102, 100104]


def test_cli_errors(tmp_path: Path) -> None:
    assert main([str(tmp_path / "missing.json")]) == 2
    assert main([str(SAMPLE), "--min-level", "20"]) == 2
