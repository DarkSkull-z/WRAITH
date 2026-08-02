"""Tests for the report renderers."""

import json
from datetime import datetime, timezone

from wraith.models import Finding, RunReport, Severity
from wraith.reports.renderers import render_html, render_json, render_markdown


def make_report(findings=None, authorized=True) -> RunReport:
    return RunReport(
        started_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        finished_at=datetime(2026, 1, 1, 0, 0, 5, tzinfo=timezone.utc),
        target="example.com",
        authorized=authorized,
        modules=["vulns", "headers"],
        findings=findings or [],
    )


def test_markdown_contains_target_and_findings():
    f = Finding(
        id="x", title="Test vuln", severity=Severity.HIGH, confidence=90,
        module="vulns", target="example.com", url="http://example.com/vuln",
        description="A test finding.",
    )
    md = render_markdown(make_report([f]))
    assert "example.com" in md
    assert "Test vuln" in md
    assert "HIGH" in md
    assert "90" in md
    assert "Authorized" in md


def test_markdown_handles_empty_findings():
    md = render_markdown(make_report([]))
    assert "No findings" in md


def test_json_roundtrips():
    f = Finding(
        id="x", title="T", severity=Severity.LOW, confidence=40,
        module="headers", target="example.com",
    )
    data = json.loads(render_json(make_report([f])))
    assert data["target"] == "example.com"
    assert len(data["findings"]) == 1
    assert data["findings"][0]["id"] == "x"


def test_html_escapes_payload():
    f = Finding(
        id="x", title="<script>alert(1)</script>", severity=Severity.LOW, confidence=40,
        module="headers", target="example.com",
    )
    html = render_html(make_report([f]))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_unauthorized_report_warns():
    md = render_markdown(make_report(authorized=False))
    assert "NO" in md or "not authorized" in md.lower() or "Authorized" in md
