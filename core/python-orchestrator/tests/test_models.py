"""Tests for the WRAITH orchestrator package."""

from wraith.models import Finding, Severity, score_label


def test_severity_enum_roundtrip():
    assert Severity("high") == Severity.HIGH
    assert Severity.HIGH.value == "high"


def test_score_label_thresholds():
    assert score_label(90) == "HIGH"
    assert score_label(85) == "HIGH"
    assert score_label(84) == "MEDIUM"
    assert score_label(60) == "MEDIUM"
    assert score_label(59) == "LOW"
    assert score_label(30) == "LOW"
    assert score_label(29) == "UNVERIFIED"
    assert score_label(0) == "UNVERIFIED"
    assert score_label(100) == "HIGH"


def test_finding_label_property():
    f = Finding(
        id="x", title="t", severity=Severity.HIGH, confidence=92,
        module="vulns", target="ex.com",
    )
    assert f.label == "HIGH"
    f2 = Finding(
        id="x", title="t", severity=Severity.LOW, confidence=40,
        module="vulns", target="ex.com",
    )
    assert f2.label == "LOW"


def test_finding_evidence_defaults():
    f = Finding(
        id="x", title="t", severity=Severity.INFO, confidence=10,
        module="headers", target="ex.com",
    )
    assert f.evidence == {}
    assert f.references == []
    assert f.url == ""
