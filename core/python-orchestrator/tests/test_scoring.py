"""Tests for the multi-stage verification pipeline."""

import httpx
import pytest
import respx

from wraith.core.scoring import (
    SCORE_STAGE1,
    SCORE_STAGE2,
    SCORE_STAGE3,
    VerificationContext,
    score_record,
    stage2_refetch,
    verify_candidate,
)
from wraith.models import MatchRecord, Severity


def make_record(**kw) -> MatchRecord:
    defaults = dict(
        template_id="git-exposed-config",
        name=".git/config exposed",
        severity="high",
        matched_at="http://example.com/.git/config",
        status=200,
        extracted=None,
    )
    defaults.update(kw)
    return MatchRecord(**defaults)


def test_score_stage1_baseline():
    # INFO-severity record gets the plain stage-1 baseline (no bump).
    rec = make_record(severity="info")
    assert score_record(rec, 1) == SCORE_STAGE1


def test_score_stage1_high_severity_bumped():
    # HIGH/CRITICAL templates get a +5 bump at stage 1 so they aren't lost.
    rec = make_record(severity="high")
    assert score_record(rec, 1) == SCORE_STAGE1 + 5


def test_score_stage2_elevates():
    rec = make_record()
    assert score_record(rec, 2) == SCORE_STAGE2
    assert score_record(rec, 2) > score_record(rec, 1)


def test_score_stage3_high():
    rec = make_record()
    assert score_record(rec, 3) == SCORE_STAGE3


def test_high_severity_stage1_gets_small_bump():
    rec = make_record(severity="critical")
    base = score_record(make_record(severity="info"), 1)
    bumped = score_record(rec, 1)
    assert bumped > base


def test_score_clamped_to_100():
    rec = make_record(severity="critical")
    assert score_record(rec, 3, bonus=50) == 100


@respx.mock
def test_stage2_refetch_confirms_status():
    respx.get("http://example.com/.git/config").mock(return_value=httpx.Response(200, text="ok"))
    with httpx.Client() as client:
        ctx = VerificationContext(url="http://example.com/.git/config", record=make_record(status=200))
        ok, ev = stage2_refetch(ctx, client)
    assert ok is True
    assert ev["refetch_status"] == 200


@respx.mock
def test_stage2_refetch_status_mismatch():
    respx.get("http://example.com/x").mock(return_value=httpx.Response(404, text="nope"))
    with httpx.Client() as client:
        ctx = VerificationContext(url="http://example.com/x", record=make_record(status=200))
        ok, ev = stage2_refetch(ctx, client)
    assert ok is False
    assert "status_mismatch" in ev


@respx.mock
def test_stage2_refetch_extracted_missing():
    respx.get("http://example.com/x").mock(return_value=httpx.Response(200, text="nothing here"))
    with httpx.Client() as client:
        ctx = VerificationContext(url="http://example.com/x", record=make_record(status=200, extracted="secret_token"))
        ok, ev = stage2_refetch(ctx, client)
    assert ok is False
    assert ev["extracted_missing"] == "secret_token"


@respx.mock
def test_verify_candidate_oracle_demotes_unconfirmed_high():
    """A HIGH-severity candidate that fails stage-3 oracle gets demoted to UNVERIFIED."""
    # no oracle registered for this id → stays at stage 2
    rec = make_record(template_id="unknown-vuln", severity="high")
    respx.get(rec.matched_at).mock(return_value=httpx.Response(200, text="body"))
    with httpx.Client() as client:
        finding = verify_candidate(rec, client=client, target="example.com", module="vulns")
    assert finding.severity == Severity.UNVERIFIED
    assert finding.confidence == SCORE_STAGE2


@respx.mock
def test_verify_candidate_source_oracle_confirms():
    """The git-exposed oracle confirms a real .git/config body."""
    rec = make_record(template_id="git-exposed-config", severity="high")
    body = "[core]\n\trepositoryformatversion = 0\n"
    respx.get(rec.matched_at).mock(return_value=httpx.Response(200, text=body))
    with httpx.Client() as client:
        finding = verify_candidate(rec, client=client, target="example.com", module="vulns")
    assert finding.severity == Severity.HIGH
    assert finding.confidence >= SCORE_STAGE3
    assert finding.evidence["stage3"]["format"] == "git-config"
