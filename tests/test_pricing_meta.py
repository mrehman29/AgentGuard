"""Tests for pricing metadata and staleness warnings (#50)."""

from datetime import date

import pytest

from core.pricing_meta import check_rates_age


def test_fresh_rates_have_no_warning():
    status = check_rates_age(date(2026, 12, 1), today=date(2026, 12, 25), max_age_days=90)
    assert not status.stale
    assert status.age_days == 24
    assert status.warning is None


def test_stale_rates_produce_warning():
    status = check_rates_age(date(2026, 8, 1), today=date(2026, 12, 25), max_age_days=90)
    assert status.stale
    assert status.age_days == 146
    assert status.warning is not None
    assert "2026-08-01" in status.warning


def test_future_checked_date_clamps_age_to_zero():
    status = check_rates_age(date(2027, 1, 1), today=date(2026, 12, 25), max_age_days=90)
    assert status.age_days == 0
    assert not status.stale


def test_invalid_max_age_rejected():
    with pytest.raises(ValueError, match="positive"):
        check_rates_age(date(2026, 12, 1), today=date(2026, 12, 25), max_age_days=0)
