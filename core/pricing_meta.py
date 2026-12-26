"""Model pricing metadata and staleness warnings (#50)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date

DEFAULT_MAX_RATE_AGE_DAYS = 90
RATES_LAST_CHECKED = date(2026, 11, 1)


@dataclass(frozen=True)
class RateAgeStatus:
    checked_on: date
    age_days: int
    max_age_days: int
    stale: bool
    warning: str | None


def check_rates_age(
    checked_on: date = RATES_LAST_CHECKED,
    *,
    today: date | None = None,
    max_age_days: int = DEFAULT_MAX_RATE_AGE_DAYS,
) -> RateAgeStatus:
    """Return freshness status for the configured model pricing table."""
    if max_age_days <= 0:
        raise ValueError("max_age_days must be positive")
    reference = today if today is not None else date.today()
    age_days = max(0, (reference - checked_on).days)
    stale = age_days > max_age_days
    warning = (
        f"Model pricing rates were last checked on {checked_on.isoformat()} "
        f"({age_days} days ago, limit {max_age_days}). Verify provider pricing and USD_TO_GBP."
        if stale
        else None
    )
    return RateAgeStatus(
        checked_on=checked_on,
        age_days=age_days,
        max_age_days=max_age_days,
        stale=stale,
        warning=warning,
    )
