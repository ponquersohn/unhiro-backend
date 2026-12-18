from datetime import datetime, timezone

import pytest

from app.services.scheduler_service import next_occurrence


def test_utc_next_occurrence():
    after = datetime(2026, 12, 17, 10, 30, tzinfo=timezone.utc)
    assert next_occurrence("0 6 * * *", after) == datetime(2026, 12, 18, 6, tzinfo=timezone.utc)


@pytest.mark.parametrize("expression", ["* * * *", "* * * * * *", "61 * * * *", "not cron"])
def test_reject_invalid_cron(expression):
    with pytest.raises(ValueError):
        next_occurrence(expression, datetime.now(timezone.utc))
