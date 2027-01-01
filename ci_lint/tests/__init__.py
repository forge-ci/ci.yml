import datetime

from ci_lint import exceptions

# Fixture and example ci.toml files carry `expires` dates. The suite reads them
# on this clock, never the calendar (test_suite_clock.py).
exceptions.clock = lambda: datetime.date(2026, 1, 1)
