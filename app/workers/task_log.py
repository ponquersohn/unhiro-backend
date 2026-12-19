"""Readable lines for the task log.

The log handler (`app/security/operations.py`) never stores formatted log
arguments, because they can hold names, tokens or response bodies. A line is
stored as written only when the code says it is safe. Use `log_event` for text
made of fixed words and counts, never for names, addresses or exception text.
"""

import logging


def log_event(logger: logging.Logger, message: str, level: int = logging.INFO) -> None:
    logger.log(level, "%s", message, extra={"security_event": message}, stacklevel=2)
