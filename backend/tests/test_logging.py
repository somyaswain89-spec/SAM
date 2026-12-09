import json
import logging
import secrets
import sys

from backend.core.logging import JsonFormatter


def test_structured_logs_omit_exception_text_that_may_contain_secrets():
    secret_marker = secrets.token_urlsafe(24)
    try:
        raise RuntimeError(f"password={secret_marker}")
    except RuntimeError:
        record = logging.LogRecord(
            "sam.test", logging.ERROR, __file__, 10, "operation_failed", (), sys.exc_info()
        )

    formatted = JsonFormatter().format(record)
    entry = json.loads(formatted)
    assert entry["exception_type"] == "RuntimeError"
    assert secret_marker not in formatted
    assert "exception" not in entry
