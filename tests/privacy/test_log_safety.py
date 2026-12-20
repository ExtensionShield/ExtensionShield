"""An exception is written as its type and where it was raised, never its text."""

import contextlib
import io
import logging

import pytest

from extension_shield.utils import log_safety
from extension_shield.utils.log_safety import ExceptionText, describe, kind, traceback_text, where

SECRET = "cnrymessagem5z8"
NOTE = "cnrynotel4p9"


def _raised(error: BaseException) -> BaseException:
    try:
        raise error
    except BaseException as caught:  # pylint: disable=broad-exception-caught
        return caught


def _chained() -> BaseException:
    try:
        try:
            raise KeyError(SECRET)
        except KeyError as first:
            raise ValueError(f"while reading {SECRET}") from first
    except ValueError as second:
        try:
            raise RuntimeError(SECRET)
        except RuntimeError as third:
            return third


def test_kind_is_the_type_name():
    assert kind(_raised(ValueError(SECRET))) == "ValueError"
    assert kind(ValueError(SECRET)) == "ValueError"


def test_where_and_describe_name_the_module_and_line_that_raised_it():
    error = _raised(ValueError(SECRET))
    assert where(error).startswith(__name__ + ":")
    assert describe(error) == f"ValueError at {where(error)}"
    assert where(ValueError(SECRET)) == "?"


def test_where_prefers_the_innermost_frame_of_this_package():
    try:
        log_safety.traceback_text(None)  # type: ignore[arg-type]
    except AttributeError as error:
        assert where(error).startswith("extension_shield.utils.log_safety:")
    else:  # pragma: no cover
        pytest.fail("expected an AttributeError")


def test_a_traceback_has_frames_and_types_and_no_message_or_note():
    error = _chained()
    error.add_note(NOTE)
    text = traceback_text(error)
    assert SECRET not in text and NOTE not in text
    assert text.count("Traceback (most recent call last):") == 3
    assert "The above exception was the direct cause of the following exception:" in text
    assert "During handling of the above exception, another exception occurred:" in text
    assert text.splitlines()[-1] == "RuntimeError"
    assert "\nKeyError\n" in text and "\nValueError\n" in text
    assert f'File "{__file__}"' in text and "in _chained" in text


def test_a_suppressed_context_is_not_written():
    try:
        try:
            raise KeyError(SECRET)
        except KeyError:
            raise ValueError(SECRET) from None
    except ValueError as error:
        text = traceback_text(error)
    assert "KeyError" not in text and SECRET not in text
    assert text.splitlines()[-1] == "ValueError"


def test_a_group_is_written_member_by_member_within_bounds():
    inner = ExceptionGroup(SECRET, [_raised(KeyError(SECRET))])
    members = [_raised(ValueError(SECRET)) for _ in range(log_safety.MAX_MEMBERS + 2)]
    group = _raised(ExceptionGroup(SECRET, [inner, *members]))
    text = traceback_text(group)
    assert SECRET not in text
    assert "[1] grouped exception" in text and "KeyError" in text
    assert f"... {3} more grouped exceptions" in text

    deep: BaseException = _raised(KeyError(SECRET))
    for _ in range(log_safety.MAX_DEPTH + 2):
        deep = ExceptionGroup(SECRET, [deep])
    text = traceback_text(_raised(deep))
    assert SECRET not in text and "grouped exceptions not written" in text


def test_a_cycle_of_contexts_is_written_once():
    first, second = ValueError(SECRET), KeyError(SECRET)
    first.__context__, second.__context__ = second, first
    text = traceback_text(first)
    assert SECRET not in text and text.count("ValueError") == 1


def test_the_filter_keeps_the_record_and_writes_its_exception_without_text():
    error = _raised(RuntimeError(SECRET))
    record = logging.LogRecord(
        "uvicorn.error", logging.ERROR, __file__, 1, "Exception in ASGI application\n", None,
        (type(error), error, error.__traceback__),
    )
    assert ExceptionText().filter(record) is True
    written = logging.Formatter("%(levelname)s %(message)s").format(record)
    assert record.levelno == logging.ERROR and SECRET not in written
    assert written.startswith("ERROR Exception in ASGI application")
    assert "Traceback (most recent call last):" in written and written.endswith("RuntimeError")


def test_the_filter_replaces_an_exception_given_as_the_message():
    record = logging.LogRecord("x", logging.WARNING, __file__, 1, RuntimeError(SECRET), ("a",), None)
    ExceptionText().filter(record)
    assert record.getMessage() == "RuntimeError (its message is not written)"


@contextlib.contextmanager
def _package_logger_only():
    """The package logger and the server error log as configure() leaves them, restored after."""
    package, errors = logging.getLogger(log_safety.PACKAGE), logging.getLogger(log_safety.SERVER_ERROR_LOGGER)
    kept = (list(package.handlers), list(errors.filters))
    try:
        for handler in list(package.handlers):
            package.removeHandler(handler)
        for each in list(errors.filters):
            errors.removeFilter(each)
        yield package, errors
    finally:
        package.handlers[:] = kept[0]
        errors.filters[:] = kept[1]


def test_configure_adds_one_handler_and_one_filter_however_often_it_runs():
    with _package_logger_only() as (package, errors):
        log_safety.configure()
        log_safety.configure()
        assert [type(h).__name__ for h in package.handlers] == ["_StandardError"]
        assert package.handlers[0].level == logging.WARNING
        assert [type(f).__name__ for f in package.handlers[0].filters] == ["ExceptionText"]
        assert errors.filters == [log_safety.EXCEPTION_TEXT]
        assert package.level == logging.NOTSET and package.propagate is True


def test_the_package_handler_writes_to_standard_error_as_it_is_then():
    with _package_logger_only():
        log_safety.configure()
        child = logging.getLogger(log_safety.PACKAGE + ".workflow.nodes")
        error = _raised(RuntimeError(SECRET))
        stream = io.StringIO()
        with contextlib.redirect_stderr(stream):
            child.warning("Step failed: %s", describe(error), exc_info=error)
            child.info("not written: below the handler's level")
        text = stream.getvalue()
    assert text.startswith(f"Step failed: RuntimeError at {__name__}:")
    assert "Traceback (most recent call last):" in text and text.rstrip().endswith("RuntimeError")
    assert SECRET not in text and "not written" not in text
