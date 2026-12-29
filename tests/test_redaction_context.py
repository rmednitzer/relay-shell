"""Distinguish terminal Enter from a literal carriage return in shell text."""

import pytest

from relay_shell.redaction import SHELL_FIELDS, redact, redact_args


@pytest.mark.parametrize("field", ["data", "line"])
def test_terminal_enter_equivalence_after_an_empty_assignment(field: str) -> None:
    # Minimized from the nightly property. Both supported terminal fields mask it.
    text = "token=\npassword: token="
    expected = "token=\npassword: [REDACTED]"
    assert redact(text, field=field) == expected
    assert redact(text.replace("\n", "\r"), field=field) == expected.replace("\n", "\r")
    # The server explicitly adds the saved approval line to its shell field set.
    assert redact_args({field: text.replace("\n", "\r")}, shell_fields=SHELL_FIELDS | {"line"})[
        field
    ] == expected.replace("\n", "\r")


@pytest.mark.parametrize("field", ["", "command", "script"])
def test_literal_or_unknown_carriage_return_keeps_the_program_visible(field: str) -> None:
    # In a script the first word is an assignment containing CR; the second runs.
    # Treating CR as Enter would instead turn that program into a password value.
    text = "token=\rpassword: ./visible-program"
    shown = redact(text, field=field)
    assert "./visible-program" in shown and "\r" in shown
    if field:
        assert "./visible-program" in redact_args({field: text})[field]
    # The terminal interpretation is distinct and remains redacted.
    assert redact(text, field="data") == "token=\rpassword: [REDACTED]"
