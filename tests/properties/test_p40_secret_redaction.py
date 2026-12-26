"""Property 40: Secret redaction in logs.

For any log message containing a configured secret value, the emitted output
does not contain the secret in clear text.

Validates: Requirements 22.3
"""

from __future__ import annotations

import logging

from hypothesis import given
from hypothesis import strategies as st

from socmation.config.logging_setup import REDACTION_MARKER, RedactingFormatter
from socmation.config.secrets import RedactionRegistry

# Generated text excludes "*" so that every "*" in the output comes from a
# redaction marker. Splitting on the marker then yields exactly the text that was
# not redacted, even for secrets that are substrings of the marker (e.g. "RED").
# A separate unit test covers secrets that contain "*".
_CHARS = st.characters(blacklist_characters="*", blacklist_categories=("Cs",))
_secret = st.text(alphabet=_CHARS, min_size=1, max_size=24)
_text = st.text(alphabet=_CHARS, max_size=24)
_template_text = st.text(
    alphabet=st.characters(blacklist_characters="*%", blacklist_categories=("Cs",)), max_size=24
)


def _visible_fragments(output: str) -> list[str]:
    return output.split(REDACTION_MARKER)


@given(
    secret=_secret,
    others=st.lists(_secret, max_size=2),
    prefix=_text,
    suffix=_text,
    template_prefix=_template_text,
    mode=st.sampled_from(["message", "argument", "exception"]),
)
def test_p40_secret_never_appears_outside_markers(secret, others, prefix, suffix, template_prefix, mode):
    registry = RedactionRegistry()
    registry.register(secret)
    for other in others:
        registry.register(other)
    formatter = RedactingFormatter(registry)
    payload = prefix + secret + suffix

    exc_info = None
    if mode == "message":
        msg, args = payload, None
    elif mode == "argument":
        msg, args = template_prefix + " %s", (payload,)
    else:
        msg, args = template_prefix, None
        try:
            raise ValueError(payload)
        except ValueError as error:
            exc_info = (ValueError, error, error.__traceback__)

    record = logging.LogRecord("socmation.prop", logging.ERROR, __file__, 1, msg, args, exc_info)
    output = formatter.format(record)

    for fragment in _visible_fragments(output):
        assert secret not in fragment
        for other in others:
            assert other not in fragment
