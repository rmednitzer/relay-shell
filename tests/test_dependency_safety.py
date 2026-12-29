"""Bounded checks for the response-decoding security floor in the MCP closure."""

import httpx2
import pytest


@pytest.mark.parametrize("charset", ["punycode", "idna"])
def test_server_selected_hostname_codec_uses_default_text_encoding(charset: str) -> None:
    # A small ordinary body distinguishes the unsafe codec choice without a DoS payload.
    response = httpx2.Response(
        200,
        headers={"Content-Type": f"text/plain; charset={charset}"},
        content="Hello, 世界".encode(),
    )
    assert response.charset_encoding == charset
    assert response.encoding == "utf-8"
    assert response.text == "Hello, 世界"


def test_explicit_trusted_encoding_still_works() -> None:
    response = httpx2.Response(200, content="Hello, 世界".encode("utf-16"))
    response.encoding = "utf-16"
    assert response.text == "Hello, 世界"
