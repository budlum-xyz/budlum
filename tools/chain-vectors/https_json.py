"""HTTPS-only JSON fetch shared by the reference tools.

The opener carries an HTTPS handler and nothing else that opens a URL: a
plain-http, file, ftp or data URL has no handler and is refused before any
connection is made. Certificates are checked with the default SSL context,
and the environment's HTTPS proxy is honoured.
"""
import json
import ssl
import urllib.parse
import urllib.request

_OPENER = urllib.request.OpenerDirector()
for _handler in (
    urllib.request.ProxyHandler(),
    urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    urllib.request.HTTPDefaultErrorHandler(),
    urllib.request.HTTPErrorProcessor(),
):
    _OPENER.add_handler(_handler)


def https_json(url, body=None, headers=None, timeout=40):
    """GET `url` (or POST `body` to it) and return the decoded JSON."""
    if urllib.parse.urlsplit(url).scheme != "https":
        raise SystemExit(f"refusing a non-HTTPS endpoint: {url}")
    request = urllib.request.Request(url, data=body, headers=headers or {})
    with _OPENER.open(request, timeout=timeout) as response:
        return json.load(response)
