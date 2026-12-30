"""Drives a Keycloak browser login (authorization code + PKCE) without a browser, for the e2e harness."""

from __future__ import annotations

import html
import re
from urllib.parse import parse_qs, urljoin, urlparse

import httpx


def follow_login(start_url: str, username: str, password: str, stop_prefix: str) -> str:
    """Follow redirects from start_url, submit the login form, and return the first redirect URL
    that starts with stop_prefix (the client's redirect URI), without requesting it."""
    jar: dict[str, str] = {}

    def keep(resp: httpx.Response) -> None:
        # Keycloak marks its cookies Secure; browsers treat http://127.0.0.1 as a secure context, httpx does not.
        for raw in resp.headers.get_list("set-cookie"):
            name, _, rest = raw.partition("=")
            jar[name.strip()] = rest.split(";", 1)[0]

    def cookie() -> dict[str, str]:
        return {"Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())} if jar else {}

    with httpx.Client(follow_redirects=False, timeout=20) as c:
        url = start_url
        for _ in range(10):
            r = c.get(url, headers=cookie())
            keep(r)
            if r.is_redirect:
                url = urljoin(url, r.headers["location"])
                if url.startswith(stop_prefix):
                    return url
                continue
            consent = re.search(r'<form[^>]+action="([^"]+/consent[^"]*)"', r.text)
            if consent:  # a client that needs the user's consent
                hidden = re.search(r'name="code"[^>]*value="([^"]*)"', r.text)
                r = c.post(urljoin(url, html.unescape(consent.group(1))), data={"code": html.unescape(hidden.group(1)) if hidden else "", "accept": "Yes"}, headers=cookie())
                keep(r)
                if not r.is_redirect:
                    raise RuntimeError(f"consent failed: HTTP {r.status_code}")
                url = urljoin(url, r.headers["location"])
                if url.startswith(stop_prefix):
                    return url
                continue
            m = re.search(r'<form[^>]+id="kc-form-login"[^>]+action="([^"]+)"', r.text)
            if not m:
                raise RuntimeError(f"no login form at {url}: HTTP {r.status_code}")
            r = c.post(html.unescape(m.group(1)), data={"username": username, "password": password, "credentialId": ""}, headers=cookie())
            keep(r)
            if not r.is_redirect:
                raise RuntimeError(f"login failed: HTTP {r.status_code}")
            url = urljoin(url, r.headers["location"])
            if url.startswith(stop_prefix):
                return url
        raise RuntimeError("too many redirects")


def code_from(url: str) -> tuple[str, str]:
    q = parse_qs(urlparse(url).query)
    return q["code"][0], q["state"][0]
