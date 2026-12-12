"""Unit tests for v2.8.0 Slice 1 site_recon module."""

from __future__ import annotations

import pytest

from jinni.packs.webapi.har import ScopeConfig
from jinni.packs.webapi.site_recon import (
    extract_from_html,
    extract_paths_from_robots,
    extract_paths_from_sitemap,
    normalize_target_url,
    paths_to_ekg_batch,
)


def test_normalize_target_url_handles_urls_ports_and_rejects_secrets() -> None:
    assert normalize_target_url("https://api.example.com/v1/orders") == (
        "https",
        "api.example.com",
        None,
    )
    assert normalize_target_url("http://127.0.0.1:8080/app") == (
        "http",
        "127.0.0.1:8080",
        8080,
    )
    assert normalize_target_url("localhost:9443") == ("http", "localhost:9443", 9443)
    assert normalize_target_url("shop.example.org") == ("https", "shop.example.org", None)

    for bad in (
        "",
        "   ",
        "ftp://example.com",
        "https://user:pass@example.com",
        "http://169.254.169.254/latest/meta-data",
        "/only/path",
    ):
        with pytest.raises(ValueError):
            normalize_target_url(bad)


def test_extract_from_html_robots_sitemap_and_to_ekg_batch() -> None:
    scope = ScopeConfig(allowed_hosts=("mysite.example",), allowed_ports=(443,))
    html = """
    <html>
      <head>
        <script src="/static/app.js"></script>
        <script src="https://cdn.evil.test/tracker.js"></script>
        <link rel="stylesheet" href="/static/site.css">
      </head>
      <body>
        <a href="/api/v1/orders/42">orders</a>
        <a href="/static/logo.png">logo</a>
        <a href="https://other.domain/leak">ext</a>
        <form action="https://mysite.example/account/profile"></form>
      </body>
    </html>
    """
    scripts, links = extract_from_html(html, origin="https://mysite.example", scope=scope)
    assert scripts == ["/static/app.js"]
    assert links == ["/api/v1/orders/42", "/account/profile"]

    robots = """
    User-agent: *
    Disallow: /admin/panel* # internal
    Allow: /api/public/
    Disallow: ../escape
    """
    assert extract_paths_from_robots(robots) == ["/admin/panel", "/api/public/"]

    sitemap = """
    <urlset>
      <url><loc>https://mysite.example/v2/invoices/999</loc></url>
      <url><loc>https://evil.example/secret</loc></url>
    </urlset>
    """
    assert extract_paths_from_sitemap(sitemap, scope=scope) == ["/v2/invoices/999"]

    all_paths = [
        *links,
        *extract_paths_from_robots(robots),
        *extract_paths_from_sitemap(sitemap, scope=scope),
    ]
    batch = paths_to_ekg_batch(all_paths, host="https://mysite.example", scope=scope)
    keys = {n.canonical_key for n in batch.nodes}
    assert "GET mysite.example /api/v1/orders/{id}" in keys
    assert "GET mysite.example /v2/invoices/{id}" in keys
    assert "GET mysite.example /admin/panel" in keys
    assert all(n.attrs.get("sources") == ["AUTO_RECON"] for n in batch.nodes)
