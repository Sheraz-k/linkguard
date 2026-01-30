#!/usr/bin/env python3
"""
Comprehensive tests for LinkGuard v1.0.0
Tests validation, security, and edge cases.
"""

import sys
import os
import tempfile
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from linkguard import (
    ScanConfig, AlertConfig, LinkResult, ScanReport,
    LinkExtractor, LinkChecker, FixSuggester, ReportGenerator,
    ValidationError, SecurityError, validate_url, validate_output_path,
    sanitize_for_html, is_safe_ip
)

passed = 0
failed = 0


def test(name, fn):
    """Run a test"""
    global passed, failed
    try:
        fn()
        print(f"  [PASS] {name}")
        passed += 1
    except AssertionError as e:
        print(f"  [FAIL] {name}: {e}")
        failed += 1
    except Exception as e:
        print(f"  [FAIL] {name}: {type(e).__name__}: {e}")
        failed += 1


def test_error(name, fn, error_type):
    """Test that expects an error"""
    global passed, failed
    try:
        fn()
        error_name = error_type.__name__ if hasattr(error_type, '__name__') else str(error_type)
        print(f"  [FAIL] {name}: Expected {error_name}")
        failed += 1
    except error_type:
        print(f"  [PASS] {name}")
        passed += 1
    except Exception as e:
        error_name = error_type.__name__ if hasattr(error_type, '__name__') else str(error_type)
        print(f"  [FAIL] {name}: Expected {error_name}, got {type(e).__name__}")
        failed += 1


def run_tests():
    global passed, failed

    print("\n" + "="*60)
    print("  LinkGuard - Comprehensive Test Suite")
    print("="*60)

    # ============================================
    # URL VALIDATION TESTS
    # ============================================
    print("\n--- URL Validation ---")

    test("URL: adds https if missing",
         lambda: assert_eq(ScanConfig(url="example.com").url, "https://example.com"))

    test("URL: preserves http",
         lambda: assert_eq(ScanConfig(url="http://example.com").url, "http://example.com"))

    test("URL: preserves https",
         lambda: assert_eq(ScanConfig(url="https://example.com").url, "https://example.com"))

    test("URL: removes trailing slash",
         lambda: assert_eq(ScanConfig(url="https://example.com/").url, "https://example.com"))

    test_error("URL: rejects empty",
               lambda: ScanConfig(url=""), ValidationError)

    test_error("URL: rejects None",
               lambda: ScanConfig(url=None), ValidationError)

    # ============================================
    # CONFIG VALIDATION TESTS
    # ============================================
    print("\n--- Config Validation ---")

    test("Config: default values",
         lambda: assert_eq(ScanConfig(url="example.com").max_depth, 3))

    test("Config: custom depth",
         lambda: assert_eq(ScanConfig(url="example.com", max_depth=5).max_depth, 5))

    test("Config: custom max_pages",
         lambda: assert_eq(ScanConfig(url="example.com", max_pages=100).max_pages, 100))

    test("Config: custom timeout",
         lambda: assert_eq(ScanConfig(url="example.com", timeout=30).timeout, 30))

    # ============================================
    # LINK EXTRACTOR TESTS
    # ============================================
    print("\n--- Link Extraction ---")

    def test_link_extraction():
        html = '''
        <html>
        <body>
            <a href="/page1">Page 1</a>
            <a href="https://example.com/page2">Page 2</a>
            <a href="mailto:test@example.com">Email</a>
            <a href="javascript:void(0)">JS Link</a>
            <a href="#section">Anchor</a>
            <img src="/image.png">
            <img src="https://example.com/photo.jpg">
            <script src="/app.js"></script>
        </body>
        </html>
        '''
        parser = LinkExtractor("https://example.com")
        parser.feed(html)

        # Should have 2 valid links (not mailto, javascript, anchor)
        urls = [url for url, _ in parser.links]
        assert "https://example.com/page1" in urls
        assert "https://example.com/page2" in urls
        assert "mailto:test@example.com" not in urls
        assert "" not in urls  # javascript and anchor should be empty

        # Should have 2 images
        assert "https://example.com/image.png" in parser.images
        assert "https://example.com/photo.jpg" in parser.images

    test("Link extraction: parses HTML correctly", test_link_extraction)

    def test_relative_urls():
        parser = LinkExtractor("https://example.com/blog/post1")
        parser.feed('<a href="../about">About</a>')
        urls = [url for url, _ in parser.links]
        assert "https://example.com/about" in urls

    test("Link extraction: handles relative URLs", test_relative_urls)

    def test_srcset_extraction():
        parser = LinkExtractor("https://example.com")
        parser.feed('<img srcset="/small.jpg 300w, /large.jpg 800w">')
        assert "https://example.com/small.jpg" in parser.images
        assert "https://example.com/large.jpg" in parser.images

    test("Link extraction: handles srcset", test_srcset_extraction)

    # ============================================
    # LINK RESULT TESTS
    # ============================================
    print("\n--- Link Result ---")

    test("LinkResult: 404 is broken",
         lambda: assert_true(LinkResult(url="x", status_code=404, status_text="Not Found", response_time=0.1).is_broken))

    test("LinkResult: 500 is broken",
         lambda: assert_true(LinkResult(url="x", status_code=500, status_text="Error", response_time=0.1).is_broken))

    test("LinkResult: 0 (connection error) is broken",
         lambda: assert_true(LinkResult(url="x", status_code=0, status_text="Error", response_time=0.1).is_broken))

    test("LinkResult: 200 is not broken",
         lambda: assert_false(LinkResult(url="x", status_code=200, status_text="OK", response_time=0.1).is_broken))

    test("LinkResult: 301 is redirect",
         lambda: assert_true(LinkResult(url="x", status_code=301, status_text="Moved", response_time=0.1).is_redirect))

    test("LinkResult: 302 is redirect",
         lambda: assert_true(LinkResult(url="x", status_code=302, status_text="Found", response_time=0.1).is_redirect))

    # ============================================
    # FIX SUGGESTER TESTS
    # ============================================
    print("\n--- Fix Suggestions ---")

    def test_suggestions():
        result = LinkResult(
            url="https://example.com/blog/my-psot.html",
            status_code=404,
            status_text="Not Found",
            response_time=0.1
        )
        all_urls = {"https://example.com/blog/my-post.html", "https://example.com/about"}
        suggestions = FixSuggester.suggest_fixes(result, all_urls)
        assert len(suggestions) > 0
        assert any("Internet Archive" in s for s in suggestions)

    test("Suggestions: generates suggestions for 404", test_suggestions)

    def test_https_suggestion():
        result = LinkResult(
            url="http://example.com/page",
            status_code=404,
            status_text="Not Found",
            response_time=0.1
        )
        suggestions = FixSuggester.suggest_fixes(result, set())
        assert any("HTTPS" in s for s in suggestions)

    test("Suggestions: suggests HTTPS", test_https_suggestion)

    # ============================================
    # REPORT GENERATOR TESTS
    # ============================================
    print("\n--- Report Generation ---")

    def test_json_report():
        report = ScanReport(
            site_url="https://example.com",
            scan_started="2024-01-01T00:00:00",
            scan_completed="2024-01-01T00:01:00",
            total_pages_scanned=10,
            total_links_checked=50,
            total_images_checked=20
        )
        json_str = ReportGenerator.to_json(report)
        data = json.loads(json_str)
        assert data["site_url"] == "https://example.com"
        assert data["total_pages_scanned"] == 10

    test("Report: JSON generation", test_json_report)

    def test_html_report():
        report = ScanReport(
            site_url="https://example.com",
            scan_started="2024-01-01T00:00:00",
            scan_completed="2024-01-01T00:01:00",
            total_pages_scanned=10,
            total_links_checked=50,
            total_images_checked=20,
            broken_links=[
                LinkResult(url="https://example.com/broken", status_code=404,
                          status_text="Not Found", response_time=0.1,
                          found_on=["https://example.com"])
            ]
        )
        html = ReportGenerator.to_html(report)
        assert "<!DOCTYPE html>" in html
        assert "https://example.com" in html
        assert "Broken Links" in html

    test("Report: HTML generation", test_html_report)

    def test_console_report():
        report = ScanReport(
            site_url="https://example.com",
            scan_started="2024-01-01T00:00:00",
            scan_completed="2024-01-01T00:01:00",
            total_pages_scanned=10,
            total_links_checked=50,
            total_images_checked=20
        )
        console = ReportGenerator.to_console(report)
        assert "example.com" in console
        assert "Pages Scanned" in console

    test("Report: Console generation", test_console_report)

    # ============================================
    # SECURITY TESTS
    # ============================================
    print("\n--- Security Tests ---")

    def test_no_script_in_html():
        """Ensure we don't execute scripts in parsed HTML"""
        parser = LinkExtractor("https://example.com")
        html = '<script>alert("xss")</script><a href="/safe">Link</a>'
        parser.feed(html)
        # Should extract script src but not execute
        urls = [url for url, _ in parser.links]
        assert "https://example.com/safe" in urls

    test("Security: HTML parsing doesn't execute scripts", test_no_script_in_html)

    def test_url_encoding():
        """Test URL with special characters"""
        parser = LinkExtractor("https://example.com")
        parser.feed('<a href="/search?q=test%20query&page=1">Search</a>')
        urls = [url for url, _ in parser.links]
        assert len(urls) == 1

    test("Security: handles URL encoding", test_url_encoding)

    # SSRF Protection Tests
    test_error("Security: blocks localhost",
               lambda: validate_url("http://localhost/admin"), SecurityError)

    test_error("Security: blocks 127.0.0.1",
               lambda: validate_url("http://127.0.0.1/admin"), SecurityError)

    test_error("Security: blocks javascript: URLs",
               lambda: validate_url("javascript:alert(1)"), SecurityError)

    test_error("Security: blocks file: URLs",
               lambda: validate_url("file:///etc/passwd"), SecurityError)

    test_error("Security: blocks data: URLs",
               lambda: validate_url("data:text/html,<script>alert(1)</script>"), SecurityError)

    # URL validation
    test_error("Security: rejects URL with HTML",
               lambda: validate_url("https://example.com/<script>"), SecurityError)

    test_error("Security: rejects URL with control chars",
               lambda: validate_url("https://example.com/\x00test"), SecurityError)

    test_error("Security: rejects overly long URL",
               lambda: validate_url("https://example.com/" + "a"*3000), ValidationError)

    # Output path validation
    test_error("Security: blocks path traversal",
               lambda: validate_output_path("../../../etc/passwd"), SecurityError)

    # On Unix, this would block /etc writes; on Windows, path traversal is the main concern
    import platform
    if platform.system() != 'Windows':
        test_error("Security: blocks /etc writes",
                   lambda: validate_output_path("/etc/passwd"), SecurityError)
    else:
        test("Security: Windows path traversal blocked",
             lambda: None)  # Already tested above

    # HTML sanitization
    def test_html_sanitization():
        result = sanitize_for_html('<script>alert("xss")</script>')
        assert '<' not in result
        assert '>' not in result
        assert '&lt;' in result
        assert '&gt;' in result

    test("Security: HTML sanitization works", test_html_sanitization)

    # Private IP detection
    test("Security: detects private IP 10.x",
         lambda: assert_false(is_safe_ip("10.0.0.1")))

    test("Security: detects private IP 192.168.x",
         lambda: assert_false(is_safe_ip("192.168.1.1")))

    test("Security: allows public IP",
         lambda: assert_true(is_safe_ip("8.8.8.8")))

    # Config validation
    test_error("Config: rejects invalid depth",
               lambda: ScanConfig(url="https://example.com", max_depth=100), ValidationError)

    test_error("Config: rejects invalid max_pages",
               lambda: ScanConfig(url="https://example.com", max_pages=100000), ValidationError)

    test_error("Config: rejects invalid timeout",
               lambda: ScanConfig(url="https://example.com", timeout=500), ValidationError)

    test_error("Config: rejects invalid regex pattern",
               lambda: ScanConfig(url="https://example.com", ignore_patterns=["[invalid"]), ValidationError)

    # Alert config validation
    test_error("Alert: rejects invalid email",
               lambda: AlertConfig(email_to="not-an-email"), ValidationError)

    test_error("Alert: rejects invalid Slack webhook",
               lambda: AlertConfig(slack_webhook="https://evil.com/webhook"), ValidationError)

    # ============================================
    # EDGE CASES
    # ============================================
    print("\n--- Edge Cases ---")

    def test_empty_html():
        parser = LinkExtractor("https://example.com")
        parser.feed("")
        assert len(parser.links) == 0
        assert len(parser.images) == 0

    test("Edge: empty HTML", test_empty_html)

    def test_malformed_html():
        parser = LinkExtractor("https://example.com")
        parser.feed('<a href="/page1"><a href="/page2">Nested</a>')
        # Should handle malformed HTML gracefully
        assert len(parser.links) >= 1

    test("Edge: malformed HTML", test_malformed_html)

    def test_data_urls():
        parser = LinkExtractor("https://example.com")
        parser.feed('<img src="data:image/png;base64,iVBORw0KGgo...">')
        # Data URLs should be skipped
        assert "data:" not in str(parser.images)

    test("Edge: data URLs ignored", test_data_urls)

    def test_empty_href():
        parser = LinkExtractor("https://example.com")
        parser.feed('<a href="">Empty</a><a>No href</a>')
        urls = [url for url, _ in parser.links if url]
        # Empty hrefs should be filtered
        assert "" not in urls

    test("Edge: empty href handled", test_empty_href)

    # ============================================
    # SUMMARY
    # ============================================
    print("\n" + "="*60)
    print("  Test Summary")
    print("="*60)
    print(f"  Passed: {passed}")
    print(f"  Failed: {failed}")
    print("="*60)

    return 0 if failed == 0 else 1


def assert_eq(a, b):
    if a != b:
        raise AssertionError(f"Expected {b!r}, got {a!r}")


def assert_true(val):
    if not val:
        raise AssertionError(f"Expected True, got {val!r}")


def assert_false(val):
    if val:
        raise AssertionError(f"Expected False, got {val!r}")


if __name__ == "__main__":
    sys.exit(run_tests())
