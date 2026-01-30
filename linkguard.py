#!/usr/bin/env python3
"""
LinkGuard - Broken Link Monitor for Websites
=============================================

Scan your website for broken links and images, get alerts before customers find them.

Features:
- Crawls websites recursively
- Detects broken links (4xx, 5xx errors)
- Detects broken images
- Suggests fixes (similar URLs, Internet Archive)
- Sends alerts via Email, Slack, or Webhook
- Generates HTML/JSON reports
- Tracks history to detect newly broken links
- Rate limiting to be respectful to servers

Author: Sheraz Khan (@Sheraz-k)
License: MIT
Repository: https://github.com/Sheraz-k/linkguard
"""

__version__ = "1.1.0"
__author__ = "Sheraz Khan"

import os
import re
import sys
import json
import time
import socket
import hashlib
import smtplib
import argparse
import ipaddress
import urllib.request
import urllib.parse
import urllib.error
import ssl
from pathlib import Path
from datetime import datetime, timedelta
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Set, Optional, Tuple
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from html.parser import HTMLParser
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import defaultdict


# ============================================
# SECURITY & VALIDATION
# ============================================

class ValidationError(Exception):
    """Raised when input validation fails"""
    pass


class SecurityError(Exception):
    """Raised when security check fails"""
    pass


# Blocked IP ranges (SSRF protection)
BLOCKED_IP_RANGES = [
    ipaddress.ip_network('127.0.0.0/8'),      # Loopback
    ipaddress.ip_network('10.0.0.0/8'),       # Private
    ipaddress.ip_network('172.16.0.0/12'),    # Private
    ipaddress.ip_network('192.168.0.0/16'),   # Private
    ipaddress.ip_network('169.254.0.0/16'),   # Link-local
    ipaddress.ip_network('0.0.0.0/8'),        # Current network
    ipaddress.ip_network('224.0.0.0/4'),      # Multicast
    ipaddress.ip_network('240.0.0.0/4'),      # Reserved
    ipaddress.ip_network('::1/128'),          # IPv6 loopback
    ipaddress.ip_network('fc00::/7'),         # IPv6 private
    ipaddress.ip_network('fe80::/10'),        # IPv6 link-local
]

# Dangerous patterns in URLs
DANGEROUS_URL_PATTERNS = [
    r'[<>"\']',           # HTML/injection chars
    r'[\x00-\x1f]',       # Control characters
    r'javascript:',       # JS protocol
    r'data:',             # Data protocol
    r'file:',             # File protocol
    r'vbscript:',         # VBScript protocol
]


def validate_url(url: str) -> str:
    """
    Validate and sanitize URL.

    Args:
        url: URL to validate

    Returns:
        Validated URL

    Raises:
        ValidationError: If URL is invalid
        SecurityError: If URL is potentially dangerous
    """
    if not url or not isinstance(url, str):
        raise ValidationError("URL is required and must be a string")

    url = url.strip()

    if len(url) > 2048:
        raise ValidationError("URL exceeds maximum length (2048 chars)")

    # Check for dangerous patterns
    for pattern in DANGEROUS_URL_PATTERNS:
        if re.search(pattern, url, re.I):
            raise SecurityError(f"URL contains potentially dangerous pattern")

    # Add scheme if missing
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url

    # Parse URL
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception as e:
        raise ValidationError(f"Invalid URL format: {e}")

    if not parsed.netloc:
        raise ValidationError("URL must have a valid domain")

    # Block localhost and variations
    hostname = parsed.netloc.split(':')[0].lower()
    if hostname in ('localhost', '127.0.0.1', '::1', '0.0.0.0'):
        raise SecurityError("Cannot scan localhost")

    return url


def is_safe_ip(hostname: str) -> bool:
    """
    Check if hostname resolves to a safe (non-private) IP.

    Args:
        hostname: Hostname to check

    Returns:
        True if IP is safe, False otherwise
    """
    try:
        ip_str = socket.gethostbyname(hostname)
        ip = ipaddress.ip_address(ip_str)

        for blocked_range in BLOCKED_IP_RANGES:
            if ip in blocked_range:
                return False
        return True
    except (socket.gaierror, ValueError):
        # If we can't resolve, allow it (will fail later)
        return True


def validate_output_path(path_str: str) -> Path:
    """
    Validate output file path.

    Args:
        path_str: Path string to validate

    Returns:
        Validated Path object

    Raises:
        ValidationError: If path is invalid
        SecurityError: If path traversal detected
    """
    if not path_str or not isinstance(path_str, str):
        raise ValidationError("Output path is required")

    path_str = path_str.strip()

    if len(path_str) > 500:
        raise ValidationError("Path exceeds maximum length")

    # Check for dangerous patterns
    if '..' in path_str:
        raise SecurityError("Path traversal detected")

    # Check for control characters
    if re.search(r'[\x00-\x1f]', path_str):
        raise SecurityError("Path contains control characters")

    path = Path(path_str).resolve()

    # Block system directories
    dangerous_prefixes = ['/etc', '/usr', '/bin', '/sbin', '/var', '/root', '/sys', '/proc']
    for prefix in dangerous_prefixes:
        if str(path).startswith(prefix):
            raise SecurityError(f"Cannot write to system directory: {prefix}")

    return path


def sanitize_for_html(text: str) -> str:
    """Escape text for safe HTML display"""
    if not isinstance(text, str):
        text = str(text)
    return (text
            .replace('&', '&amp;')
            .replace('<', '&lt;')
            .replace('>', '&gt;')
            .replace('"', '&quot;')
            .replace("'", '&#x27;'))


def sanitize_for_json(text: str) -> str:
    """Escape text for safe JSON embedding"""
    if not isinstance(text, str):
        text = str(text)
    return text.replace('\\', '\\\\').replace('"', '\\"')


# ============================================
# CONFIGURATION
# ============================================

@dataclass
class ScanConfig:
    """Configuration for link scanning"""
    url: str
    max_depth: int = 3
    max_pages: int = 500
    timeout: int = 10
    delay: float = 0.2  # Delay between requests (rate limiting)
    user_agent: str = f"LinkGuard/{__version__} (Broken Link Monitor)"
    check_external: bool = True
    check_images: bool = True
    follow_redirects: bool = True
    max_redirects: int = 5
    threads: int = 5
    ignore_patterns: List[str] = field(default_factory=list)
    max_response_size: int = 10 * 1024 * 1024  # 10MB max response
    respect_robots_txt: bool = True
    allow_private_ips: bool = False  # SSRF protection

    def __post_init__(self):
        # Validate URL
        self.url = validate_url(self.url)
        # Remove trailing slash for consistency
        self.url = self.url.rstrip('/')

        # Validate numeric fields
        if not isinstance(self.max_depth, int) or self.max_depth < 1:
            raise ValidationError("max_depth must be a positive integer")
        if self.max_depth > 20:
            raise ValidationError("max_depth cannot exceed 20")

        if not isinstance(self.max_pages, int) or self.max_pages < 1:
            raise ValidationError("max_pages must be a positive integer")
        if self.max_pages > 50000:
            raise ValidationError("max_pages cannot exceed 50000")

        if not isinstance(self.timeout, (int, float)) or self.timeout < 1:
            raise ValidationError("timeout must be at least 1 second")
        if self.timeout > 120:
            raise ValidationError("timeout cannot exceed 120 seconds")

        if not isinstance(self.delay, (int, float)) or self.delay < 0:
            raise ValidationError("delay must be non-negative")

        if not isinstance(self.max_redirects, int) or self.max_redirects < 0:
            raise ValidationError("max_redirects must be non-negative")
        if self.max_redirects > 20:
            raise ValidationError("max_redirects cannot exceed 20")

        # Validate ignore patterns (compile to check for valid regex)
        for pattern in self.ignore_patterns:
            try:
                re.compile(pattern)
            except re.error as e:
                raise ValidationError(f"Invalid ignore pattern '{pattern}': {e}")


@dataclass
class AlertConfig:
    """Configuration for alerts"""
    email_to: Optional[str] = None
    email_from: Optional[str] = None
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_user: Optional[str] = None
    smtp_pass: Optional[str] = None
    slack_webhook: Optional[str] = None
    webhook_url: Optional[str] = None
    alert_on_new_only: bool = True  # Only alert on newly broken links

    def __post_init__(self):
        # Validate email format
        email_pattern = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')

        if self.email_to and not email_pattern.match(self.email_to):
            raise ValidationError(f"Invalid email_to address: {self.email_to}")

        if self.email_from and not email_pattern.match(self.email_from):
            raise ValidationError(f"Invalid email_from address: {self.email_from}")

        # Validate webhook URLs
        if self.slack_webhook:
            if not self.slack_webhook.startswith('https://hooks.slack.com/'):
                raise ValidationError("Slack webhook must start with https://hooks.slack.com/")

        if self.webhook_url:
            if not self.webhook_url.startswith(('http://', 'https://')):
                raise ValidationError("Webhook URL must start with http:// or https://")

        # Validate SMTP port
        if not isinstance(self.smtp_port, int) or self.smtp_port < 1 or self.smtp_port > 65535:
            raise ValidationError("SMTP port must be between 1 and 65535")


# ============================================
# DATA STRUCTURES
# ============================================

@dataclass
class LinkResult:
    """Result of checking a single link"""
    url: str
    status_code: int
    status_text: str
    response_time: float
    redirect_url: Optional[str] = None
    error: Optional[str] = None
    found_on: List[str] = field(default_factory=list)
    link_text: str = ""
    is_image: bool = False
    checked_at: str = field(default_factory=lambda: datetime.now().isoformat())
    suggestions: List[str] = field(default_factory=list)

    @property
    def is_broken(self) -> bool:
        return self.status_code >= 400 or self.status_code == 0

    @property
    def is_redirect(self) -> bool:
        return 300 <= self.status_code < 400


@dataclass
class ScanReport:
    """Complete scan report"""
    site_url: str
    scan_started: str
    scan_completed: str
    total_pages_scanned: int
    total_links_checked: int
    total_images_checked: int
    broken_links: List[LinkResult] = field(default_factory=list)
    broken_images: List[LinkResult] = field(default_factory=list)
    redirects: List[LinkResult] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    @property
    def has_issues(self) -> bool:
        return len(self.broken_links) > 0 or len(self.broken_images) > 0


# ============================================
# HTML PARSER
# ============================================

class LinkExtractor(HTMLParser):
    """Extract links and images from HTML"""

    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.links: List[Tuple[str, str]] = []  # (url, text)
        self.images: List[str] = []
        self._current_link_text = ""
        self._in_link = False
        self._current_href = ""

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]):
        attrs_dict = dict(attrs)

        if tag == 'a':
            href = attrs_dict.get('href')
            if href:
                self._in_link = True
                self._current_href = self._normalize_url(href)
                self._current_link_text = ""

        elif tag == 'img':
            src = attrs_dict.get('src')
            if src:
                self.images.append(self._normalize_url(src))
            # Also check srcset
            srcset = attrs_dict.get('srcset')
            if srcset:
                for src_item in srcset.split(','):
                    src_url = src_item.strip().split()[0]
                    if src_url:
                        self.images.append(self._normalize_url(src_url))

        elif tag == 'link':
            # Check for stylesheets, icons, etc.
            href = attrs_dict.get('href')
            rel = attrs_dict.get('rel', '')
            if href and rel in ('stylesheet', 'icon', 'shortcut icon', 'apple-touch-icon'):
                self.images.append(self._normalize_url(href))

        elif tag == 'script':
            src = attrs_dict.get('src')
            if src:
                self.links.append((self._normalize_url(src), '[script]'))

        elif tag == 'source':
            src = attrs_dict.get('src') or attrs_dict.get('srcset')
            if src:
                self.images.append(self._normalize_url(src.split()[0]))

    def handle_data(self, data: str):
        if self._in_link:
            self._current_link_text += data.strip()

    def handle_endtag(self, tag: str):
        if tag == 'a' and self._in_link:
            self._in_link = False
            if self._current_href:
                self.links.append((self._current_href, self._current_link_text or '[no text]'))

    def _normalize_url(self, url: str) -> str:
        """Normalize URL to absolute form"""
        url = url.strip()

        # Skip javascript:, mailto:, tel:, data:, etc.
        if re.match(r'^(javascript|mailto|tel|data|#):', url, re.I):
            return ""

        # Skip anchors
        if url.startswith('#'):
            return ""

        # Make absolute
        return urllib.parse.urljoin(self.base_url, url)


# ============================================
# LINK CHECKER
# ============================================

class LinkChecker:
    """Check links for broken status"""

    def __init__(self, config: ScanConfig):
        self.config = config
        self.checked_urls: Dict[str, LinkResult] = {}
        self.pages_content: Dict[str, str] = {}
        self.redirect_chains: Dict[str, List[str]] = {}  # Track redirect chains
        self._setup_ssl_context()

    def _setup_ssl_context(self):
        """Setup SSL context that handles most certificates"""
        self.ssl_context = ssl.create_default_context()
        # Be lenient with certificates for checking
        self.ssl_context.check_hostname = False
        self.ssl_context.verify_mode = ssl.CERT_NONE

    def _check_ssrf(self, url: str) -> bool:
        """
        Check if URL is safe from SSRF perspective.

        Returns:
            True if safe, False if blocked
        """
        if self.config.allow_private_ips:
            return True

        try:
            parsed = urllib.parse.urlparse(url)
            hostname = parsed.netloc.split(':')[0]
            return is_safe_ip(hostname)
        except Exception:
            return True  # Allow if we can't parse

    def check_url(self, url: str, is_image: bool = False, head_only: bool = True, redirect_count: int = 0) -> LinkResult:
        """Check a single URL with SSRF protection and redirect loop detection"""
        if url in self.checked_urls:
            return self.checked_urls[url]

        start_time = time.time()
        result = LinkResult(
            url=url,
            status_code=0,
            status_text="Unknown",
            response_time=0,
            is_image=is_image
        )

        # SSRF protection
        if not self._check_ssrf(url):
            result.status_code = 0
            result.status_text = "Blocked"
            result.error = "URL resolves to private IP (SSRF protection)"
            self.checked_urls[url] = result
            return result

        # Redirect loop protection
        if redirect_count > self.config.max_redirects:
            result.status_code = 0
            result.status_text = "Too Many Redirects"
            result.error = f"Exceeded max redirects ({self.config.max_redirects})"
            self.checked_urls[url] = result
            return result

        try:
            # Build request
            req = urllib.request.Request(
                url,
                method='HEAD' if head_only else 'GET',
                headers={
                    'User-Agent': self.config.user_agent,
                    'Accept': '*/*',
                    'Accept-Language': 'en-US,en;q=0.9',
                }
            )

            # Make request
            response = urllib.request.urlopen(
                req,
                timeout=self.config.timeout,
                context=self.ssl_context
            )

            result.status_code = response.getcode()
            result.status_text = "OK"
            result.response_time = time.time() - start_time

            # Check for redirect
            if response.geturl() != url:
                result.redirect_url = response.geturl()
                result.status_code = 301  # Mark as redirect
                result.status_text = "Redirect"

                # Track redirect chain
                if url not in self.redirect_chains:
                    self.redirect_chains[url] = []
                self.redirect_chains[url].append(response.geturl())

            # If we need content (for crawling), get it
            if not head_only:
                content_type = response.headers.get('Content-Type', '')
                if 'text/html' in content_type:
                    # Check content length
                    content_length = response.headers.get('Content-Length')
                    if content_length and int(content_length) > self.config.max_response_size:
                        result.error = f"Response too large ({content_length} bytes)"
                    else:
                        try:
                            charset = 'utf-8'
                            if 'charset=' in content_type:
                                charset = content_type.split('charset=')[-1].split(';')[0].strip()
                            # Read with size limit
                            content = response.read(self.config.max_response_size)
                            self.pages_content[url] = content.decode(charset, errors='replace')
                        except Exception:
                            content = response.read(self.config.max_response_size)
                            self.pages_content[url] = content.decode('utf-8', errors='replace')

        except urllib.error.HTTPError as e:
            result.status_code = e.code
            result.status_text = e.reason
            result.response_time = time.time() - start_time
            result.error = str(e)

            # If HEAD fails, try GET (some servers don't support HEAD)
            if head_only and e.code == 405:
                return self.check_url(url, is_image, head_only=False)

        except urllib.error.URLError as e:
            result.status_code = 0
            result.status_text = "Connection Error"
            result.response_time = time.time() - start_time
            result.error = str(e.reason)

        except socket.timeout:
            result.status_code = 0
            result.status_text = "Timeout"
            result.response_time = self.config.timeout
            result.error = f"Request timed out after {self.config.timeout}s"

        except Exception as e:
            result.status_code = 0
            result.status_text = "Error"
            result.response_time = time.time() - start_time
            result.error = str(e)

        self.checked_urls[url] = result
        return result

    def get_page_content(self, url: str) -> Optional[str]:
        """Get page content, fetching if necessary"""
        if url in self.pages_content:
            return self.pages_content[url]

        # Fetch with GET
        self.check_url(url, head_only=False)
        return self.pages_content.get(url)


# ============================================
# WEBSITE CRAWLER
# ============================================

class WebsiteCrawler:
    """Crawl website and find all links"""

    def __init__(self, config: ScanConfig):
        self.config = config
        self.checker = LinkChecker(config)
        self.base_domain = urllib.parse.urlparse(config.url).netloc
        self.visited_pages: Set[str] = set()
        self.all_links: Dict[str, List[str]] = defaultdict(list)  # url -> found_on_pages
        self.all_images: Dict[str, List[str]] = defaultdict(list)
        self.ignore_patterns = [re.compile(p) for p in config.ignore_patterns]

    def should_ignore(self, url: str) -> bool:
        """Check if URL should be ignored"""
        for pattern in self.ignore_patterns:
            if pattern.search(url):
                return True
        return False

    def is_internal(self, url: str) -> bool:
        """Check if URL is internal to the site"""
        parsed = urllib.parse.urlparse(url)
        return parsed.netloc == self.base_domain or parsed.netloc == ''

    def crawl(self) -> Tuple[Dict[str, List[str]], Dict[str, List[str]]]:
        """Crawl the website and return all links and images"""
        print(f"\n[*] Starting crawl of {self.config.url}")
        print(f"[*] Max depth: {self.config.max_depth}, Max pages: {self.config.max_pages}")

        to_visit = [(self.config.url, 0)]  # (url, depth)

        while to_visit and len(self.visited_pages) < self.config.max_pages:
            url, depth = to_visit.pop(0)

            if url in self.visited_pages:
                continue

            if self.should_ignore(url):
                continue

            if depth > self.config.max_depth:
                continue

            self.visited_pages.add(url)

            # Rate limiting
            time.sleep(self.config.delay)

            # Get page content
            print(f"  [{len(self.visited_pages)}/{self.config.max_pages}] Crawling: {url[:80]}...")
            content = self.checker.get_page_content(url)

            if not content:
                continue

            # Extract links and images
            try:
                parser = LinkExtractor(url)
                parser.feed(content)

                for link_url, link_text in parser.links:
                    if not link_url or self.should_ignore(link_url):
                        continue

                    self.all_links[link_url].append(url)

                    # Add internal links to crawl queue
                    if self.is_internal(link_url) and link_url not in self.visited_pages:
                        to_visit.append((link_url, depth + 1))

                if self.config.check_images:
                    for img_url in parser.images:
                        if img_url and not self.should_ignore(img_url):
                            self.all_images[img_url].append(url)

            except Exception as e:
                print(f"    Warning: Error parsing {url}: {e}")

        print(f"\n[*] Crawl complete: {len(self.visited_pages)} pages visited")
        print(f"[*] Found {len(self.all_links)} unique links, {len(self.all_images)} unique images")

        return dict(self.all_links), dict(self.all_images)


# ============================================
# FIX SUGGESTIONS
# ============================================

class FixSuggester:
    """Suggest fixes for broken links"""

    ARCHIVE_API = "https://archive.org/wayback/available?url={}"

    @staticmethod
    def suggest_fixes(result: LinkResult, all_urls: Set[str]) -> List[str]:
        """Generate fix suggestions for a broken link"""
        suggestions = []
        url = result.url
        parsed = urllib.parse.urlparse(url)

        # 1. Check for common typos
        typo_fixes = FixSuggester._check_typos(url)
        suggestions.extend(typo_fixes)

        # 2. Find similar internal URLs
        similar = FixSuggester._find_similar_urls(url, all_urls)
        for sim_url in similar[:3]:
            suggestions.append(f"Similar URL found: {sim_url}")

        # 3. Suggest Internet Archive
        suggestions.append(f"Check Internet Archive: https://web.archive.org/web/*/{url}")

        # 4. HTTP/HTTPS switch
        if parsed.scheme == 'http':
            https_url = url.replace('http://', 'https://', 1)
            suggestions.append(f"Try HTTPS: {https_url}")
        elif parsed.scheme == 'https':
            http_url = url.replace('https://', 'http://', 1)
            suggestions.append(f"Try HTTP: {http_url}")

        # 5. Trailing slash
        if url.endswith('/'):
            suggestions.append(f"Try without trailing slash: {url.rstrip('/')}")
        else:
            suggestions.append(f"Try with trailing slash: {url}/")

        # 6. Check for file extension issues
        if result.is_image:
            path = parsed.path.lower()
            if path.endswith(('.jpg', '.jpeg')):
                suggestions.append(f"Try .png extension: {url.rsplit('.', 1)[0]}.png")
            elif path.endswith('.png'):
                suggestions.append(f"Try .jpg extension: {url.rsplit('.', 1)[0]}.jpg")

        return suggestions[:5]  # Limit suggestions

    @staticmethod
    def _check_typos(url: str) -> List[str]:
        """Check for common URL typos"""
        fixes = []
        parsed = urllib.parse.urlparse(url)
        path = parsed.path

        # Double slashes
        if '//' in path:
            fixed = path.replace('//', '/')
            fixes.append(f"Remove double slash: {url.replace(path, fixed)}")

        # Common typos
        typos = {
            'htm': 'html',
            'heml': 'html',
            'index.heml': 'index.html',
            'index.htm': 'index.html',
        }
        for wrong, right in typos.items():
            if wrong in path.lower():
                fixed = re.sub(wrong, right, path, flags=re.I)
                fixes.append(f"Fix typo: {url.replace(path, fixed)}")

        return fixes

    @staticmethod
    def _find_similar_urls(url: str, all_urls: Set[str]) -> List[str]:
        """Find similar URLs using simple string matching"""
        parsed = urllib.parse.urlparse(url)
        path = parsed.path

        if not path or path == '/':
            return []

        # Get path components
        components = [c for c in path.split('/') if c]
        if not components:
            return []

        similar = []
        last_component = components[-1].lower()

        for other_url in all_urls:
            if other_url == url:
                continue

            other_parsed = urllib.parse.urlparse(other_url)
            if other_parsed.netloc != parsed.netloc:
                continue

            other_path = other_parsed.path.lower()

            # Check if last component appears in the path
            if last_component in other_path:
                similar.append(other_url)

        return similar


# ============================================
# SCANNER
# ============================================

class LinkGuard:
    """Main scanner class"""

    def __init__(self, scan_config: ScanConfig, alert_config: Optional[AlertConfig] = None):
        self.scan_config = scan_config
        self.alert_config = alert_config or AlertConfig()
        self.history_file = Path.home() / '.linkguard' / 'history.json'

    def scan(self) -> ScanReport:
        """Perform a complete scan"""
        start_time = datetime.now()

        # Crawl the website
        crawler = WebsiteCrawler(self.scan_config)
        all_links, all_images = crawler.crawl()

        # Prepare report
        report = ScanReport(
            site_url=self.scan_config.url,
            scan_started=start_time.isoformat(),
            scan_completed="",
            total_pages_scanned=len(crawler.visited_pages),
            total_links_checked=0,
            total_images_checked=0
        )

        # Check all links
        print(f"\n[*] Checking {len(all_links)} links...")
        all_known_urls = set(all_links.keys())

        checked = 0
        for url, found_on in all_links.items():
            checked += 1
            if checked % 20 == 0:
                print(f"  [{checked}/{len(all_links)}] Checking links...")

            # Skip external if configured
            if not self.scan_config.check_external and not crawler.is_internal(url):
                continue

            # Rate limiting
            time.sleep(self.scan_config.delay)

            result = crawler.checker.check_url(url)
            result.found_on = found_on

            if result.is_broken:
                result.suggestions = FixSuggester.suggest_fixes(result, all_known_urls)
                report.broken_links.append(result)
            elif result.is_redirect:
                report.redirects.append(result)

        report.total_links_checked = len(all_links)

        # Check all images
        if self.scan_config.check_images:
            print(f"\n[*] Checking {len(all_images)} images...")
            checked = 0
            for url, found_on in all_images.items():
                checked += 1
                if checked % 20 == 0:
                    print(f"  [{checked}/{len(all_images)}] Checking images...")

                # Rate limiting
                time.sleep(self.scan_config.delay)

                result = crawler.checker.check_url(url, is_image=True)
                result.found_on = found_on

                if result.is_broken:
                    result.suggestions = FixSuggester.suggest_fixes(result, all_known_urls)
                    report.broken_images.append(result)

            report.total_images_checked = len(all_images)

        report.scan_completed = datetime.now().isoformat()

        return report

    def load_history(self) -> Dict:
        """Load scan history"""
        if self.history_file.exists():
            try:
                return json.loads(self.history_file.read_text())
            except Exception:
                return {}
        return {}

    def save_history(self, report: ScanReport):
        """Save scan history"""
        self.history_file.parent.mkdir(parents=True, exist_ok=True)

        history = self.load_history()
        site_key = hashlib.md5(self.scan_config.url.encode()).hexdigest()

        if site_key not in history:
            history[site_key] = {
                'url': self.scan_config.url,
                'scans': []
            }

        # Store broken URLs
        broken_urls = [r.url for r in report.broken_links + report.broken_images]

        history[site_key]['scans'].append({
            'date': report.scan_completed,
            'broken_urls': broken_urls,
            'total_broken': len(broken_urls)
        })

        # Keep only last 30 scans
        history[site_key]['scans'] = history[site_key]['scans'][-30:]

        self.history_file.write_text(json.dumps(history, indent=2))

    def get_new_broken_links(self, report: ScanReport) -> Tuple[List[LinkResult], List[LinkResult]]:
        """Get newly broken links since last scan"""
        history = self.load_history()
        site_key = hashlib.md5(self.scan_config.url.encode()).hexdigest()

        if site_key not in history or not history[site_key]['scans']:
            return report.broken_links, report.broken_images

        # Get previously broken URLs
        last_scan = history[site_key]['scans'][-1]
        prev_broken = set(last_scan.get('broken_urls', []))

        # Filter to new ones
        new_links = [r for r in report.broken_links if r.url not in prev_broken]
        new_images = [r for r in report.broken_images if r.url not in prev_broken]

        return new_links, new_images


# ============================================
# REPORTERS
# ============================================

class ReportGenerator:
    """Generate reports in various formats"""

    @staticmethod
    def to_json(report: ScanReport) -> str:
        """Generate JSON report"""
        return json.dumps(asdict(report), indent=2, default=str)

    @staticmethod
    def to_html(report: ScanReport) -> str:
        """Generate HTML report"""
        html = f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>LinkGuard Report - {report.site_url}</title>
    <style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #333; max-width: 1200px; margin: 0 auto; padding: 20px; background: #f5f5f5; }}
        h1 {{ color: #2c3e50; margin-bottom: 10px; }}
        h2 {{ color: #34495e; margin: 30px 0 15px; padding-bottom: 10px; border-bottom: 2px solid #3498db; }}
        .header {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 10px; margin-bottom: 30px; }}
        .header h1 {{ color: white; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin: 20px 0; }}
        .stat {{ background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .stat-value {{ font-size: 2em; font-weight: bold; color: #3498db; }}
        .stat-label {{ color: #7f8c8d; font-size: 0.9em; }}
        .broken {{ color: #e74c3c; }}
        .warning {{ color: #f39c12; }}
        .ok {{ color: #27ae60; }}
        .card {{ background: white; border-radius: 8px; padding: 20px; margin: 15px 0; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .card-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }}
        .status-badge {{ padding: 4px 12px; border-radius: 20px; font-size: 0.8em; font-weight: bold; }}
        .status-404 {{ background: #ffeaa7; color: #d63031; }}
        .status-500 {{ background: #fab1a0; color: #d63031; }}
        .status-0 {{ background: #dfe6e9; color: #636e72; }}
        .url {{ word-break: break-all; font-family: monospace; font-size: 0.9em; color: #2980b9; }}
        .found-on {{ font-size: 0.85em; color: #7f8c8d; margin-top: 10px; }}
        .suggestions {{ background: #e8f6ff; padding: 15px; border-radius: 5px; margin-top: 10px; }}
        .suggestions h4 {{ color: #2980b9; margin-bottom: 8px; }}
        .suggestions ul {{ margin-left: 20px; }}
        .suggestions li {{ margin: 5px 0; font-size: 0.9em; }}
        .timestamp {{ color: #95a5a6; font-size: 0.85em; }}
        .empty {{ text-align: center; padding: 40px; color: #95a5a6; }}
        a {{ color: #3498db; text-decoration: none; }}
        a:hover {{ text-decoration: underline; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>&#128279; LinkGuard Report</h1>
        <p class="url">{report.site_url}</p>
        <p class="timestamp">Scan completed: {report.scan_completed}</p>
    </div>

    <div class="stats">
        <div class="stat">
            <div class="stat-value">{report.total_pages_scanned}</div>
            <div class="stat-label">Pages Scanned</div>
        </div>
        <div class="stat">
            <div class="stat-value">{report.total_links_checked}</div>
            <div class="stat-label">Links Checked</div>
        </div>
        <div class="stat">
            <div class="stat-value">{report.total_images_checked}</div>
            <div class="stat-label">Images Checked</div>
        </div>
        <div class="stat">
            <div class="stat-value {'broken' if report.broken_links else 'ok'}">{len(report.broken_links)}</div>
            <div class="stat-label">Broken Links</div>
        </div>
        <div class="stat">
            <div class="stat-value {'broken' if report.broken_images else 'ok'}">{len(report.broken_images)}</div>
            <div class="stat-label">Broken Images</div>
        </div>
        <div class="stat">
            <div class="stat-value warning">{len(report.redirects)}</div>
            <div class="stat-label">Redirects</div>
        </div>
    </div>
'''

        # Broken Links Section
        html += '<h2>&#10060; Broken Links</h2>'
        if report.broken_links:
            for link in report.broken_links:
                html += ReportGenerator._link_card(link)
        else:
            html += '<div class="card empty">&#9989; No broken links found!</div>'

        # Broken Images Section
        html += '<h2>&#128444; Broken Images</h2>'
        if report.broken_images:
            for img in report.broken_images:
                html += ReportGenerator._link_card(img)
        else:
            html += '<div class="card empty">&#9989; No broken images found!</div>'

        # Redirects Section
        html += '<h2>&#8618; Redirects</h2>'
        if report.redirects:
            for link in report.redirects[:20]:  # Limit to 20
                html += f'''
    <div class="card">
        <div class="card-header">
            <span class="url">{link.url}</span>
            <span class="status-badge" style="background: #ffeaa7; color: #d35400;">&rarr; Redirect</span>
        </div>
        <p>Redirects to: <a href="{link.redirect_url}">{link.redirect_url}</a></p>
        <div class="found-on">Found on: {', '.join(link.found_on[:3])}</div>
    </div>
'''
            if len(report.redirects) > 20:
                html += f'<p class="empty">... and {len(report.redirects) - 20} more redirects</p>'
        else:
            html += '<div class="card empty">No redirects found.</div>'

        html += '''
    <footer style="text-align: center; margin-top: 40px; color: #95a5a6;">
        <p>Generated by <a href="https://github.com/Sheraz-k/linkguard">LinkGuard</a> v''' + __version__ + '''</p>
    </footer>
</body>
</html>'''

        return html

    @staticmethod
    def _link_card(link: LinkResult) -> str:
        """Generate HTML card for a broken link"""
        status_class = f"status-{link.status_code}" if link.status_code in (404, 500) else "status-0"

        # Build found_on links
        found_on_links = []
        for u in link.found_on[:3]:
            found_on_links.append(f'<a href="{u}">{u[:50]}...</a>')
        found_on_html = ', '.join(found_on_links) if found_on_links else 'Unknown'

        error_html = f'<p style="color: #e74c3c;">{link.error}</p>' if link.error else ''

        html = f'''
    <div class="card">
        <div class="card-header">
            <span class="url">{link.url}</span>
            <span class="status-badge {status_class}">{link.status_code} {link.status_text}</span>
        </div>
        {error_html}
        <div class="found-on">Found on: {found_on_html}</div>
'''

        if link.suggestions:
            html += '''
        <div class="suggestions">
            <h4>Suggestions</h4>
            <ul>
'''
            for suggestion in link.suggestions:
                html += f'                <li>{suggestion}</li>\n'
            html += '''            </ul>
        </div>
'''

        html += '    </div>\n'
        return html

    @staticmethod
    def to_console(report: ScanReport) -> str:
        """Generate console-friendly report"""
        lines = []
        lines.append("\n" + "="*60)
        lines.append("  LinkGuard Scan Report")
        lines.append("="*60)
        lines.append(f"  Site: {report.site_url}")
        lines.append(f"  Scanned: {report.scan_completed}")
        lines.append("-"*60)
        lines.append(f"  Pages Scanned:    {report.total_pages_scanned}")
        lines.append(f"  Links Checked:    {report.total_links_checked}")
        lines.append(f"  Images Checked:   {report.total_images_checked}")
        lines.append(f"  Broken Links:     {len(report.broken_links)}")
        lines.append(f"  Broken Images:    {len(report.broken_images)}")
        lines.append(f"  Redirects:        {len(report.redirects)}")
        lines.append("="*60)

        if report.broken_links:
            lines.append("\n[X] BROKEN LINKS:")
            lines.append("-"*40)
            for link in report.broken_links:
                lines.append(f"\n  [{link.status_code}] {link.url}")
                lines.append(f"      Error: {link.status_text}")
                lines.append(f"      Found on: {link.found_on[0] if link.found_on else 'Unknown'}")
                if link.suggestions:
                    lines.append("      Suggestions:")
                    for s in link.suggestions[:3]:
                        lines.append(f"        - {s}")

        if report.broken_images:
            lines.append("\n[IMG] BROKEN IMAGES:")
            lines.append("-"*40)
            for img in report.broken_images:
                lines.append(f"\n  [{img.status_code}] {img.url}")
                lines.append(f"      Found on: {img.found_on[0] if img.found_on else 'Unknown'}")

        if not report.broken_links and not report.broken_images:
            lines.append("\n[OK] No broken links or images found!")

        lines.append("\n")
        return "\n".join(lines)


# ============================================
# ALERTING
# ============================================

class Alerter:
    """Send alerts via various channels"""

    def __init__(self, config: AlertConfig):
        self.config = config

    def send_alerts(self, report: ScanReport, new_links: List[LinkResult], new_images: List[LinkResult]):
        """Send alerts if there are issues"""
        if not new_links and not new_images:
            print("[*] No new broken links to alert about.")
            return

        print(f"[*] Sending alerts for {len(new_links)} links and {len(new_images)} images...")

        if self.config.email_to:
            self._send_email(report, new_links, new_images)

        if self.config.slack_webhook:
            self._send_slack(report, new_links, new_images)

        if self.config.webhook_url:
            self._send_webhook(report, new_links, new_images)

    def _send_email(self, report: ScanReport, new_links: List[LinkResult], new_images: List[LinkResult]):
        """Send email alert"""
        try:
            msg = MIMEMultipart('alternative')
            msg['Subject'] = f"LinkGuard Alert: {len(new_links) + len(new_images)} broken links on {report.site_url}"
            msg['From'] = self.config.email_from or self.config.smtp_user
            msg['To'] = self.config.email_to

            # Plain text
            text = f"""LinkGuard Broken Link Alert

Site: {report.site_url}
Scan Time: {report.scan_completed}

New Broken Links: {len(new_links)}
New Broken Images: {len(new_images)}

"""
            for link in new_links[:10]:
                text += f"\n[{link.status_code}] {link.url}\n  Found on: {link.found_on[0] if link.found_on else 'Unknown'}\n"

            msg.attach(MIMEText(text, 'plain'))

            # Send
            with smtplib.SMTP(self.config.smtp_host, self.config.smtp_port) as server:
                server.starttls()
                if self.config.smtp_user and self.config.smtp_pass:
                    server.login(self.config.smtp_user, self.config.smtp_pass)
                server.send_message(msg)

            print("  [+] Email sent successfully")
        except Exception as e:
            print(f"  [!] Failed to send email: {e}")

    def _send_slack(self, report: ScanReport, new_links: List[LinkResult], new_images: List[LinkResult]):
        """Send Slack alert"""
        try:
            blocks = [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": "LinkGuard Alert"}
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Site:*\n{report.site_url}"},
                        {"type": "mrkdwn", "text": f"*Scan Time:*\n{report.scan_completed}"},
                        {"type": "mrkdwn", "text": f"*Broken Links:*\n{len(new_links)}"},
                        {"type": "mrkdwn", "text": f"*Broken Images:*\n{len(new_images)}"}
                    ]
                }
            ]

            # Add broken links
            if new_links:
                text = "*Broken Links:*\n"
                for link in new_links[:5]:
                    text += f"• `[{link.status_code}]` {link.url[:60]}...\n"
                blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": text}})

            payload = json.dumps({"blocks": blocks}).encode('utf-8')

            req = urllib.request.Request(
                self.config.slack_webhook,
                data=payload,
                headers={'Content-Type': 'application/json'}
            )
            urllib.request.urlopen(req, timeout=10)

            print("  [+] Slack notification sent")
        except Exception as e:
            print(f"  [!] Failed to send Slack notification: {e}")

    def _send_webhook(self, report: ScanReport, new_links: List[LinkResult], new_images: List[LinkResult]):
        """Send generic webhook"""
        try:
            payload = json.dumps({
                "event": "broken_links_found",
                "site_url": report.site_url,
                "scan_time": report.scan_completed,
                "broken_links": [asdict(l) for l in new_links],
                "broken_images": [asdict(l) for l in new_images],
                "total_broken": len(new_links) + len(new_images)
            }).encode('utf-8')

            req = urllib.request.Request(
                self.config.webhook_url,
                data=payload,
                headers={'Content-Type': 'application/json'}
            )
            urllib.request.urlopen(req, timeout=10)

            print("  [+] Webhook sent")
        except Exception as e:
            print(f"  [!] Failed to send webhook: {e}")


# ============================================
# CLI
# ============================================

def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description="LinkGuard - Broken Link Monitor for Websites",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Examples:
  %(prog)s https://example.com
  %(prog)s https://example.com --depth 5 --output report.html
  %(prog)s https://example.com --slack-webhook https://hooks.slack.com/...
  %(prog)s https://example.com --email alerts@example.com

Version: {__version__}
Author: {__author__}
"""
    )

    # Scan options
    parser.add_argument("url", nargs="?", help="URL to scan")
    parser.add_argument("--depth", "-d", type=int, default=3, help="Maximum crawl depth (default: 3)")
    parser.add_argument("--max-pages", "-m", type=int, default=500, help="Maximum pages to scan (default: 500)")
    parser.add_argument("--timeout", "-t", type=int, default=10, help="Request timeout in seconds (default: 10)")
    parser.add_argument("--delay", type=float, default=0.2, help="Delay between requests (default: 0.2)")
    parser.add_argument("--no-external", action="store_true", help="Don't check external links")
    parser.add_argument("--no-images", action="store_true", help="Don't check images")
    parser.add_argument("--ignore", action="append", default=[], help="URL patterns to ignore (regex)")
    parser.add_argument("--threads", type=int, default=5, help="Number of threads (default: 5)")

    # Output options
    parser.add_argument("--output", "-o", help="Output file path (supports .html, .json)")
    parser.add_argument("--format", "-f", choices=['html', 'json', 'console'], default='console', help="Output format")

    # Alert options
    parser.add_argument("--email", help="Email address for alerts")
    parser.add_argument("--smtp-host", default="smtp.gmail.com", help="SMTP host")
    parser.add_argument("--smtp-port", type=int, default=587, help="SMTP port")
    parser.add_argument("--smtp-user", help="SMTP username")
    parser.add_argument("--smtp-pass", help="SMTP password")
    parser.add_argument("--slack-webhook", help="Slack webhook URL for alerts")
    parser.add_argument("--webhook", help="Generic webhook URL for alerts")
    parser.add_argument("--alert-all", action="store_true", help="Alert on all broken links, not just new ones")

    parser.add_argument("--version", "-v", action="version", version=f"LinkGuard {__version__}")

    args = parser.parse_args()

    # Interactive mode if no URL
    if not args.url:
        print("\n" + "="*60)
        print("  LinkGuard - Broken Link Monitor")
        print(f"  Version {__version__}")
        print("="*60)
        args.url = input("\nEnter website URL to scan: ").strip()
        if not args.url:
            print("Error: URL is required")
            sys.exit(1)

    print(f"\n[*] LinkGuard v{__version__}")
    print(f"[*] Scanning: {args.url}")

    try:
        # Create configs
        scan_config = ScanConfig(
            url=args.url,
            max_depth=args.depth,
            max_pages=args.max_pages,
            timeout=args.timeout,
            delay=args.delay,
            check_external=not args.no_external,
            check_images=not args.no_images,
            ignore_patterns=args.ignore,
            threads=args.threads
        )

        alert_config = AlertConfig(
            email_to=args.email,
            smtp_host=args.smtp_host,
            smtp_port=args.smtp_port,
            smtp_user=args.smtp_user,
            smtp_pass=args.smtp_pass,
            slack_webhook=args.slack_webhook,
            webhook_url=args.webhook,
            alert_on_new_only=not args.alert_all
        )

        # Run scan
        scanner = LinkGuard(scan_config, alert_config)
        report = scanner.scan()

        # Get new broken links
        new_links, new_images = scanner.get_new_broken_links(report)

        # Save history
        scanner.save_history(report)

        # Generate output
        if args.output:
            output_path = Path(args.output)
            if args.output.endswith('.html') or args.format == 'html':
                output_path.write_text(ReportGenerator.to_html(report))
            elif args.output.endswith('.json') or args.format == 'json':
                output_path.write_text(ReportGenerator.to_json(report))
            else:
                output_path.write_text(ReportGenerator.to_console(report))
            print(f"\n[+] Report saved to: {output_path}")
        else:
            print(ReportGenerator.to_console(report))

        # Send alerts
        if args.email or args.slack_webhook or args.webhook:
            alerter = Alerter(alert_config)
            if alert_config.alert_on_new_only:
                alerter.send_alerts(report, new_links, new_images)
            else:
                alerter.send_alerts(report, report.broken_links, report.broken_images)

        # Exit code based on findings
        if report.broken_links or report.broken_images:
            sys.exit(1)
        sys.exit(0)

    except KeyboardInterrupt:
        print("\n[!] Scan cancelled by user")
        sys.exit(130)
    except Exception as e:
        print(f"\n[!] Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
