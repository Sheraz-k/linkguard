# LinkGuard

<div align="center">

![LinkGuard Logo](https://img.shields.io/badge/LinkGuard-Broken%20Link%20Monitor-blue?style=for-the-badge&logo=link)

**Broken Link Monitor for Websites**

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![No Dependencies](https://img.shields.io/badge/dependencies-zero-green.svg)](#)
[![Offline Ready](https://img.shields.io/badge/works-offline-brightgreen.svg)](#)

*Scan your website for broken links and images before your customers find them.*

[Features](#features) • [Installation](#installation) • [Quick Start](#quick-start) • [Alerts](#alerts) • [Examples](#examples)

</div>

---

## Why LinkGuard?

Broken links hurt your SEO, damage user experience, and make your site look unprofessional. LinkGuard catches them before your customers do:

- **Daily Monitoring** - Schedule scans to run automatically
- **Smart Detection** - Finds broken links, images, scripts, and stylesheets
- **Fix Suggestions** - Recommends similar URLs, Internet Archive links, common typo fixes
- **Multi-Channel Alerts** - Email, Slack, or webhook notifications
- **History Tracking** - Only alerts on NEW broken links, not repeats
- **Beautiful Reports** - HTML reports you can share with your team

## Features

### What It Scans

| Resource Type | Detection |
|--------------|-----------|
| Internal Links | ✅ Full crawl |
| External Links | ✅ Optional |
| Images (`<img>`) | ✅ src, srcset |
| Background Images | ✅ CSS detection |
| Scripts | ✅ `<script src>` |
| Stylesheets | ✅ `<link href>` |
| Favicons | ✅ All icon types |

### Fix Suggestions

LinkGuard doesn't just find problems - it suggests solutions:

```
❌ BROKEN: https://example.com/blog/my-psot.html
   Status: 404 Not Found

   💡 Suggestions:
   - Fix typo: https://example.com/blog/my-post.html
   - Similar URL found: https://example.com/blog/my-posts.html
   - Check Internet Archive: https://web.archive.org/web/*/...
   - Try without trailing slash
```

### Alert Channels

| Channel | Configuration |
|---------|--------------|
| Email | SMTP settings (Gmail, SendGrid, etc.) |
| Slack | Webhook URL |
| Webhook | Any HTTP endpoint |
| Console | Default output |

## Installation

### Option 1: Clone Repository

```bash
git clone https://github.com/Sheraz-k/linkguard.git
cd linkguard
```

### Option 2: Download Single File

```bash
curl -O https://raw.githubusercontent.com/Sheraz-k/linkguard/main/linkguard.py
```

### Option 3: pip install (Coming Soon)

```bash
pip install linkguard
```

## Quick Start

### Basic Scan

```bash
python linkguard.py https://yourwebsite.com
```

### Generate HTML Report

```bash
python linkguard.py https://yourwebsite.com --output report.html
```

### Deep Scan (5 levels, 1000 pages)

```bash
python linkguard.py https://yourwebsite.com --depth 5 --max-pages 1000
```

### With Slack Alerts

```bash
python linkguard.py https://yourwebsite.com \
  --slack-webhook https://hooks.slack.com/services/XXX/YYY/ZZZ
```

### With Email Alerts

```bash
python linkguard.py https://yourwebsite.com \
  --email alerts@yourcompany.com \
  --smtp-user your@gmail.com \
  --smtp-pass "your-app-password"
```

## Command Line Options

```
Usage: linkguard.py [OPTIONS] URL

Scan Options:
  --depth, -d        Maximum crawl depth (default: 3)
  --max-pages, -m    Maximum pages to scan (default: 500)
  --timeout, -t      Request timeout in seconds (default: 10)
  --delay            Delay between requests (default: 0.2s)
  --no-external      Don't check external links
  --no-images        Don't check images
  --ignore           URL patterns to ignore (regex, can repeat)
  --threads          Number of threads (default: 5)

Output Options:
  --output, -o       Output file path (.html or .json)
  --format, -f       Output format: html, json, console

Alert Options:
  --email            Email address for alerts
  --smtp-host        SMTP host (default: smtp.gmail.com)
  --smtp-port        SMTP port (default: 587)
  --smtp-user        SMTP username
  --smtp-pass        SMTP password
  --slack-webhook    Slack webhook URL
  --webhook          Generic webhook URL
  --alert-all        Alert on all broken links, not just new ones
```

## Alerts

### Slack Integration

1. Create a Slack app at https://api.slack.com/apps
2. Add an Incoming Webhook
3. Use the webhook URL:

```bash
python linkguard.py https://example.com \
  --slack-webhook https://hooks.slack.com/services/T00/B00/XXX
```

### Email (Gmail)

1. Enable 2FA on your Google account
2. Create an App Password at https://myaccount.google.com/apppasswords
3. Use the app password:

```bash
python linkguard.py https://example.com \
  --email alerts@company.com \
  --smtp-user your@gmail.com \
  --smtp-pass "xxxx-xxxx-xxxx-xxxx"
```

### Generic Webhook

Send JSON payloads to any endpoint:

```bash
python linkguard.py https://example.com \
  --webhook https://your-api.com/webhooks/linkguard
```

Payload format:
```json
{
  "event": "broken_links_found",
  "site_url": "https://example.com",
  "scan_time": "2024-01-15T10:30:00",
  "broken_links": [...],
  "broken_images": [...],
  "total_broken": 5
}
```

## Scheduling Daily Scans

### Linux/Mac (Cron)

```bash
# Edit crontab
crontab -e

# Run daily at 6 AM
0 6 * * * /usr/bin/python3 /path/to/linkguard.py https://yoursite.com --slack-webhook https://hooks.slack.com/... >> /var/log/linkguard.log 2>&1
```

### Windows (Task Scheduler)

1. Open Task Scheduler
2. Create Basic Task → Daily at 6:00 AM
3. Action: Start a program
4. Program: `python`
5. Arguments: `C:\path\to\linkguard.py https://yoursite.com --output C:\reports\daily.html`

### GitHub Actions

```yaml
name: Daily Link Check

on:
  schedule:
    - cron: '0 6 * * *'  # 6 AM UTC daily
  workflow_dispatch:

jobs:
  check-links:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run LinkGuard
        run: |
          python linkguard.py https://yoursite.com \
            --output report.html \
            --slack-webhook ${{ secrets.SLACK_WEBHOOK }}

      - name: Upload Report
        uses: actions/upload-artifact@v4
        with:
          name: link-report
          path: report.html
```

## Examples

### Scan Blog Only

```bash
python linkguard.py https://example.com/blog --depth 10
```

### Ignore Certain Paths

```bash
python linkguard.py https://example.com \
  --ignore "/admin/*" \
  --ignore "/api/*" \
  --ignore "*.pdf"
```

### Internal Links Only (Fast Scan)

```bash
python linkguard.py https://example.com --no-external --no-images
```

### Full Site Audit

```bash
python linkguard.py https://example.com \
  --depth 10 \
  --max-pages 5000 \
  --output full-audit.html
```

### CI/CD Integration

```bash
# Exit code 1 if broken links found
python linkguard.py https://staging.example.com --depth 2 || exit 1
```

## History & Tracking

LinkGuard tracks scan history in `~/.linkguard/history.json`:

- Remembers previously broken links
- Only alerts on NEW broken links (unless `--alert-all`)
- Keeps last 30 scans per site

## Output Formats

### HTML Report

Beautiful, shareable report with:
- Summary statistics
- Broken links with error details
- Fix suggestions
- Pages where broken links were found

### JSON Report

Machine-readable format for integration:

```json
{
  "site_url": "https://example.com",
  "scan_completed": "2024-01-15T10:30:00",
  "total_pages_scanned": 150,
  "total_links_checked": 450,
  "broken_links": [
    {
      "url": "https://example.com/missing-page",
      "status_code": 404,
      "found_on": ["https://example.com/blog"],
      "suggestions": ["Try: https://example.com/missing-pages"]
    }
  ]
}
```

### Console Output

```
============================================================
  LinkGuard Scan Report
============================================================
  Site: https://example.com
  Pages Scanned:    150
  Links Checked:    450
  Broken Links:     3
  Broken Images:    1
============================================================

❌ BROKEN LINKS:
----------------------------------------
  [404] https://example.com/old-page.html
      Error: Not Found
      Found on: https://example.com/sitemap
      Suggestions:
        - Similar URL found: https://example.com/new-page.html
        - Check Internet Archive
```

## Contributing

Contributions welcome! Please feel free to submit a Pull Request.

## License

MIT License - see [LICENSE](LICENSE) for details.

## Author

**Sheraz Khan** - [@Sheraz-k](https://github.com/Sheraz-k)

---

<div align="center">

**If LinkGuard saves you time, please give it a ⭐**

[Report Bug](https://github.com/Sheraz-k/linkguard/issues) • [Request Feature](https://github.com/Sheraz-k/linkguard/issues)

</div>
