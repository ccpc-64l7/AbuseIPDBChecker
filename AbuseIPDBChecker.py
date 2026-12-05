#!/usr/bin/env python3
"""Check one IP, or a list of IPs, on the AbuseIPDB API v2.

Derived from AbuseIPDBChecker by Subhash Popuri (MIT, 2019).
Copyright (c) 2026 Christopher Urias. See LICENSE.
The API key is read from the ABUSEIPDB_API_KEY environment variable or --key.
Do not put the key in this file.
"""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
CSV_FIELDS = (
    "ip",
    "total_reports",
    "isp",
    "abuse_confidence",
    "is_whitelisted",
    "last_reported_at",
    "country",
    "usage_type",
    "domain",
    "is_tor",
    "distinct_users",
)


class CheckError(Exception):
    """The API rejected this address or the HTTP call failed."""


def load_ips(path: str) -> list[str]:
    found = []
    with open(path, encoding="utf-8") as handle:
        for raw in handle:
            line = raw.split("#", 1)[0].strip()
            if line:
                found.append(line)
    return found


def public_ip(value: str) -> str:
    try:
        parsed = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise CheckError(f"{value!r} is not an IP address") from exc
    if (
        parsed.is_private
        or parsed.is_loopback
        or parsed.is_multicast
        or parsed.is_unspecified
        or parsed.is_reserved
        or parsed.is_link_local
    ):
        raise CheckError(f"{parsed} is not a public address")
    return str(parsed)


def _header_int(headers, name: str) -> int | None:
    raw = headers.get(name)
    if raw is None:
        return None
    try:
        return int(str(raw).strip())
    except ValueError:
        return None


def check_ip(ip: str, key: str, days: int, verbose: bool, timeout: float) -> dict:
    params = {"ipAddress": ip, "maxAgeInDays": str(days)}
    if verbose:
        params["verbose"] = ""
    url = CHECK_URL + "?" + urllib.parse.urlencode(params)
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "Key": key},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8")
            remaining = _header_int(response.headers, "X-RateLimit-Remaining")
            payload = json.loads(body)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        if exc.code == 429:
            wait = _header_int(exc.headers, "Retry-After")
            raise CheckError(f"rate limit reached (retry after {wait or 'a while'} seconds)") from exc
        message = detail
        try:
            parsed = json.loads(detail)
            errors = parsed.get("errors") or []
            if errors:
                message = errors[0].get("detail") or detail
        except json.JSONDecodeError:
            pass
        raise CheckError(f"AbuseIPDB HTTP {exc.code} for {ip}: {message}") from exc
    except urllib.error.URLError as exc:
        raise CheckError(f"could not reach AbuseIPDB for {ip}: {exc.reason}") from exc
    except json.JSONDecodeError as exc:
        raise CheckError(f"AbuseIPDB returned invalid JSON for {ip}") from exc

    if payload.get("errors"):
        detail = payload["errors"][0].get("detail", "unknown error")
        raise CheckError(f"AbuseIPDB returned an error for {ip}: {detail}")
    data = payload.get("data")
    if not isinstance(data, dict):
        raise CheckError(f"AbuseIPDB response for {ip} had no data")
    data["_remaining"] = remaining
    return data


def format_readable(data: dict) -> str:
    line = (
        f"The IP {data.get('ipAddress')} is reported {data.get('totalReports')} times. "
        f"ISP: {data.get('isp')}. "
        f"Country: {data.get('countryCode') or data.get('countryName')}. "
        f"Usage: {data.get('usageType')}. "
        f"Confidence: {data.get('abuseConfidenceScore')}. "
        f"Whitelisted: {data.get('isWhitelisted')}. "
        f"Tor: {data.get('isTor')}. "
        f"Last reported: {data.get('lastReportedAt')}"
    )
    reports = data.get("reports") or []
    if reports:
        shown = []
        for report in reports[:5]:
            comment = (report.get("comment") or "").replace("\n", " ").strip()
            if len(comment) > 120:
                comment = comment[:117] + "..."
            shown.append(f"{report.get('reportedAt')} {comment}".strip())
        extra = len(reports) - len(shown)
        line += " Reports: " + " | ".join(shown)
        if extra:
            line += f" | +{extra} more"
    return line


def format_csv_row(data: dict) -> str:
    row = {
        "ip": data.get("ipAddress"),
        "total_reports": data.get("totalReports"),
        "isp": data.get("isp"),
        "abuse_confidence": data.get("abuseConfidenceScore"),
        "is_whitelisted": data.get("isWhitelisted"),
        "last_reported_at": data.get("lastReportedAt"),
        "country": data.get("countryCode"),
        "usage_type": data.get("usageType"),
        "domain": data.get("domain"),
        "is_tor": data.get("isTor"),
        "distinct_users": data.get("numDistinctUsers"),
    }
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS, lineterminator="")
    writer.writerow(row)
    return buffer.getvalue()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Check public IP addresses against the AbuseIPDB API v2."
    )
    parser.add_argument("--ip", help="One IPv4 or IPv6 address.")
    parser.add_argument("--file", help="Text file with one IP per line. Blank lines and # comments are skipped.")
    parser.add_argument(
        "--format",
        choices=("readable", "csv", "json"),
        default="readable",
        help="Output format. Default: readable.",
    )
    parser.add_argument("--days", type=int, default=30, help="maxAgeInDays, from 1 to 365. Default: 30.")
    parser.add_argument("--verbose", action="store_true", help="Ask AbuseIPDB to include recent reports.")
    parser.add_argument(
        "--delay",
        type=float,
        default=1.0,
        help="Seconds to wait between checks. Default: 1. Use 0 to go as fast as the API allows.",
    )
    parser.add_argument("--timeout", type=float, default=20.0, help="HTTP timeout in seconds. Default: 20.")
    parser.add_argument(
        "--key",
        help="API key. Prefer the ABUSEIPDB_API_KEY environment variable so the key stays out of the shell history.",
    )
    return parser


def iter_targets(args) -> list[str]:
    targets = []
    if args.ip:
        targets.append(args.ip.strip())
    if args.file:
        targets.extend(load_ips(args.file))
    return targets


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.days < 1 or args.days > 365:
        print("days must be from 1 to 365", file=sys.stderr)
        return 1
    if args.delay < 0:
        print("delay cannot be negative", file=sys.stderr)
        return 1
    targets = iter_targets(args)
    if not targets:
        build_parser().print_help(sys.stderr)
        return 1
    key = args.key or os.environ.get("ABUSEIPDB_API_KEY", "")
    if not key.strip():
        print("Set ABUSEIPDB_API_KEY or pass --key. Do not store the key in this file.", file=sys.stderr)
        return 1

    if args.format == "csv":
        print(",".join(CSV_FIELDS))

    failures = 0
    for index, raw in enumerate(targets):
        if index and args.delay:
            time.sleep(args.delay)
        try:
            ip = public_ip(raw)
            data = check_ip(ip, key.strip(), args.days, args.verbose, args.timeout)
        except CheckError as exc:
            failures += 1
            print(exc, file=sys.stderr)
            if "rate limit" in str(exc):
                return 2
            continue
        remaining = data.pop("_remaining", None)
        if args.format == "json":
            print(json.dumps({"data": data}, separators=(",", ":")))
        elif args.format == "csv":
            print(format_csv_row(data))
        else:
            print(format_readable(data))
        if remaining == 0 and index < len(targets) - 1:
            print("AbuseIPDB daily quota is exhausted.", file=sys.stderr)
            return 2
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
