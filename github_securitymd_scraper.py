#!/usr/bin/env python3
"""
README
======

Scan public GitHub repositories for recent, non-archived, high-star projects
that contain an in-repo SECURITY.md file.

Usage:
    python github_securitymd_scraper.py scan \
      --min-stars 500 \
      --days 30 \
      --language PHP \
      --max-repos 250 \
      --out results/security-md-repos \
      --include-forks false \
      --include-archived false \
      --resume

Behavior:
    - Uses only official GitHub REST API endpoints.
    - Does not clone repositories.
    - Does not scrape HTML pages.
    - Checks only repo-local SECURITY.md paths.
    - Writes JSONL, CSV, and summary JSON outputs.
    - Persists cache in .cache/github-security-md-scan/.

Authentication:
    - Set GITHUB_TOKEN for higher rate limits.
    - Without a token the program still runs, but rate limits are much lower.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import random
import sys
import time
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

import requests

API_BASE_URL = "https://api.github.com"
SEARCH_PAGE_SIZE = 100
DEFAULT_DELAY_SECONDS = 0.2
MAX_RETRIES = 6
SECURITY_PATHS = ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md")
DEFAULT_STAR_SHARDS: list[tuple[int | None, int | None]] = [
    (501, 1000),
    (1001, 2000),
    (2001, 5000),
    (5001, 10000),
    (10001, 50000),
    (50001, None),
]
OUTPUT_FIELDS = [
    "full_name",
    "html_url",
    "description",
    "stargazers_count",
    "forks_count",
    "open_issues_count",
    "language",
    "topics",
    "license",
    "pushed_at",
    "updated_at",
    "created_at",
    "default_branch",
    "archived",
    "fork",
    "security_md_path",
    "security_md_url",
    "owner_login",
    "owner_type",
]


def log(message: str) -> None:
    """Print a timestamped progress log line."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] {message}", file=sys.stderr, flush=True)


def parse_bool(value: str) -> bool:
    """Parse a human-readable boolean string."""
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "y"}:
        return True
    if normalized in {"0", "false", "no", "n"}:
        return False
    raise argparse.ArgumentTypeError(f"invalid boolean value: {value}")


def iso_now() -> str:
    """Return the current UTC time in ISO-8601 format."""
    return datetime.now(UTC).replace(microsecond=0).isoformat()


@dataclass(slots=True)
class SecurityCheckResult:
    """Resolved SECURITY.md metadata for a repository."""

    found: bool
    path: str | None
    html_url: str | None


class CacheStore:
    """Simple JSON file cache for search shards and SECURITY.md checks."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.search_dir = self.root / "search"
        self.security_dir = self.root / "security"
        self.search_dir.mkdir(parents=True, exist_ok=True)
        self.security_dir.mkdir(parents=True, exist_ok=True)

    def _read_json(self, path: Path) -> Any | None:
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def _write_json(self, path: Path, payload: Any) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")

    def load_search(self, key: str) -> dict[str, Any] | None:
        return self._read_json(self.search_dir / f"{key}.json")

    def save_search(self, key: str, payload: dict[str, Any]) -> None:
        self._write_json(self.search_dir / f"{key}.json", payload)

    def load_security(self, repo_key: str) -> dict[str, Any] | None:
        return self._read_json(self.security_dir / f"{repo_key}.json")

    def save_security(self, repo_key: str, payload: dict[str, Any]) -> None:
        self._write_json(self.security_dir / f"{repo_key}.json", payload)


class GitHubClient:
    """GitHub REST API client with retry, pacing, and rate-limit handling."""

    def __init__(self, token: str | None, delay_seconds: float = DEFAULT_DELAY_SECONDS) -> None:
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Accept": "application/vnd.github+json",
                "User-Agent": "github-security-md-scraper/1.0",
                "X-GitHub-Api-Version": "2022-11-28",
            }
        )
        if token:
            self.session.headers["Authorization"] = f"Bearer {token}"
        self.delay_seconds = delay_seconds
        self.total_requests = 0
        self.last_rate_limit: dict[str, Any] = {}

    def _update_rate_limit(self, response: requests.Response) -> None:
        self.last_rate_limit = {
            "limit": response.headers.get("X-RateLimit-Limit"),
            "remaining": response.headers.get("X-RateLimit-Remaining"),
            "reset": response.headers.get("X-RateLimit-Reset"),
            "resource": response.headers.get("X-RateLimit-Resource"),
        }

    def _sleep_for_rate_limit(self, response: requests.Response) -> None:
        remaining = response.headers.get("X-RateLimit-Remaining")
        reset = response.headers.get("X-RateLimit-Reset")
        if remaining != "0" or not reset:
            return
        wait_seconds = max(0, int(reset) - int(time.time())) + 1
        if wait_seconds > 0:
            log(f"Rate limit exhausted; sleeping for {wait_seconds}s until reset")
            time.sleep(wait_seconds)

    def request(self, method: str, path: str, *, params: dict[str, Any] | None = None) -> requests.Response:
        """Perform a GitHub API request with retries and rate-limit handling."""
        url = f"{API_BASE_URL}{path}"
        backoff = 1.0
        for attempt in range(1, MAX_RETRIES + 1):
            time.sleep(self.delay_seconds + random.uniform(0, 0.15))
            response = self.session.request(method, url, params=params, timeout=30)
            self.total_requests += 1
            self._update_rate_limit(response)
            self._sleep_for_rate_limit(response)

            if response.status_code < 400:
                return response

            if response.status_code == 404:
                return response

            if response.status_code in {403, 429}:
                body = ""
                try:
                    body = response.json().get("message", "")
                except ValueError:
                    body = response.text[:200]

                if response.headers.get("X-RateLimit-Remaining") == "0":
                    self._sleep_for_rate_limit(response)
                    continue

                sleep_seconds = backoff
                if "secondary rate limit" in body.lower() or response.status_code == 429:
                    log(
                        "Secondary rate limit or throttling detected; "
                        f"sleeping {sleep_seconds:.1f}s before retry"
                    )
                    time.sleep(sleep_seconds)
                    backoff *= 2
                    continue

            if attempt < MAX_RETRIES and response.status_code >= 500:
                log(
                    f"Server error {response.status_code} on {path}; "
                    f"retrying in {backoff:.1f}s (attempt {attempt}/{MAX_RETRIES})"
                )
                time.sleep(backoff)
                backoff *= 2
                continue

            response.raise_for_status()

        raise RuntimeError(f"exhausted retries for {method} {path}")

    def search_repositories(self, query: str, page: int, sort: str) -> dict[str, Any]:
        """Search repositories through the GitHub search API."""
        response = self.request(
            "GET",
            "/search/repositories",
            params={
                "q": query,
                "sort": sort,
                "order": "desc",
                "per_page": SEARCH_PAGE_SIZE,
                "page": page,
            },
        )
        return response.json()

    def get_contents(self, owner: str, repo: str, content_path: str) -> requests.Response:
        """Fetch repository content metadata for a specific path."""
        safe_path = "/".join(segment for segment in content_path.split("/") if segment)
        return self.request("GET", f"/repos/{owner}/{repo}/contents/{safe_path}")


class GitHubSecurityScanner:
    """Main scanner orchestration for search, verification, caching, and export."""

    def __init__(
        self,
        client: GitHubClient,
        cache: CacheStore,
        *,
        min_stars: int,
        days: int,
        languages: list[str],
        max_repos: int | None,
        include_forks: bool,
        include_archived: bool,
        resume: bool,
        force_refresh: bool,
        sort: str,
    ) -> None:
        self.client = client
        self.cache = cache
        self.min_stars = min_stars
        self.days = days
        self.languages = [language.strip() for language in languages if language.strip()]
        self.max_repos = max_repos
        self.include_forks = include_forks
        self.include_archived = include_archived
        self.resume = resume
        self.force_refresh = force_refresh
        self.sort = sort

    @property
    def pushed_since(self) -> str:
        cutoff = (datetime.now(UTC) - timedelta(days=self.days)).date()
        return cutoff.isoformat()

    def base_query(self, star_expr: str) -> str:
        """Build the shared search query."""
        terms = [star_expr, f"pushed:>={self.pushed_since}", "is:public"]
        if self.languages:
            if len(self.languages) == 1:
                terms.append(f"language:{self.languages[0]}")
            else:
                language_expr = " ".join(f"language:{language}" for language in self.languages)
                terms.append(f"({language_expr})")
        if not self.include_archived:
            terms.append("archived:false")
        if not self.include_forks:
            terms.append("fork:false")
        return " ".join(terms)

    def shard_key(self, min_star: int | None, max_star: int | None) -> str:
        """Stable cache key for a search shard."""
        parts = [
            f"minstars-{self.min_stars}",
            f"days-{self.days}",
            f"sort-{self.sort}",
            f"languages-{'-'.join(sorted(self.languages)) if self.languages else 'all'}",
            f"forks-{self.include_forks}",
            f"archived-{self.include_archived}",
            f"range-{min_star if min_star is not None else 'none'}-{max_star if max_star is not None else 'none'}",
        ]
        return "_".join(parts).replace("/", "_")

    def security_cache_key(self, full_name: str) -> str:
        return full_name.replace("/", "__")

    def star_expression(self, min_star: int | None, max_star: int | None) -> str:
        """Format the stars search filter for a shard."""
        lower_bound = self.min_stars + 1
        if min_star is not None:
            lower_bound = max(lower_bound, min_star)
        if max_star is None:
            return f"stars:>{lower_bound - 1}"
        return f"stars:{lower_bound}..{max_star}"

    def discover_candidates(self) -> dict[str, dict[str, Any]]:
        """Find candidate repositories using recursively sharded search queries."""
        candidates: dict[str, dict[str, Any]] = {}
        for min_star, max_star in self.initial_shards():
            shard_results = self.fetch_shard(min_star, max_star)
            for repo in shard_results:
                candidates[repo["full_name"]] = repo
        if self.max_repos is not None:
            limited_items = list(candidates.items())[: self.max_repos]
            return dict(limited_items)
        return candidates

    def initial_shards(self) -> list[tuple[int | None, int | None]]:
        """Return starting star shards, adjusted for the requested minimum stars."""
        shards: list[tuple[int | None, int | None]] = []
        for shard_min, shard_max in DEFAULT_STAR_SHARDS:
            if shard_max is not None and shard_max <= self.min_stars:
                continue
            effective_min = max(self.min_stars + 1, shard_min or self.min_stars + 1)
            shards.append((effective_min, shard_max))
        if not shards:
            shards.append((self.min_stars + 1, None))
        return shards

    def fetch_shard(self, min_star: int | None, max_star: int | None) -> list[dict[str, Any]]:
        """Fetch all repository items for a shard, splitting recursively if needed."""
        key = self.shard_key(min_star, max_star)
        if self.resume and not self.force_refresh:
            cached = self.cache.load_search(key)
            if cached and "items" in cached:
                log(
                    f"Loaded shard from cache: {self.star_expression(min_star, max_star)} "
                    f"({len(cached['items'])} repos)"
                )
                return cached["items"]

        query = self.base_query(self.star_expression(min_star, max_star))
        first_page = self.client.search_repositories(query=query, page=1, sort=self.sort)
        total_count = int(first_page.get("total_count", 0))
        log(
            f"Shard {self.star_expression(min_star, max_star)} reports "
            f"{total_count} repositories"
        )

        if total_count > 1000:
            if max_star is not None and min_star is not None and min_star >= max_star:
                log(
                    "Shard hit the 1000-result search cap and cannot be split further; "
                    "collecting the first 1000 accessible results only"
                )
            else:
                left, right = self.split_range(min_star, max_star)
                results = self.fetch_shard(*left) + self.fetch_shard(*right)
                deduped = {repo["full_name"]: repo for repo in results}
                final_items = list(deduped.values())
                self.cache.save_search(
                    key,
                    {
                        "cached_at": iso_now(),
                        "query": query,
                        "total_count": len(final_items),
                        "items": final_items,
                    },
                )
                return final_items

        items = list(first_page.get("items", []))
        max_pages = min((total_count + SEARCH_PAGE_SIZE - 1) // SEARCH_PAGE_SIZE, 10)
        for page in range(2, max_pages + 1):
            payload = self.client.search_repositories(query=query, page=page, sort=self.sort)
            items.extend(payload.get("items", []))
            log(
                f"Fetched page {page}/{max_pages} for shard "
                f"{self.star_expression(min_star, max_star)}"
            )

        deduped_items = list({repo["full_name"]: repo for repo in items}.values())
        self.cache.save_search(
            key,
            {
                "cached_at": iso_now(),
                "query": query,
                "total_count": total_count,
                "items": deduped_items,
            },
        )
        return deduped_items

    def split_range(
        self, min_star: int | None, max_star: int | None
    ) -> tuple[tuple[int | None, int | None], tuple[int | None, int | None]]:
        """Split a star range into two smaller shards."""
        if min_star is None:
            min_star = self.min_stars + 1
        if max_star is None:
            width = max(5000, min_star)
            return (min_star, min_star + width), (min_star + width + 1, None)
        midpoint = (min_star + max_star) // 2
        if midpoint < min_star:
            midpoint = min_star
        return (min_star, midpoint), (midpoint + 1, max_star)

    def check_security_md(self, repo: dict[str, Any]) -> SecurityCheckResult:
        """Check whether a repository contains SECURITY.md in approved locations."""
        full_name = repo["full_name"]
        cache_key = self.security_cache_key(full_name)
        if self.resume and not self.force_refresh:
            cached = self.cache.load_security(cache_key)
            if cached is not None:
                return SecurityCheckResult(
                    found=bool(cached.get("found")),
                    path=cached.get("path"),
                    html_url=cached.get("html_url"),
                )

        owner, repo_name = full_name.split("/", 1)
        for path in SECURITY_PATHS:
            try:
                response = self.client.get_contents(owner, repo_name, path)
            except requests.HTTPError as exc:
                log(f"Failed SECURITY.md check for {full_name} at {path}: {exc}")
                continue

            if response.status_code == 200:
                payload = response.json()
                result = SecurityCheckResult(
                    found=True,
                    path=path,
                    html_url=payload.get("html_url"),
                )
                self.cache.save_security(
                    cache_key,
                    {
                        "checked_at": iso_now(),
                        "found": True,
                        "path": result.path,
                        "html_url": result.html_url,
                    },
                )
                return result

            if response.status_code != 404:
                log(
                    f"Unexpected status {response.status_code} checking {path} "
                    f"for {full_name}"
                )

        result = SecurityCheckResult(found=False, path=None, html_url=None)
        self.cache.save_security(
            cache_key,
            {
                "checked_at": iso_now(),
                "found": False,
                "path": None,
                "html_url": None,
            },
        )
        return result


def repo_record(repo: dict[str, Any], security: SecurityCheckResult) -> dict[str, Any]:
    """Normalize a repository payload into the output schema."""
    license_info = repo.get("license") or {}
    owner = repo.get("owner") or {}
    return {
        "full_name": repo.get("full_name"),
        "html_url": repo.get("html_url"),
        "description": repo.get("description"),
        "stargazers_count": repo.get("stargazers_count"),
        "forks_count": repo.get("forks_count"),
        "open_issues_count": repo.get("open_issues_count"),
        "language": repo.get("language"),
        "topics": repo.get("topics") or [],
        "license": license_info.get("spdx_id") or license_info.get("name"),
        "pushed_at": repo.get("pushed_at"),
        "updated_at": repo.get("updated_at"),
        "created_at": repo.get("created_at"),
        "default_branch": repo.get("default_branch"),
        "archived": repo.get("archived"),
        "fork": repo.get("fork"),
        "security_md_path": security.path,
        "security_md_url": security.html_url,
        "owner_login": owner.get("login"),
        "owner_type": owner.get("type"),
    }


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> None:
    """Write records to JSONL."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    """Write records to CSV."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=OUTPUT_FIELDS)
        writer.writeheader()
        for row in rows:
            normalized = row.copy()
            normalized["topics"] = ",".join(row.get("topics", []))
            writer.writerow(normalized)


class IncrementalWriter:
    """Append matched repositories as they are found and persist rolling summaries."""

    def __init__(self, out_base: Path) -> None:
        self.out_base = out_base
        self.jsonl_path = out_base.with_suffix(".jsonl")
        self.csv_path = out_base.with_suffix(".csv")
        self.summary_path = out_base.with_suffix(".summary.json")
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self.csv_path.parent.mkdir(parents=True, exist_ok=True)
        self.summary_path.parent.mkdir(parents=True, exist_ok=True)
        self._ensure_csv_header()

    def _ensure_csv_header(self) -> None:
        if self.csv_path.exists() and self.csv_path.stat().st_size > 0:
            return
        with self.csv_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=OUTPUT_FIELDS)
            writer.writeheader()

    def append_record(self, row: dict[str, Any]) -> None:
        """Append one matching repository to JSONL and CSV."""
        with self.jsonl_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")

        normalized = row.copy()
        normalized["topics"] = ",".join(row.get("topics", []))
        with self.csv_path.open("a", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=OUTPUT_FIELDS)
            writer.writerow(normalized)

    def write_summary(self, summary: dict[str, Any]) -> None:
        """Persist the latest summary JSON."""
        self.summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    def reset_outputs(self) -> None:
        """Start a fresh output set for a new scan."""
        for path in (self.jsonl_path, self.csv_path, self.summary_path):
            if path.exists():
                path.unlink()
        self.jsonl_path.touch()
        self._ensure_csv_header()


def build_summary(
    *,
    candidates: dict[str, dict[str, Any]],
    matched: list[dict[str, Any]],
    processed_candidates: int,
    api_requests: int,
    rate_limit: dict[str, Any],
) -> dict[str, Any]:
    """Build summary metrics for the scan."""
    languages = Counter(row["language"] or "Unknown" for row in matched)
    owners = Counter(row["owner_login"] or "Unknown" for row in matched)
    return {
        "generated_at": iso_now(),
        "total_candidate_repositories_scanned": processed_candidates,
        "total_candidate_repositories_discovered": len(candidates),
        "total_repositories_with_security_md": len(matched),
        "total_skipped_without_security_md": processed_candidates - len(matched),
        "scan_complete": processed_candidates >= len(candidates),
        "total_api_requests_made": api_requests,
        "rate_limit_status": rate_limit,
        "top_languages": languages.most_common(10),
        "top_owners_orgs_by_count": owners.most_common(10),
        "matched_repository_links": [
            {
                "full_name": row["full_name"],
                "repo_url": row["html_url"],
                "security_md_url": row["security_md_url"],
            }
            for row in matched
        ],
    }


def print_summary(summary: dict[str, Any]) -> None:
    """Emit a human-readable summary."""
    print()
    print("Scan summary")
    print(f"  Candidates scanned: {summary['total_candidate_repositories_scanned']}")
    print(f"  Candidates found:   {summary['total_candidate_repositories_discovered']}")
    print(f"  With SECURITY.md:   {summary['total_repositories_with_security_md']}")
    print(f"  Without SECURITY.md:{summary['total_skipped_without_security_md']}")
    print(f"  Scan complete:      {summary['scan_complete']}")
    print(f"  API requests made:  {summary['total_api_requests_made']}")
    print(f"  Rate limit:         {summary['rate_limit_status']}")
    print("  Top languages:")
    for language, count in summary["top_languages"]:
        print(f"    - {language}: {count}")
    print("  Top owners/orgs:")
    for owner, count in summary["top_owners_orgs_by_count"]:
        print(f"    - {owner}: {count}")
    print("  Matched repositories:")
    for match in summary["matched_repository_links"][:10]:
        print(f"    - {match['full_name']}: {match['repo_url']}")


def run_scan(args: argparse.Namespace) -> int:
    """Run the `scan` command."""
    token = os.getenv("GITHUB_TOKEN")
    if not token:
        log("GITHUB_TOKEN is not set; running unauthenticated with lower rate limits")

    client = GitHubClient(token=token, delay_seconds=args.delay_seconds)
    cache = CacheStore(Path(".cache/github-security-md-scan"))
    scanner = GitHubSecurityScanner(
        client,
        cache,
        min_stars=args.min_stars,
        days=args.days,
        languages=args.language,
        max_repos=args.max_repos,
        include_forks=args.include_forks,
        include_archived=args.include_archived,
        resume=args.resume,
        force_refresh=args.force_refresh,
        sort=args.sort,
    )
    writer = IncrementalWriter(Path(args.out))
    writer.reset_outputs()

    log(
        "Starting scan with query base: "
        f"pushed>={scanner.pushed_since}, min_stars>{args.min_stars}, "
        f"languages={args.language or ['all']}, "
        f"max_repos={args.max_repos or 'all'}, "
        f"include_forks={args.include_forks}, include_archived={args.include_archived}"
    )
    candidates = scanner.discover_candidates()
    log(f"Discovered {len(candidates)} unique candidate repositories")

    matched_rows: list[dict[str, Any]] = []
    processed_successfully = 0
    processed = 0
    total = len(candidates)
    initial_summary = build_summary(
        candidates=candidates,
        matched=matched_rows,
        processed_candidates=processed_successfully,
        api_requests=client.total_requests,
        rate_limit=client.last_rate_limit,
    )
    writer.write_summary(initial_summary)
    for full_name in sorted(candidates):
        repo = candidates[full_name]
        processed += 1
        log(f"[{processed}/{total}] Checking SECURITY.md in {full_name}")
        try:
            security = scanner.check_security_md(repo)
        except Exception as exc:  # noqa: BLE001
            log(f"Skipping {full_name} due to error: {exc}")
            continue
        processed_successfully += 1
        if not security.found:
            summary = build_summary(
                candidates=candidates,
                matched=matched_rows,
                processed_candidates=processed_successfully,
                api_requests=client.total_requests,
                rate_limit=client.last_rate_limit,
            )
            writer.write_summary(summary)
            continue
        row = repo_record(repo, security)
        matched_rows.append(row)
        writer.append_record(row)
        summary = build_summary(
            candidates=candidates,
            matched=matched_rows,
            processed_candidates=processed_successfully,
            api_requests=client.total_requests,
            rate_limit=client.last_rate_limit,
        )
        writer.write_summary(summary)
        log(
            f"Recorded match for {full_name} | repo={row['html_url']} | "
            f"security={row['security_md_url']} | out={writer.jsonl_path}"
        )

    summary = build_summary(
        candidates=candidates,
        matched=matched_rows,
        processed_candidates=processed_successfully,
        api_requests=client.total_requests,
        rate_limit=client.last_rate_limit,
    )
    writer.write_summary(summary)
    print_summary(summary)
    log(f"Wrote {writer.jsonl_path}")
    log(f"Wrote {writer.csv_path}")
    log(f"Wrote {writer.summary_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI parser."""
    parser = argparse.ArgumentParser(
        description="Scan GitHub repositories for repo-local SECURITY.md files."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Run the repository scan")
    scan_parser.add_argument("--min-stars", type=int, default=500, help="Minimum star floor")
    scan_parser.add_argument("--days", type=int, default=30, help="Recent push window in days")
    scan_parser.add_argument(
        "--language",
        action="append",
        default=[],
        help=(
            "Filter by GitHub repository language. "
            "Repeat the flag to allow multiple languages, for example "
            "--language PHP --language Python"
        ),
    )
    scan_parser.add_argument(
        "--max-repos",
        type=int,
        default=None,
        help="Maximum number of unique candidate repositories to process after deduplication",
    )
    scan_parser.add_argument(
        "--out",
        type=str,
        required=True,
        help="Output path prefix, for example results/security-md-repos",
    )
    scan_parser.add_argument(
        "--include-forks",
        type=parse_bool,
        default=False,
        help="Include forked repositories",
    )
    scan_parser.add_argument(
        "--include-archived",
        type=parse_bool,
        default=False,
        help="Include archived repositories",
    )
    scan_parser.add_argument(
        "--resume",
        action="store_true",
        help="Reuse cached search and SECURITY.md results when available",
    )
    scan_parser.add_argument(
        "--force-refresh",
        action="store_true",
        help="Ignore cached search and SECURITY.md results",
    )
    scan_parser.add_argument(
        "--sort",
        choices=("updated", "stars"),
        default="updated",
        help="GitHub search sort order",
    )
    scan_parser.add_argument(
        "--delay-seconds",
        type=float,
        default=DEFAULT_DELAY_SECONDS,
        help="Base delay between API requests",
    )
    scan_parser.set_defaults(func=run_scan)
    return parser


def main() -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
