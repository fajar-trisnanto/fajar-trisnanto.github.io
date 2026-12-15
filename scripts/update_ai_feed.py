#!/usr/bin/env python3
"""
Fetch and curate AI-security and high-priority exploited vulnerabilities into
ai_security_feed.json for Fajar's personal website.

Sources (unauthenticated public JSON endpoints):
  1. CISA Known Exploited Vulnerabilities (KEV) Catalog
  2. GitHub Security Advisories API (reviewed advisories)
  3. NIST NVD CVE API v2.0 (optional keyword lookups)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

CISA_KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)
GITHUB_ADVISORIES_URL = "https://api.github.com/advisories?type=reviewed&per_page=50"
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

AI_KEYWORDS = re.compile(
    r"\b("
    r"ai|llm|mcp|model\s+context\s+protocol|langchain|llamaindex|langgraph|"
    r"openai|anthropic|claude|gemini|deepseek|transformers|huggingface|"
    r"vllm|ollama|litellm|autogen|crewai|gradio|chromadb|torch|pytorch|"
    r"dify|n8n|open-webui|comfyui|guardrail|copilot|"
    r"ai\s+agent|coding\s+agent|autonomous\s+agent|browser\s+agent|computer[- ]use|"
    r"chrome|chromium"
    r")\b",
    re.IGNORECASE,
)

USER_AGENT = "fajar-trisnanto-sec-feed/1.0 (+https://github.com)"


def fetch_json(url: str, headers: dict[str, str] | None = None, timeout: int = 20) -> Any:
    """Fetch JSON from a public HTTPS endpoint."""
    req_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def truncate_text(text: str, limit: int = 210) -> str:
    """Normalize whitespace and trim summary cleanly at a word boundary."""
    clean = re.sub(r"\s+", " ", (text or "")).strip()
    if len(clean) <= limit:
        return clean
    clipped = clean[: limit - 3].rsplit(" ", 1)[0].rstrip(",;:")
    return f"{clipped}..."


def format_date(raw: str) -> str:
    """Convert ISO/YYYY-MM-DD timestamps into readable short dates."""
    if not raw:
        return "Recent"
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt.strftime("%b %d, %Y")
    except ValueError:
        return raw[:10]


def classify_category(text: str, fallback: str = "Security Advisory") -> str:
    """Assign a concise category label for UI grouping."""
    low = text.lower()
    if "mcp" in low or "model context protocol" in low:
        return "MCP Ecosystem"
    if "guardrail" in low or "prompt" in low or "llm" in low or "agent" in low:
        return "AI Systems"
    if "chrome" in low or "chromium" in low or "browser" in low:
        return "Browser Sandbox"
    return fallback


def parse_cisa_kev(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract AI-related and newest active CISA KEV entries."""
    vulns = payload.get("vulnerabilities", [])
    # Sort newest dateAdded first
    sorted_vulns = sorted(vulns, key=lambda v: v.get("dateAdded", ""), reverse=True)

    ai_matches: list[dict[str, Any]] = []
    general_recent: list[dict[str, Any]] = []

    for item in sorted_vulns[:120]:
        cve_id = item.get("cveID", "").strip()
        if not cve_id:
            continue
        vendor = item.get("vendorProject", "").strip()
        product = item.get("product", "").strip()
        name = item.get("vulnerabilityName", "").strip()
        desc = item.get("shortDescription", "").strip()
        blob = f"{vendor} {product} {name} {desc}"

        entry = {
            "id": cve_id,
            "component": f"{vendor} {product}".strip() or name,
            "category": classify_category(blob, "CISA KEV"),
            "status": "KEV ACTIVE",
            "trend": "▲ EXPLOITED",
            "severity": "critical",
            "date": format_date(item.get("dateAdded", "")),
            "sort_date": item.get("dateAdded", ""),
            "priority": 100 if AI_KEYWORDS.search(blob) else 60,
            "summary": truncate_text(desc or name),
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        }

        if entry["priority"] == 100:
            ai_matches.append(entry)
        elif len(general_recent) < 3:
            general_recent.append(entry)

    return ai_matches[:4] + general_recent


def parse_github_advisories(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Extract high/critical reviewed advisories touching AI/MCP/agent stacks."""
    results: list[dict[str, Any]] = []
    if not isinstance(items, list):
        return results

    for adv in items:
        sev = (adv.get("severity") or "").lower()
        if sev not in ("critical", "high"):
            continue

        cve_id = adv.get("cve_id") or adv.get("ghsa_id") or ""
        if not cve_id:
            continue

        summary = adv.get("summary") or ""
        desc = adv.get("description") or ""
        vulns = adv.get("vulnerabilities") or []
        pkg_names = [
            (v.get("package") or {}).get("name", "")
            for v in vulns
            if isinstance(v, dict)
        ]
        component = ", ".join(p for p in pkg_names if p)[:60] or summary[:60]
        blob = f"{component} {summary} {desc}"
        if not AI_KEYWORDS.search(blob):
            continue

        results.append(
            {
                "id": cve_id,
                "component": component,
                "category": classify_category(blob, "AI Package"),
                "status": sev.upper(),
                "trend": "▲ AI STACK",
                "severity": "critical" if sev == "critical" else "high",
                "date": format_date(adv.get("published_at", "")),
                "sort_date": (adv.get("published_at") or "")[:10],
                "priority": 90 if sev == "critical" else 80,
                "summary": truncate_text(summary or desc),
                "url": adv.get("html_url") or f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            }
        )

    return results


def parse_nvd_cves(payload: dict[str, Any], tag: str = "NVD AI") -> list[dict[str, Any]]:
    """Extract high/critical CVEs from an NVD v2.0 response."""
    results: list[dict[str, Any]] = []
    for wrapper in payload.get("vulnerabilities", []):
        cve = wrapper.get("cve") or {}
        cve_id = cve.get("id", "").strip()
        if not cve_id:
            continue

        descs = cve.get("descriptions") or []
        en_desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")

        metrics = cve.get("metrics") or {}
        base_sev = ""
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
            arr = metrics.get(key) or []
            if arr:
                base_sev = (arr[0].get("cvssData") or {}).get("baseSeverity", "").upper()
                break

        if base_sev not in ("CRITICAL", "HIGH"):
            continue

        published = (cve.get("published") or "")[:10]
        results.append(
            {
                "id": cve_id,
                "component": f"{tag} Advisory ({cve_id})",
                "category": classify_category(en_desc, "NVD AI"),
                "status": base_sev,
                "trend": "▲ CVE",
                "severity": "critical" if base_sev == "CRITICAL" else "high",
                "date": format_date(published),
                "sort_date": published,
                "priority": 85 if base_sev == "CRITICAL" else 75,
                "summary": truncate_text(en_desc),
                "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            }
        )
    return results


def merge_and_rank(candidates: list[dict[str, Any]], max_items: int = 6) -> list[dict[str, Any]]:
    """Deduplicate by CVE/GHSA ID and return the highest-signal entries."""
    deduped: dict[str, dict[str, Any]] = {}
    for item in candidates:
        key = item["id"].upper()
        existing = deduped.get(key)
        if not existing or item.get("priority", 0) > existing.get("priority", 0):
            deduped[key] = item

    ranked = sorted(
        deduped.values(),
        key=lambda x: (x.get("priority", 0), x.get("sort_date", "")),
        reverse=True,
    )[:max_items]

    # Strip internal sorting keys before writing public JSON
    return [
        {
            "id": x["id"],
            "component": x["component"],
            "category": x["category"],
            "status": x["status"],
            "trend": x["trend"],
            "severity": x["severity"],
            "date": x["date"],
            "summary": x["summary"],
            "url": x["url"],
        }
        for x in ranked
    ]


def collect_live_items() -> tuple[list[dict[str, Any]], list[str]]:
    """Query CISA KEV, GitHub Advisories, and NVD API cleanly."""
    collected: list[dict[str, Any]] = []
    sources_ok: list[str] = []

    # 1. CISA KEV
    for kev_url in CISA_KEV_URLS:
        try:
            kev_data = fetch_json(kev_url)
            collected.extend(parse_cisa_kev(kev_data))
            sources_ok.append("CISA KEV JSON")
            break
        except Exception as exc:
            print(f"[warn] CISA KEV fetch failed ({kev_url}): {exc}", file=sys.stderr)

    # 2. GitHub Security Advisories
    try:
        gh_headers = {}
        token = os.getenv("GITHUB_TOKEN", "").strip()
        if token:
            gh_headers["Authorization"] = f"Bearer {token}"
        gh_data = fetch_json(GITHUB_ADVISORIES_URL, headers=gh_headers)
        collected.extend(parse_github_advisories(gh_data))
        sources_ok.append("GitHub Advisory Database")
    except Exception as exc:
        print(f"[warn] GitHub Advisories fetch failed: {exc}", file=sys.stderr)

    # 3. NIST NVD (last 45 days for MCP / AI agent keywords)
    try:
        end_dt = datetime.now(timezone.utc)
        start_dt = end_dt - timedelta(days=45)
        nvd_headers = {}
        api_key = os.getenv("NVD_API_KEY", "").strip()
        if api_key:
            nvd_headers["apiKey"] = api_key

        for kw, label in (("Model Context Protocol", "MCP"), ("AI Guardrails", "AI Guardrails")):
            params = urllib.parse.urlencode(
                {
                    "keywordSearch": kw,
                    "pubStartDate": start_dt.strftime("%Y-%m-%dT00:00:00.000"),
                    "pubEndDate": end_dt.strftime("%Y-%m-%dT23:59:59.000"),
                    "resultsPerPage": "10",
                }
            )
            nvd_data = fetch_json(f"{NVD_CVE_URL}?{params}", headers=nvd_headers)
            collected.extend(parse_nvd_cves(nvd_data, tag=label))
        sources_ok.append("NVD CVE API v2.0")
    except Exception as exc:
        print(f"[warn] NVD API fetch failed: {exc}", file=sys.stderr)

    return collected, sources_ok


def run_self_test() -> int:
    """Verify parsing, deduplication, and ranking offline using fixture payloads."""
    sample_kev = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-144435",
                "vendorProject": "F5",
                "product": "AI Guardrails and Red Team",
                "vulnerabilityName": "F5 AI Guardrails SSRF",
                "dateAdded": "2026-12-09",
                "shortDescription": "Server-Side Request Forgery impacting AI guardrail tooling.",
            },
            {
                "cveID": "CVE-2026-142748",
                "vendorProject": "Microsoft",
                "product": ".NET Framework / IIS",
                "vulnerabilityName": "NemesIIS Code Injection",
                "dateAdded": "2026-12-09",
                "shortDescription": "Code injection vulnerability affecting .NET Framework on IIS.",
            },
        ]
    }
    sample_gh = [
        {
            "cve_id": "CVE-2026-151186",
            "severity": "high",
            "summary": "Authorization flaw in mcp-memory-service",
            "published_at": "2026-12-12T10:00:00Z",
            "html_url": "https://github.com/advisories/GHSA-demo-0001",
            "vulnerabilities": [{"package": {"name": "mcp-memory-service"}}],
        },
        {
            "cve_id": "CVE-2026-999999",
            "severity": "low",
            "summary": "Ignored low severity mcp note",
            "published_at": "2026-12-12T10:00:00Z",
            "vulnerabilities": [{"package": {"name": "mcp-memory-service"}}],
        },
    ]

    merged = merge_and_rank(parse_cisa_kev(sample_kev) + parse_github_advisories(sample_gh), max_items=6)
    ids = [item["id"] for item in merged]
    assert "CVE-2026-144435" in ids, "AI Guardrails KEV item missing"
    assert "CVE-2026-151186" in ids, "MCP advisory missing"
    assert "CVE-2026-999999" not in ids, "Low severity item should be filtered"
    assert merged[0]["id"] == "CVE-2026-144435", "AI KEV entry should rank highest"
    print(f"[ok] Self-test passed ({len(merged)} items ranked: {', '.join(ids)})")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Update ai_security_feed.json from public threat feeds.")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "ai_security_feed.json",
        help="Path to output JSON file.",
    )
    parser.add_argument("--max-items", type=int, default=6, help="Maximum items to keep.")
    parser.add_argument("--dry-run", action="store_true", help="Print JSON instead of writing.")
    parser.add_argument("--self-test", action="store_true", help="Run offline parser & ranking checks.")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    raw_items, sources_ok = collect_live_items()
    if not raw_items:
        print("[error] All remote feed queries failed; keeping existing JSON unchanged.", file=sys.stderr)
        return 1

    ranked = merge_and_rank(raw_items, max_items=args.max_items)
    output_doc = {
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "feed_mode": "automated_github_actions",
        "active_sources": sources_ok,
        "ticker_items": ranked,
    }

    encoded = json.dumps(output_doc, indent=2, ensure_ascii=False) + "\n"
    if args.dry_run:
        print(encoded)
        return 0

    args.output.write_text(encoded, encoding="utf-8")
    print(f"[ok] Wrote {len(ranked)} items to {args.output} from {', '.join(sources_ok)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
