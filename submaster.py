#!/usr/bin/env python3
"""
NM Recon – Full merged script (safe C version)

- Takes a TXT file with subdomains (without http/https)
- For each subdomain:
  - Sends multiple HTTP methods to https://<sub>
  - Performs simple Host header fuzzing (GET only)
  - Queries Wayback Machine for archived URLs
  - Splits Wayback into:
      wayback_interesting.txt
      wayback_params.txt
      wayback_noparams.txt
  - Logs everything into:
      results.txt
      results.jsonl (with response_length)
"""

import os
import sys
import json
import time
import random
from typing import Tuple, Optional, Dict, Any, List

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from rich.console import Console
from rich.progress import (
    Progress,
    BarColumn,
    SpinnerColumn,
    TextColumn,
    TaskProgressColumn,
    TimeElapsedColumn,
)

# =========================
# CONFIG
# =========================

METHODS = ["GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD", "PATCH"]

HOST_FUZZ_LIST = [
    "127.0.0.1",
    "localhost",
    "internal",
    "stage",
    "dev",
    "prod",
    # You can add more environment-specific hosts here
]

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_4) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/16.5 Safari/605.1.15",
]

WAYBACK_CDX_URL = "https://web.archive.org/cdx/search/cdx"

MAX_SUBDOMAIN_WORKERS = 4  # can bump if you want more parallelism

console = Console()
requests.packages.urllib3.disable_warnings()


# =========================
# SESSION WITH RETRIES
# =========================

def build_session() -> requests.Session:
    s = requests.Session()
    retry = Retry(
        total=4,
        backoff_factor=0.6,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["HEAD", "GET", "OPTIONS", "POST", "PUT", "DELETE", "PATCH"],
        raise_on_status=False,
    )
    adapter = HTTPAdapter(
        max_retries=retry,
        pool_connections=20,
        pool_maxsize=20,
    )
    s.mount("http://", adapter)
    s.mount("https://", adapter)
    return s


session = build_session()


# =========================
# UTILITIES
# =========================

def ensure_dir(path: str):
    os.makedirs(path, exist_ok=True)


def append_text(path: str, text: str):
    with open(path, "a", encoding="utf-8", errors="ignore") as f:
        f.write(text + "\n" + ("=" * 80) + "\n\n")


def write_jsonl(path: str, obj: Dict[str, Any]):
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")


def classify_status(code: Optional[int]) -> str:
    if code is None:
        return "error"
    if 200 <= code < 300:
        return "2xx"
    if 300 <= code < 400:
        return "3xx"
    if 400 <= code < 500:
        return "4xx"
    if 500 <= code < 600:
        return "5xx"
    return "other"


def random_ua() -> str:
    return random.choice(USER_AGENTS)


def build_base_headers(subdomain: str) -> Dict[str, str]:
    return {
        "User-Agent": random_ua(),
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
        "Connection": "keep-alive",
        "Host": subdomain,
    }


# =========================
# REQUEST WRAPPER
# =========================

def send_request(
    subdomain: str,
    method: str,
    url: str,
    extra_headers: Optional[Dict[str, str]] = None,
) -> Tuple[Optional[requests.Response], int, Optional[str]]:
    """
    Send a single HTTP request.
    Returns: (response_or_None, response_length, error_message_or_None)
    """
    headers = build_base_headers(subdomain)
    if extra_headers:
        headers.update(extra_headers)

    try:
        resp = session.request(
            method=method,
            url=url,
            headers=headers,
            timeout=10,
            verify=False,
        )
        length = len(resp.content) if resp.content is not None else 0
        return resp, length, None
    except Exception as e:
        return None, 0, str(e)


def format_req_resp_block(resp: requests.Response, length: int, note: str = "") -> str:
    req = resp.request
    req_line = f"{req.method} {req.url}"
    req_headers = "\n".join(f"{k}: {v}" for k, v in req.headers.items())
    resp_status = f"{resp.status_code}"
    resp_headers = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())

    block = []
    if note:
        block.append(f"NOTE: {note}")
    block.append("=== REQUEST ===")
    block.append(req_line)
    block.append(req_headers)
    block.append("")
    block.append("=== RESPONSE ===")
    block.append(f"Status: {resp_status}")
    block.append(f"Response length: {length}")
    block.append(resp_headers)
    block.append("")
    block.append(resp.text)

    return "\n".join(block)


def format_error_block(method: str, url: str, error: str, note: str = "") -> str:
    block = []
    if note:
        block.append(f"NOTE: {note}")
    block.append("=== REQUEST ===")
    block.append(f"{method} {url}")
    block.append("")
    block.append("=== RESPONSE ===")
    block.append(f"ERROR: {error}")
    return "\n".join(block)


# =========================
# WAYBACK
# =========================

def fetch_wayback_urls(subdomain: str) -> Tuple[List[str], Optional[str]]:
    params = {
        "url": f"{subdomain}/*",
        "output": "json",
        "fl": "original",
        "collapse": "urlkey",
    }
    headers = {
        "User-Agent": random_ua(),
        "Accept": "application/json,text/plain,*/*",
    }

    try:
        resp = session.get(
            WAYBACK_CDX_URL,
            params=params,
            headers=headers,
            timeout=12,
        )
        if resp.status_code != 200:
            return [], f"CDX HTTP {resp.status_code}"
        data = resp.json()
    except Exception as e:
        return [], str(e)

    if not data or len(data) <= 1:
        return [], None

    urls = [row[0] for row in data[1:] if row]
    urls = sorted(set(urls))
    return urls, None


def split_wayback_categories(urls: List[str]) -> Tuple[List[str], List[str], List[str]]:
    interesting = []
    params = []
    noparams = []

    interesting_tokens = [
        ".js",
        ".json",
        ".php",
        ".aspx",
        ".jsp",
        ".do",
        "/api/",
        "/auth",
        "/login",
        "/admin",
    ]

    for u in urls:
        lu = u.lower()
        if any(tok in lu for tok in interesting_tokens):
            interesting.append(u)
            continue

        if "?" in u:
            params.append(u)
        else:
            noparams.append(u)

    return interesting, params, noparams


def write_wayback_files(
    sub_dir: str,
    interesting: List[str],
    params: List[str],
    noparams: List[str],
):
    def write_if_any(path: str, lines: List[str]):
        if lines:
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines))

    write_if_any(os.path.join(sub_dir, "wayback_interesting.txt"), interesting)
    write_if_any(os.path.join(sub_dir, "wayback_params.txt"), params)
    write_if_any(os.path.join(sub_dir, "wayback_noparams.txt"), noparams)


# =========================
# PER-SUBDOMAIN PROCESSING
# =========================

def process_subdomain(subdomain: str, out_root: str):
    sub_dir = os.path.join(out_root, subdomain)
    ensure_dir(sub_dir)

    txt_path = os.path.join(sub_dir, "results.txt")
    json_path = os.path.join(sub_dir, "results.jsonl")

    console.print(f"[cyan]=== {subdomain} ===[/cyan]")

    # 1) Multi-method requests
    base_url = f"https://{subdomain}"

    for method in METHODS:
        console.print(f"  [green]{method}[/green] {base_url}")
        resp, length, err = send_request(subdomain, method, base_url)

        if resp is not None:
            status = resp.status_code
            headers_dict = dict(resp.headers)
            status_class = classify_status(status)

            meta = {
                "subdomain": subdomain,
                "type": "method",
                "method": method,
                "url": resp.url,
                "status": status,
                "status_class": status_class,
                "response_length": length,
                "headers": headers_dict,
                "error": None,
            }
            write_jsonl(json_path, meta)

            block = format_req_resp_block(resp, length, note="Primary method request")
            append_text(txt_path, block)
        else:
            meta = {
                "subdomain": subdomain,
                "type": "method",
                "method": method,
                "url": base_url,
                "status": None,
                "status_class": "error",
                "response_length": 0,
                "headers": {},
                "error": err,
            }
            write_jsonl(json_path, meta)

            block = format_error_block(method, base_url, err, note="Primary method request")
            append_text(txt_path, block)

    # 2) Host header fuzz (GET only)
    console.print("  [magenta]Host header fuzz (GET)[/magenta]")
    for host_value in HOST_FUZZ_LIST:
        extra = {"Host": host_value}
        note = f"Host fuzz: Host={host_value}"
        resp, length, err = send_request(subdomain, "GET", base_url, extra_headers=extra)

        if resp is not None:
            status = resp.status_code
            headers_dict = dict(resp.headers)
            status_class = classify_status(status)

            meta = {
                "subdomain": subdomain,
                "type": "host_fuzz",
                "method": "GET",
                "fuzz_host": host_value,
                "url": resp.url,
                "status": status,
                "status_class": status_class,
                "response_length": length,
                "headers": headers_dict,
                "error": None,
            }
            write_jsonl(json_path, meta)

            block = format_req_resp_block(resp, length, note=note)
            append_text(txt_path, block)
        else:
            meta = {
                "subdomain": subdomain,
                "type": "host_fuzz",
                "method": "GET",
                "fuzz_host": host_value,
                "url": base_url,
                "status": None,
                "status_class": "error",
                "response_length": 0,
                "headers": {},
                "error": err,
            }
            write_jsonl(json_path, meta)

            block = format_error_block("GET", base_url, err, note=note)
            append_text(txt_path, block)

    # 3) Wayback integration
    console.print("  [yellow]Wayback fetch[/yellow]")
    urls, wb_err = fetch_wayback_urls(subdomain)

    if wb_err is not None:
        console.print(f"    [red]Wayback error[/red]: {wb_err}")
        meta = {
            "subdomain": subdomain,
            "type": "wayback",
            "wayback_count": 0,
            "error": wb_err,
            "response_length": None,
        }
        write_jsonl(json_path, meta)
    else:
        interesting, params, noparams = split_wayback_categories(urls)
        write_wayback_files(sub_dir, interesting, params, noparams)

        console.print(
            f"    Wayback total: {len(urls)}, "
            f"interesting: {len(interesting)}, "
            f"params: {len(params)}, "
            f"noparams: {len(noparams)}"
        )

        meta = {
            "subdomain": subdomain,
            "type": "wayback",
            "wayback_count": len(urls),
            "interesting_count": len(interesting),
            "params_count": len(params),
            "noparams_count": len(noparams),
            "error": None,
            "response_length": None,
        }
        write_jsonl(json_path, meta)

        summary = (
            "WAYBACK SUMMARY:\n"
            f"Total: {len(urls)}\n"
            f"Interesting: {len(interesting)}\n"
            f"Params: {len(params)}\n"
            f"No params: {len(noparams)}\n"
        )
        append_text(txt_path, summary)


# =========================
# MAIN
# =========================

def main():
    if len(sys.argv) != 3:
        console.print(
            "[red]Usage:[/red] python3 nm_recon.py subdomains.txt output_dir"
        )
        sys.exit(1)

    sub_file = sys.argv[1]
    out_root = sys.argv[2]

    if not os.path.isfile(sub_file):
        console.print(f"[red]Input file not found:[/red] {sub_file}")
        sys.exit(1)

    ensure_dir(out_root)

    with open(sub_file, "r", encoding="utf-8") as f:
        subdomains = [line.strip() for line in f if line.strip()]

    if not subdomains:
        console.print("[red]No subdomains found in input file.[/red]")
        sys.exit(1)

    console.print(f"[cyan]Loaded {len(subdomains)} subdomains[/cyan]")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Recon in progress", total=len(subdomains))

        for sub in subdomains:
            progress.update(task, description=f"[cyan]{sub}[/cyan]")
            process_subdomain(sub, out_root)
            progress.advance(task)

    console.print("[green]Done. Check output directory.[/green]")


if __name__ == "__main__":
    main()
