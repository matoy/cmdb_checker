#!/usr/bin/env python3
"""Unified ServiceNow client (OAuth 2.0 PKCE + Table/Stats API + shared collector)."""

from __future__ import annotations

import base64
import collections
import concurrent.futures
import datetime
import gzip
import hashlib
import html
import http.server
import json
import secrets
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any, Callable


DEFAULT_REDIRECT_URI = "http://localhost:8400/callback"
DEFAULT_TOKEN_CACHE = Path(".snow_token.json")

# Superset of fields required by all 3 engines (Relations, Duplicates, Unused CIs)
CMDB_CI_FIELDS = [
    "sys_id",
    "name",
    "sys_class_name",
    "category",
    "manufacturer",
    "location",
    "operational_status",
    "install_status",
    "short_description",
    "support_group",
    "owned_by",
    "managed_by_group",
    "assigned_to",
    "sys_updated_by",
    "sys_updated_on",
    "sys_created_by",
    "sys_created_on",
    "u_bastion_status",
]

REL_FIELDS_DOTWALK = [
    "sys_id",
    "parent",
    "child",
    "type",
    "parent.sys_class_name",
    "child.sys_class_name",
    "parent.name",
    "child.name",
    "parent.operational_status",
    "child.operational_status",
]
REL_FIELDS_BASIC = ["sys_id", "parent", "child", "type"]

DUPLICATE_FALLBACK_CLASSES = [
    "cmdb_ci_business_app",
    "cmdb_ci_service",
    "cmdb_ci_appl",
    "cmdb_ci",
]


class ProgressLogger:
    """Thread-safe logger displaying real-time progress and elapsed time."""

    def __init__(self, quiet: bool = False) -> None:
        self.quiet = quiet
        self.start_time = time.monotonic()
        self._lock = threading.Lock()
        self._listeners: list[Callable[[str], None]] = []

    def add_listener(self, callback: Callable[[str], None]) -> None:
        """Register a callback receiving every logged message (even in quiet mode)."""
        with self._lock:
            self._listeners.append(callback)

    def remove_listener(self, callback: Callable[[str], None]) -> None:
        with self._lock:
            if callback in self._listeners:
                self._listeners.remove(callback)

    def elapsed_str(self) -> str:
        secs = int(time.monotonic() - self.start_time)
        mins, rem = divmod(secs, 60)
        return f"{mins:02d}:{rem:02d}"

    def log(self, message: str) -> None:
        with self._lock:
            listeners = list(self._listeners)
            if not self.quiet:
                print(f"[{self.elapsed_str()}] {message}", file=sys.stdout, flush=True)
        for cb in listeners:
            try:
                cb(message)
            except Exception:
                pass


def normalize_fqdn(fqdn: str) -> str:
    """Normalize the ServiceNow FQDN by removing the URL scheme and trailing slashes."""
    raw = (fqdn or "").strip()
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        host = parsed.netloc or parsed.path
    else:
        host = raw
    host = host.strip().strip("/")
    if not host or any(ch.isspace() for ch in host):
        raise ValueError(f"Invalid ServiceNow FQDN: {fqdn!r}")
    return host


def build_opener(ca_bundle: str | None = None) -> urllib.request.OpenerDirector:
    """Build an HTTP/HTTPS opener handling system proxy settings and an optional CA bundle."""
    ctx = ssl.create_default_context(cafile=ca_bundle) if ca_bundle else ssl.create_default_context()
    return urllib.request.build_opener(
        urllib.request.ProxyHandler(),
        urllib.request.HTTPSHandler(context=ctx),
    )


def generate_pkce_pair() -> tuple[str, str]:
    """Generate the PKCE pair (code_verifier, code_challenge S256)."""
    code_verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return code_verifier, code_challenge


class _ReusableHTTPServer(http.server.HTTPServer):
    allow_reuse_address = True


def wait_for_oauth_callback(
    redirect_uri: str,
    expected_state: str,
    timeout: int = 180,
    open_browser_url: str | None = None,
) -> str:
    """Start a temporary local HTTP server and wait for the OAuth2 callback."""
    parsed = urllib.parse.urlparse(redirect_uri)
    host = parsed.hostname or "localhost"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    expected_path = parsed.path or "/callback"

    result: dict[str, str | None] = {"code": None, "error": None}

    class CallbackHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            req_url = urllib.parse.urlparse(self.path)
            if req_url.path != expected_path:
                self.send_response(404)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"Not found")
                return

            params = urllib.parse.parse_qs(req_url.query, keep_blank_values=True)
            err = params.get("error", [None])[0]
            err_desc = params.get("error_description", [""])[0]
            state = params.get("state", [None])[0]
            code = params.get("code", [None])[0]

            if err:
                result["error"] = f"ServiceNow OAuth2 error: {err} ({err_desc})"
                self._send_html(400, "Authentication Failed", result["error"])
                return
            if state != expected_state:
                result["error"] = "Invalid OAuth2 state: possible CSRF interception."
                self._send_html(400, "Security Error", result["error"])
                return
            if not code:
                result["error"] = "Missing 'code' parameter in OAuth2 callback."
                self._send_html(400, "Missing Parameter", result["error"])
                return

            result["code"] = code
            self._send_html(
                200,
                "ServiceNow Authentication Successful",
                "You can close this tab and return to your terminal.",
            )

        def _send_html(self, status: int, title: str, message: str) -> None:
            body = (
                "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
                f"<title>{html.escape(title)}</title>"
                "<style>body{font-family:system-ui,sans-serif;max-width:520px;margin:4rem auto;padding:1.5rem;"
                "border:1px solid #d0d7de;border-radius:10px;line-height:1.5}</style></head>"
                f"<body><h1>{html.escape(title)}</h1><p>{html.escape(message)}</p></body></html>"
            ).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = _ReusableHTTPServer((host, port), CallbackHandler)
    server.timeout = 0.5
    try:
        if open_browser_url:
            print("Opening browser for ServiceNow OAuth2 authentication...", flush=True)
            print(f"If the browser does not open, copy this URL:\n  {open_browser_url}", flush=True)
            try:
                webbrowser.open(open_browser_url)
            except Exception:
                pass

        deadline = time.monotonic() + timeout
        while result["code"] is None and result["error"] is None:
            if time.monotonic() > deadline:
                raise TimeoutError(
                    f"Timed out ({timeout}s) waiting for OAuth2 callback on {redirect_uri}"
                )
            server.handle_request()

        if result["error"]:
            raise RuntimeError(result["error"])
        if not result["code"]:
            raise RuntimeError("No OAuth2 code received.")
        return result["code"]
    finally:
        server.server_close()


class ServiceNowAPIError(RuntimeError):
    """HTTP error returned by the ServiceNow REST API."""

    def __init__(self, status_code: int, path: str, body: str) -> None:
        self.status_code = status_code
        self.path = path
        self.body = body
        super().__init__(f"ServiceNow API error ({status_code}) on {path}: {body}")


class ServiceNowOAuthClient:
    """Thread-safe ServiceNow HTTP client with OAuth2 PKCE and gzip decompression."""

    def __init__(
        self,
        fqdn: str,
        client_id: str,
        client_secret: str | None = None,
        redirect_uri: str = DEFAULT_REDIRECT_URI,
        oauth_scope: str | None = None,
        token_cache_path: Path = DEFAULT_TOKEN_CACHE,
        use_token_cache: bool = True,
        ca_bundle: str | None = None,
        base_url_override: str | None = None,
        callback_timeout: int = 180,
    ) -> None:
        self.fqdn = normalize_fqdn(fqdn)
        self.client_id = (client_id or "").strip()
        if not self.client_id:
            raise ValueError("ServiceNow client_id is required.")
        self.client_secret = (client_secret or "").strip() or None
        self.redirect_uri = (redirect_uri or DEFAULT_REDIRECT_URI).strip()
        self.oauth_scope = (oauth_scope or "").strip() or None
        self.token_cache_path = Path(token_cache_path)
        self.use_token_cache = use_token_cache
        self.ca_bundle = ca_bundle
        self.base_url = (base_url_override or f"https://{self.fqdn}").rstrip("/")
        self.callback_timeout = callback_timeout
        self.opener = build_opener(ca_bundle=ca_bundle)
        self._token_entry: dict[str, Any] | None = None
        self._token_lock = threading.Lock()

    @property
    def _cache_key(self) -> str:
        return f"{self.fqdn}|{self.client_id}"

    def _load_cached_token(self) -> dict[str, Any] | None:
        if not self.use_token_cache or not self.token_cache_path.exists():
            return None
        try:
            data = json.loads(self.token_cache_path.read_text(encoding="utf-8"))
            entry = data.get(self._cache_key)
            return entry if isinstance(entry, dict) else None
        except Exception:
            return None

    def _save_cached_token(self, entry: dict[str, Any]) -> None:
        self._token_entry = entry
        if not self.use_token_cache:
            return
        all_data: dict[str, Any] = {}
        if self.token_cache_path.exists():
            try:
                loaded = json.loads(self.token_cache_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    all_data = loaded
            except Exception:
                all_data = {}
        all_data[self._cache_key] = entry
        self.token_cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.token_cache_path.write_text(
            json.dumps(all_data, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def _post_token(self, form_data: dict[str, str]) -> dict[str, Any]:
        payload = dict(form_data)
        payload["client_id"] = self.client_id
        if self.client_secret:
            payload["client_secret"] = self.client_secret
        encoded = urllib.parse.urlencode(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/oauth_token.do",
            data=encoded,
            method="POST",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
        )
        try:
            with self.opener.open(req, timeout=60) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            exc.close()
            raise RuntimeError(f"OAuth2 token exchange failed ({exc.code}): {err_body}") from exc

        access_token = raw.get("access_token")
        if not access_token:
            raise RuntimeError("/oauth_token.do response missing access_token.")
        expires_in = int(raw.get("expires_in") or 1800)
        entry = {
            "access_token": access_token,
            "refresh_token": raw.get("refresh_token") or form_data.get("refresh_token") or "",
            "token_type": raw.get("token_type") or "Bearer",
            "expires_at": time.time() + expires_in,
        }
        self._save_cached_token(entry)
        return entry

    def _authenticate_interactive_pkce(self) -> dict[str, Any]:
        verifier, challenge = generate_pkce_pair()
        state = secrets.token_urlsafe(32)
        params: dict[str, str] = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if self.oauth_scope:
            params["scope"] = self.oauth_scope
        auth_url = f"{self.base_url}/oauth_auth.do?{urllib.parse.urlencode(params)}"
        code = wait_for_oauth_callback(
            redirect_uri=self.redirect_uri,
            expected_state=state,
            timeout=self.callback_timeout,
            open_browser_url=auth_url,
        )
        return self._post_token(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.redirect_uri,
                "code_verifier": verifier,
            }
        )

    def get_access_token(self, force_refresh: bool = False, failed_token: str | None = None) -> str:
        """Return a valid access_token (thread-safe: cache -> refresh_token -> PKCE)."""
        with self._token_lock:
            entry = self._token_entry or self._load_cached_token()
            if entry and entry.get("access_token"):
                still_valid = float(entry.get("expires_at", 0)) > time.time() + 60
                if still_valid and (not force_refresh or (failed_token and entry["access_token"] != failed_token)):
                    self._token_entry = entry
                    return str(entry["access_token"])

            if entry and entry.get("refresh_token"):
                try:
                    refreshed = self._post_token(
                        {
                            "grant_type": "refresh_token",
                            "refresh_token": str(entry["refresh_token"]),
                        }
                    )
                    return str(refreshed["access_token"])
                except Exception as exc:
                    print(
                        f"[INFO] OAuth2 token refresh failed ({exc}), re-authentication required.",
                        flush=True,
                    )

            fresh = self._authenticate_interactive_pkce()
            return str(fresh["access_token"])

    def request_json(
        self,
        method: str,
        path: str,
        query_params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], dict[str, str]]:
        """Execute an authenticated JSON API call (gzip, JSON body, single retry on HTTP 401)."""
        url = f"{self.base_url}{path}"
        if query_params:
            url = f"{url}?{urllib.parse.urlencode(query_params)}"

        encoded_body: bytes | None = None
        if body is not None:
            encoded_body = json.dumps(body, ensure_ascii=False).encode("utf-8")

        last_token: str | None = None
        for attempt in range(2):
            token = self.get_access_token(force_refresh=(attempt == 1), failed_token=last_token)
            last_token = token
            req_headers = {
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
                "Accept-Encoding": "gzip",
            }
            if encoded_body is not None:
                req_headers["Content-Type"] = "application/json; charset=utf-8"

            req = urllib.request.Request(
                url,
                data=encoded_body,
                method=method.upper(),
                headers=req_headers,
            )
            try:
                with self.opener.open(req, timeout=90) as resp:
                    headers = {k.lower(): v for k, v in resp.headers.items()}
                    raw_bytes = resp.read()
                    if not raw_bytes:
                        return {}, headers
                    if headers.get("content-encoding", "").lower() == "gzip" or raw_bytes[:2] == b"\x1f\x8b":
                        raw_bytes = gzip.decompress(raw_bytes)
                    decoded = raw_bytes.decode("utf-8").strip()
                    if not decoded:
                        return {}, headers
                    parsed_body = json.loads(decoded)
                    return (parsed_body if isinstance(parsed_body, dict) else {"result": parsed_body}), headers
            except urllib.error.HTTPError as exc:
                code = exc.code
                if code == 401 and attempt == 0:
                    exc.close()
                    continue
                err_bytes = exc.read()
                if (exc.headers.get("Content-Encoding") or "").lower() == "gzip" or err_bytes[:2] == b"\x1f\x8b":
                    try:
                        err_bytes = gzip.decompress(err_bytes)
                    except Exception:
                        pass
                err_body = err_bytes.decode("utf-8", errors="replace")
                exc.close()
                raise ServiceNowAPIError(code, path, err_body) from exc

        raise RuntimeError(f"ServiceNow authentication failed on {path}")


def _extract_field(record: dict[str, Any], field: str) -> tuple[str, str]:
    """Extract (display_value, raw_value) regardless of ServiceNow field format."""
    val = record.get(field)
    if isinstance(val, dict):
        dv = val.get("display_value")
        rv = val.get("value")
        dv_str = "" if dv is None else str(dv)
        rv_str = "" if rv is None else str(rv)
        return (dv_str if dv_str != "" else rv_str), rv_str
    if val is None:
        return "", ""
    s = str(val)
    return s, s


def _normalize_spaces(text: str) -> str:
    return " ".join(text.replace("\xa0", " ").strip().split())


def is_retired_status(op_raw: str, op_label: str, retired_raw: str = "6") -> bool:
    """Determine if a CI is Retired strictly via operational_status == 6."""
    raw = (op_raw or "").strip()
    if raw:
        return raw == retired_raw
    return (op_label or "").strip().lower() == "retired"


def build_snow_ci_url(fqdn: str, raw_class_name: str, sys_id: str) -> str:
    """Build the direct ServiceNow URL for a CI record."""
    if not sys_id or not fqdn:
        return ""
    cls_name = raw_class_name or "cmdb_ci"
    uri_target = urllib.parse.quote(f"{cls_name}.do?sys_id={sys_id}", safe="?.=&")
    return f"https://{fqdn}/nav_to.do?uri={uri_target}"


def build_snow_rel_url(fqdn: str, rel_sys_id: str) -> str:
    """Build the direct ServiceNow URL for a cmdb_rel_ci relationship record."""
    if not rel_sys_id or not fqdn:
        return ""
    uri_target = urllib.parse.quote(f"cmdb_rel_ci.do?sys_id={rel_sys_id}", safe="?.=&")
    return f"https://{fqdn}/nav_to.do?uri={uri_target}"


def _strip_orderby(query: str) -> str:
    parts = [p for p in query.split("^") if p and not p.startswith("ORDERBY")]
    return "^".join(parts)


def _paginate_table(
    client: ServiceNowOAuthClient,
    table: str,
    query: str,
    fields: list[str],
    page_size: int = 1000,
    max_pages: int | None = None,
    display_value: str = "all",
    use_keyset: bool = True,
    label: str = "",
    logger: ProgressLogger | None = None,
    expected_total: int | None = None,
) -> tuple[list[dict[str, Any]], int | None]:
    """Paginate a ServiceNow table (O(N) sys_id> keyset when possible, with real-time logs)."""
    all_records: list[dict[str, Any]] = []
    total_count: int | None = expected_total
    pages = 0
    t0 = time.monotonic()

    can_keyset = use_keyset and ("^OR" not in query) and (max_pages is None or max_pages > 1)
    fields_to_send = list(fields)
    if can_keyset and "sys_id" not in fields_to_send:
        fields_to_send.insert(0, "sys_id")

    base_query = _strip_orderby(query) if can_keyset else query
    last_sys_id = ""
    offset = 0

    while True:
        pages += 1
        if can_keyset:
            if last_sys_id:
                page_query = (
                    f"{base_query}^sys_id>{last_sys_id}^ORDERBYsys_id"
                    if base_query
                    else f"sys_id>{last_sys_id}^ORDERBYsys_id"
                )
            else:
                page_query = f"{base_query}^ORDERBYsys_id" if base_query else "ORDERBYsys_id"
        else:
            page_query = query

        params: dict[str, str] = {
            "sysparm_query": page_query,
            "sysparm_fields": ",".join(fields_to_send),
            "sysparm_display_value": display_value,
            "sysparm_exclude_reference_link": "true",
            "sysparm_limit": str(page_size),
        }
        if not can_keyset:
            params["sysparm_offset"] = str(offset)
        if pages > 1 or expected_total is not None or max_pages == 1:
            params["sysparm_no_count"] = "true"

        data, headers = client.request_json("GET", f"/api/now/table/{table}", params)
        batch = data.get("result") or []
        if total_count is None and headers.get("x-total-count", "").isdigit():
            total_count = int(headers["x-total-count"])

        all_records.extend(batch)

        if logger and label:
            elapsed = max(0.01, time.monotonic() - t0)
            rate = len(all_records) / elapsed
            if total_count and total_count > 0:
                pct = min(100.0, len(all_records) * 100.0 / total_count)
                rem = max(0, total_count - len(all_records))
                eta = int(rem / rate) if rate > 0 else 0
                logger.log(
                    f"  [{label}] page {pages} — {len(all_records)}/{total_count} ({pct:.1f}%) | "
                    f"{elapsed:.1f}s | {rate:.0f} rec/s | ETA ~{eta}s"
                )
            else:
                logger.log(
                    f"  [{label}] page {pages} — {len(all_records)} rec | {elapsed:.1f}s | {rate:.0f} rec/s"
                )

        if len(batch) < page_size:
            break
        if max_pages is not None and pages >= max_pages:
            break

        if can_keyset:
            _, next_id = _extract_field(batch[-1], "sys_id")
            if not next_id or next_id == last_sys_id:
                can_keyset = False
                offset = len(all_records)
            else:
                last_sys_id = next_id
        else:
            offset += page_size

    return all_records, total_count


def query_aggregate_stats(
    client: ServiceNowOAuthClient,
    table: str,
    query: str,
    group_by: str,
    max_field: str | None = None,
) -> list[dict[str, Any]]:
    """Query /api/now/stats/<table> (Aggregate API) with fallback if sysparm_max_fields is rejected."""
    base_params: dict[str, str] = {
        "sysparm_query": query,
        "sysparm_count": "true",
        "sysparm_group_by": group_by,
        "sysparm_display_value": "false",
    }

    candidates: list[str | None] = []
    if max_field:
        candidates.append(max_field)
        if "." in max_field:
            candidates.append(max_field.split(".")[-1])
    candidates.append(None)

    last_exc: Exception | None = None
    data: dict[str, Any] | None = None
    for mf in candidates:
        params = dict(base_params)
        if mf:
            params["sysparm_max_fields"] = mf
        try:
            data, _ = client.request_json("GET", f"/api/now/stats/{table}", params)
            break
        except Exception as exc:
            last_exc = exc
            if "(403)" in str(exc) or "(401)" in str(exc):
                raise

    if data is None:
        if last_exc is not None:
            raise last_exc
        return []

    result = data.get("result") or []
    if isinstance(result, dict):
        result = [result]

    rows: list[dict[str, Any]] = []
    for item in result:
        if not isinstance(item, dict):
            continue
        stats_block = item.get("stats") if isinstance(item.get("stats"), dict) else item
        raw_count = stats_block.get("count", 0)
        try:
            cnt = int(raw_count)
        except (TypeError, ValueError):
            cnt = 0

        group_val = ""
        gb_fields = item.get("groupby_fields")
        if isinstance(gb_fields, list):
            for gf in gb_fields:
                if isinstance(gf, dict) and gf.get("field") == group_by:
                    group_val = str(gf.get("value") or gf.get("display_value") or "").strip()
                    break
            if not group_val and gb_fields and isinstance(gb_fields[0], dict):
                group_val = str(gb_fields[0].get("value") or gb_fields[0].get("display_value") or "").strip()
        if not group_val and group_by in item:
            _, rv = _extract_field(item, group_by)
            group_val = rv.strip()

        max_upd = ""
        max_block = stats_block.get("max") if isinstance(stats_block.get("max"), dict) else {}
        for key in (max_field or "", (max_field or "").split(".")[-1], "sys_updated_on", "task.sys_updated_on"):
            if key and key in max_block and max_block[key]:
                max_upd = str(max_block[key]).strip()
                break

        if group_val and cnt > 0:
            rows.append(
                {
                    "group_value": group_val,
                    "count": cnt,
                    "max_updated_on": _normalize_spaces(max_upd),
                }
            )
    return rows


def fetch_cmdb_class_hierarchy(
    client: ServiceNowOAuthClient,
    page_size: int = 1000,
    logger: ProgressLogger | None = None,
) -> tuple[dict[str, dict[str, str]], list[str]]:
    """Fetch the CMDB class hierarchy from sys_db_object."""
    warnings: list[str] = []
    hierarchy: dict[str, dict[str, str]] = {}
    sys_id_to_name: dict[str, str] = {}

    try:
        raw_records, _ = _paginate_table(
            client=client,
            table="sys_db_object",
            query="nameSTARTSWITHcmdb_ci^ORnameSTARTSWITHu_cmdb_ci^ORname=service_offering^ORDERBYname",
            fields=["sys_id", "name", "label", "super_class"],
            page_size=page_size,
            use_keyset=False,
            label="sys_db_object",
            logger=logger,
        )
    except Exception as exc:
        warnings.append(
            f"Unable to query sys_db_object ({exc}): falling back to default hierarchy resolution."
        )
        return hierarchy, warnings

    for rec in raw_records:
        _, sid = _extract_field(rec, "sys_id")
        nm_dv, nm_rv = _extract_field(rec, "name")
        name = (nm_rv or nm_dv).strip()
        if sid and name:
            sys_id_to_name[sid] = name

    for rec in raw_records:
        nm_dv, nm_rv = _extract_field(rec, "name")
        lbl_dv, lbl_rv = _extract_field(rec, "label")
        sc_dv, sc_rv = _extract_field(rec, "super_class")
        name = (nm_rv or nm_dv).strip()
        if not name:
            continue
        label = _normalize_spaces(lbl_dv or lbl_rv or name)
        super_name = ""
        if sc_rv and sc_rv in sys_id_to_name:
            super_name = sys_id_to_name[sc_rv]
        elif sc_dv.startswith(("cmdb_ci", "u_cmdb_ci")) or sc_dv == "service_offering":
            super_name = sc_dv.strip()
        elif sc_rv.startswith(("cmdb_ci", "u_cmdb_ci")) or sc_rv == "service_offering":
            super_name = sc_rv.strip()
        hierarchy[name] = {
            "name": name,
            "label": label,
            "super_class": super_name,
        }

    return hierarchy, warnings


def build_class_ancestors(hierarchy: dict[str, dict[str, str]]) -> dict[str, list[str]]:
    """Compute the ancestor chain (self-inclusive) for each known CMDB class."""
    ancestors: dict[str, list[str]] = {}
    for cls_name in hierarchy:
        chain: list[str] = []
        seen: set[str] = set()
        cur = cls_name
        while cur and cur not in seen:
            seen.add(cur)
            chain.append(cur)
            info = hierarchy.get(cur)
            cur = info.get("super_class", "") if info else ""
        ancestors[cls_name] = chain
    return ancestors


def compute_excluded_classes(
    hierarchy: dict[str, dict[str, str]],
    config: dict[str, Any],
    extra_exclude: list[str] | None = None,
    include_end_user: bool = False,
) -> set[str]:
    """Compute the set of internal CMDB tables to exclude while never excluding cmdb_ci_server."""
    end_user_cfg = config.get("end_user_exclusion", {})
    exact_classes = {c.strip().lower() for c in end_user_cfg.get("exact_classes", []) if c.strip()}
    exclude_subtrees = {c.strip().lower() for c in end_user_cfg.get("exclude_subtrees", []) if c.strip()}
    protected_subtrees = {c.strip().lower() for c in end_user_cfg.get("protected_subtrees", []) if c.strip()}
    label_keywords = [kw.strip().lower() for kw in end_user_cfg.get("excluded_label_keywords", []) if kw.strip()]

    excluded: set[str] = set()
    ancestors_map = build_class_ancestors(hierarchy)

    if not include_end_user:
        excluded.update(exact_classes)
        excluded.update(exclude_subtrees)

        for cls_name, info in hierarchy.items():
            cls_low = cls_name.lower()
            chain = [c.lower() for c in ancestors_map.get(cls_name, [cls_name])]

            if any(prot in chain for prot in protected_subtrees):
                continue

            if cls_low in exact_classes:
                excluded.add(cls_low)
                continue

            if any(sub in chain for sub in exclude_subtrees):
                excluded.add(cls_low)
                continue

            lbl_low = (info.get("label") or "").lower()
            if lbl_low and any(kw in lbl_low for kw in label_keywords):
                excluded.add(cls_low)

    if extra_exclude:
        label_to_name = {
            (info.get("label") or "").strip().lower(): name.lower()
            for name, info in hierarchy.items()
            if info.get("label")
        }
        for item in extra_exclude:
            tok = item.strip()
            if not tok:
                continue
            low = tok.lower()
            resolved = label_to_name.get(low, low)
            excluded.add(resolved)
            for cls_name, chain in ancestors_map.items():
                if resolved in [c.lower() for c in chain]:
                    excluded.add(cls_name.lower())

    return excluded


def resolve_explicit_classes(
    hierarchy: dict[str, dict[str, str]],
    raw_classes: list[str] | None,
) -> list[str]:
    """Resolve a list of classes (--classes) accepting internal table names or ServiceNow labels."""
    if not raw_classes:
        return []
    label_to_name = {
        (info.get("label") or "").strip().lower(): name
        for name, info in hierarchy.items()
        if info.get("label")
    }
    resolved: list[str] = []
    seen: set[str] = set()
    for item in raw_classes:
        tok = item.strip()
        if not tok:
            continue
        target = label_to_name.get(tok.lower(), tok)
        if target not in seen:
            seen.add(target)
            resolved.append(target)
    return resolved


def _resolve_duplicate_class_names(
    hierarchy: dict[str, dict[str, str]],
    scope_labels: list[str],
    explicit_classes: list[str] | None = None,
) -> list[str]:
    if explicit_classes:
        return list(explicit_classes)
    if not hierarchy:
        return list(DUPLICATE_FALLBACK_CLASSES)
    label_map: dict[str, list[str]] = collections.defaultdict(list)
    for name, info in hierarchy.items():
        lbl = (info.get("label") or "").strip().lower()
        if lbl:
            label_map[lbl].append(name)
    resolved: list[str] = []
    for lbl in scope_labels:
        for nm in label_map.get(lbl.strip().lower(), []):
            if nm not in resolved:
                resolved.append(nm)
    return resolved or list(DUPLICATE_FALLBACK_CLASSES)


def _normalize_ci_record(
    rec: dict[str, Any],
    fqdn: str,
    retired_raw: str = "6",
    forced_logical_class: str = "",
    forced_logical_label: str = "",
    extra_fields: list[str] | None = None,
) -> dict[str, Any] | None:
    """Convert a ServiceNow cmdb_ci record into a unified canonical CI dict."""
    sid_dv, sid_rv = _extract_field(rec, "sys_id")
    sys_id = (sid_rv or sid_dv).strip()
    if not sys_id:
        return None

    cls_dv, cls_rv = _extract_field(rec, "sys_class_name")
    raw_class_name = (cls_rv or cls_dv or "cmdb_ci").strip()
    cls_label = _normalize_spaces(cls_dv or cls_rv or raw_class_name)

    name_dv, name_rv = _extract_field(rec, "name")
    name_raw = name_dv or name_rv
    clean_name = _normalize_spaces(name_raw)

    op_dv, op_rv = _extract_field(rec, "operational_status")
    op_raw = op_rv.strip()
    op_label = _normalize_spaces(op_dv or op_rv)
    retired = is_retired_status(op_raw, op_label, retired_raw=retired_raw)

    inst_dv, inst_rv = _extract_field(rec, "install_status")
    cat_dv, _ = _extract_field(rec, "category")
    mfg_dv, _ = _extract_field(rec, "manufacturer")
    loc_dv, _ = _extract_field(rec, "location")
    desc_dv, _ = _extract_field(rec, "short_description")
    sg_dv, sg_rv = _extract_field(rec, "support_group")
    own_dv, _ = _extract_field(rec, "owned_by")
    mg_dv, _ = _extract_field(rec, "managed_by_group")
    asg_dv, _ = _extract_field(rec, "assigned_to")
    upd_by_dv, _ = _extract_field(rec, "sys_updated_by")
    upd_on_dv, upd_on_rv = _extract_field(rec, "sys_updated_on")
    cre_by_dv, _ = _extract_field(rec, "sys_created_by")
    cre_on_dv, cre_on_rv = _extract_field(rec, "sys_created_on")
    bas_dv, _ = _extract_field(rec, "u_bastion_status")
    lb_dv, lb_rv = _extract_field(rec, "load_balancer")
    if extra_fields and "load_balancer" in extra_fields and not lb_rv and not lb_dv:
        lb_dv, lb_rv = "", ""

    return {
        "sys_id": sys_id,
        "name": clean_name or sys_id,
        "raw_name": name_raw,
        "clean_name": clean_name,
        "raw_class_name": raw_class_name,
        "sys_class_name": cls_label,
        "logical_class": forced_logical_class,
        "logical_label": forced_logical_label,
        "category": _normalize_spaces(cat_dv),
        "manufacturer": _normalize_spaces(mfg_dv),
        "location": _normalize_spaces(loc_dv),
        "operational_status": op_label,
        "operational_status_raw": op_raw,
        "operational_status_value": op_raw,
        "is_retired": retired,
        "install_status": _normalize_spaces(inst_dv or inst_rv),
        "install_status_value": inst_rv.strip(),
        "short_description": _normalize_spaces(desc_dv),
        "support_group": _normalize_spaces(sg_dv),
        "support_group_sys_id": sg_rv.strip(),
        "owned_by": _normalize_spaces(own_dv),
        "managed_by_group": _normalize_spaces(mg_dv),
        "assigned_to": _normalize_spaces(asg_dv),
        "sys_updated_by": _normalize_spaces(upd_by_dv),
        "sys_updated_on": _normalize_spaces(upd_on_rv or upd_on_dv),
        "sys_created_by": _normalize_spaces(cre_by_dv),
        "sys_created_on": _normalize_spaces(cre_on_rv or cre_on_dv),
        "u_bastion_status": _normalize_spaces(bas_dv),
        "load_balancer_sys_id": lb_rv.strip(),
        "load_balancer_name": _normalize_spaces(lb_dv or lb_rv),
        "snow_url": build_snow_ci_url(fqdn, raw_class_name, sys_id),
    }


def assign_logical_classes(
    cis_by_id: dict[str, dict[str, Any]],
    relations_model: dict[str, Any] | None,
    ancestors_map: dict[str, list[str]],
) -> None:
    """Assign logical_class / logical_label on each CI according to relations_model.json."""
    if not relations_model:
        return
    classes_cfg = relations_model.get("classes") or {}
    exact_table_map: dict[str, tuple[str, str]] = {}
    subclass_table_map: dict[str, tuple[str, str]] = {}
    for logical_class, cfg in classes_cfg.items():
        table = str(cfg.get("table") or "").strip().lower()
        label = str(cfg.get("label") or logical_class).strip()
        if not table:
            continue
        if cfg.get("include_subclasses", True):
            subclass_table_map[table] = (logical_class, label)
        else:
            exact_table_map[table] = (logical_class, label)

    ancestors_low = {k.lower(): [a.lower() for a in v] for k, v in ancestors_map.items()}

    for ci in cis_by_id.values():
        if ci.get("logical_class"):
            continue
        raw_cls = (ci.get("raw_class_name") or "").strip().lower()
        if not raw_cls:
            continue
        if raw_cls in exact_table_map:
            lc, ll = exact_table_map[raw_cls]
            ci["logical_class"] = lc
            ci["logical_label"] = ll
            continue
        if raw_cls in subclass_table_map:
            lc, ll = subclass_table_map[raw_cls]
            ci["logical_class"] = lc
            ci["logical_label"] = ll
            continue
        chain = ancestors_low.get(raw_cls, [])
        for anc in chain:
            if anc in subclass_table_map:
                lc, ll = subclass_table_map[anc]
                ci["logical_class"] = lc
                ci["logical_label"] = ll
                break


def fetch_non_retired_cis(
    client: ServiceNowOAuthClient,
    excluded_classes: set[str],
    explicit_classes: list[str] | None = None,
    extra_query: str = "",
    page_size: int = 2000,
    logger: ProgressLogger | None = None,
    retired_raw: str = "6",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Fetch non-Retired CIs (operational_status != 6) using Aggregate API pre-filtering."""
    excluded_low = {c.lower() for c in excluded_classes}
    explicit_low = {c.lower() for c in (explicit_classes or [])}

    query_parts = [f"operational_status!={retired_raw}"]
    if extra_query.strip():
        query_parts.append(extra_query.strip())

    expected_total: int | None = None
    active_excluded_classes: list[str] = []

    if explicit_classes:
        query_parts.append(f"sys_class_nameIN{','.join(explicit_classes)}")
    elif excluded_low:
        try:
            class_stats = query_aggregate_stats(
                client=client,
                table="cmdb_ci",
                query="^".join(query_parts),
                group_by="sys_class_name",
            )
            if class_stats:
                in_scope_est = 0
                excluded_est = 0
                for row in class_stats:
                    cls_name = row["group_value"].lower()
                    cnt = row["count"]
                    if cls_name in excluded_low:
                        excluded_est += cnt
                        active_excluded_classes.append(row["group_value"])
                    else:
                        in_scope_est += cnt
                expected_total = in_scope_est
                if logger:
                    logger.log(
                        f"  CMDB pre-count: ~{in_scope_est} in-scope CIs, "
                        f"~{excluded_est} End-User/excluded CIs filtered server-side ({len(active_excluded_classes)} classes)."
                    )
        except Exception as exc:
            if logger:
                logger.log(f"  [INFO] stats/cmdb_ci pre-count unavailable ({exc}), using direct pagination.")

        not_in_targets = sorted(active_excluded_classes) if active_excluded_classes else sorted(excluded_low)
        if not_in_targets:
            not_in_clause = f"sys_class_nameNOT IN{','.join(not_in_targets)}"
            if len(not_in_clause) < 3500:
                query_parts.append(not_in_clause)

    sysparm_query = "^".join(query_parts)

    all_records, total_count = _paginate_table(
        client=client,
        table="cmdb_ci",
        query=sysparm_query,
        fields=CMDB_CI_FIELDS,
        page_size=page_size,
        display_value="all",
        use_keyset=True,
        label="cmdb_ci",
        logger=logger,
        expected_total=expected_total,
    )

    rows: list[dict[str, Any]] = []
    excluded_rows_count = 0
    class_counts: dict[str, int] = collections.Counter()

    for rec in all_records:
        ci = _normalize_ci_record(rec, client.fqdn, retired_raw=retired_raw)
        if ci is None:
            continue
        raw_cls_low = ci["raw_class_name"].lower()
        lbl_low = ci["sys_class_name"].lower()
        if not explicit_low and (raw_cls_low in excluded_low or lbl_low in excluded_low):
            excluded_rows_count += 1
            continue
        class_counts[ci["sys_class_name"]] += 1
        rows.append(ci)

    meta = {
        "source": "servicenow",
        "fqdn": client.fqdn,
        "total_api_rows": total_count if total_count is not None else len(all_records),
        "excluded_client_rows": excluded_rows_count,
        "scoped_rows": len(rows),
        "explicit_classes": explicit_classes or [],
        "excluded_classes_count": len(excluded_classes),
        "sysparm_query": sysparm_query,
        "class_counts": dict(class_counts),
    }
    return rows, meta


def _fetch_model_tables_cis(
    client: ServiceNowOAuthClient,
    relations_model: dict[str, Any],
    only_retired: bool = False,
    page_size: int = 2000,
    logger: ProgressLogger | None = None,
    tables_filter: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Fetch CIs from relations-model tables (active+Retired or Retired only)."""
    classes_cfg = relations_model.get("classes") or {}
    retired_raw = str(relations_model.get("retired_operational_status_raw", "6"))
    fetched: list[dict[str, Any]] = []

    for logical_class, cfg in classes_cfg.items():
        if tables_filter is not None and logical_class not in tables_filter:
            continue
        table = str(cfg["table"]).strip()
        label = str(cfg.get("label") or logical_class).strip()
        include_subclasses = bool(cfg.get("include_subclasses", True))
        extra_fields = [str(f).strip() for f in (cfg.get("extra_fields") or []) if str(f).strip()]
        fields = list(CMDB_CI_FIELDS) + [f for f in extra_fields if f not in CMDB_CI_FIELDS]
        parts: list[str] = []
        if only_retired:
            parts.append(f"operational_status={retired_raw}")
        if not include_subclasses:
            parts.append(f"sys_class_name={table}")
        query = "^".join(parts)

        recs, _ = _paginate_table(
            client=client,
            table=table,
            query=query,
            fields=fields,
            page_size=page_size,
            display_value="all",
            use_keyset=True,
            label=f"{table}{'(retired)' if only_retired else ''}",
            logger=logger,
        )
        for rec in recs:
            ci = _normalize_ci_record(
                rec,
                client.fqdn,
                retired_raw=retired_raw,
                forced_logical_class=logical_class,
                forced_logical_label=label,
                extra_fields=extra_fields,
            )
            if ci is not None:
                fetched.append(ci)
    return fetched


def _enrich_model_extra_fields_and_refs(
    client: ServiceNowOAuthClient,
    all_cis_by_id: dict[str, dict[str, Any]],
    relations_model: dict[str, Any],
    page_size: int = 2000,
    logger: ProgressLogger | None = None,
    fetch_tables: bool = True,
) -> list[str]:
    """Fetch table-specific extra fields (e.g. load_balancer) and resolve missing referenced CIs."""
    warnings: list[str] = []
    classes_cfg = relations_model.get("classes") or {}
    retired_raw = str(relations_model.get("retired_operational_status_raw", "6"))
    extra_classes = {lc for lc, cfg in classes_cfg.items() if cfg.get("extra_fields")}

    if fetch_tables and extra_classes:
        try:
            extra_cis = _fetch_model_tables_cis(
                client,
                relations_model,
                only_retired=False,
                page_size=page_size,
                logger=logger,
                tables_filter=extra_classes,
            )
            for ci in extra_cis:
                existing = all_cis_by_id.get(ci["sys_id"])
                if existing is None:
                    all_cis_by_id[ci["sys_id"]] = ci
                else:
                    if ci.get("load_balancer_sys_id") or "load_balancer_sys_id" not in existing:
                        existing["load_balancer_sys_id"] = ci.get("load_balancer_sys_id", "")
                        existing["load_balancer_name"] = ci.get("load_balancer_name", "")
                    if not existing.get("logical_class") and ci.get("logical_class"):
                        existing["logical_class"] = ci["logical_class"]
                        existing["logical_label"] = ci["logical_label"]
        except Exception as exc:
            warnings.append(f"Unable to enrich extra fields from model tables ({exc}).")

    missing_ref_ids = sorted(
        {
            (ci.get("load_balancer_sys_id") or "").strip()
            for ci in all_cis_by_id.values()
            if (ci.get("load_balancer_sys_id") or "").strip()
            and (ci.get("load_balancer_sys_id") or "").strip() not in all_cis_by_id
        }
    )
    if missing_ref_ids:
        chunk_size = 80
        for start in range(0, len(missing_ref_ids), chunk_size):
            joined = ",".join(missing_ref_ids[start : start + chunk_size])
            try:
                ref_recs, _ = _paginate_table(
                    client=client,
                    table="cmdb_ci",
                    query=f"sys_idIN{joined}",
                    fields=CMDB_CI_FIELDS,
                    page_size=page_size,
                    display_value="all",
                    use_keyset=True,
                    label="cmdb_ci(lb-refs)",
                    logger=logger,
                )
                for rec in ref_recs:
                    ci = _normalize_ci_record(rec, client.fqdn, retired_raw=retired_raw)
                    if ci and ci["sys_id"] not in all_cis_by_id:
                        all_cis_by_id[ci["sys_id"]] = ci
            except Exception as exc:
                warnings.append(f"Unable to resolve referenced load_balancer CIs ({exc}).")
                break

    warnings.extend(
        _enrich_field_target_attributes(client, all_cis_by_id, relations_model, page_size=page_size, logger=logger)
    )
    return warnings


def _enrich_field_target_attributes(
    client: ServiceNowOAuthClient,
    all_cis_by_id: dict[str, dict[str, Any]],
    relations_model: dict[str, Any],
    page_size: int = 2000,
    logger: ProgressLogger | None = None,
) -> list[str]:
    """Fetch type attributes (e.g. device_type, u_azure_resource_type) of CIs referenced by field_checks."""
    warnings: list[str] = []
    classes_cfg = relations_model.get("classes") or {}
    ref_ids = sorted(
        {
            (ci.get("load_balancer_sys_id") or "").strip()
            for ci in all_cis_by_id.values()
            if (ci.get("load_balancer_sys_id") or "").strip()
        }
    )
    if not ref_ids:
        return warnings
    seen: set[tuple[str, str]] = set()
    for fc in relations_model.get("field_checks") or []:
        for target in fc.get("allowed_targets") or []:
            cls = str(target.get("class") or "").strip()
            attribute = str(target.get("attribute") or "").strip()
            table = str((classes_cfg.get(cls) or {}).get("table") or "").strip()
            if not cls or not attribute or not table or (table, attribute) in seen:
                continue
            seen.add((table, attribute))
            chunk_size = 80
            for start in range(0, len(ref_ids), chunk_size):
                joined = ",".join(ref_ids[start : start + chunk_size])
                try:
                    recs, _ = _paginate_table(
                        client=client,
                        table=table,
                        query=f"sys_idIN{joined}",
                        fields=["sys_id", attribute],
                        page_size=page_size,
                        display_value="all",
                        use_keyset=True,
                        label=f"{table}({attribute})",
                        logger=logger,
                    )
                except Exception as exc:
                    warnings.append(f"Unable to fetch {table}.{attribute} for load_balancer targets ({exc}).")
                    break
                for rec in recs:
                    sid_dv, sid_rv = _extract_field(rec, "sys_id")
                    ci = all_cis_by_id.get((sid_rv or sid_dv).strip())
                    if ci is None:
                        continue
                    a_dv, a_rv = _extract_field(rec, attribute)
                    ci[attribute] = _normalize_spaces(a_dv or a_rv)
                    ci[f"{attribute}_value"] = (a_rv or "").strip()
    return warnings


def _enrich_support_group_assignability(
    client: ServiceNowOAuthClient,
    all_cis_by_id: dict[str, dict[str, Any]],
    relations_model: dict[str, Any],
    page_size: int = 2000,
    logger: ProgressLogger | None = None,
) -> list[str]:
    """Annotate active model CIs with the assignability facts of their support_group (support_group_info)."""
    warnings: list[str] = []
    cfg = relations_model.get("support_group_check") or {}
    if not cfg or not cfg.get("enabled", True):
        return warnings
    classes_cfg = relations_model.get("classes") or {}
    scoped = [
        ci
        for ci in all_cis_by_id.values()
        if not ci.get("is_retired")
        and (ci.get("logical_class") or "") in classes_cfg
        and (ci.get("support_group_sys_id") or "").strip()
    ]
    group_ids = sorted({ci["support_group_sys_id"].strip() for ci in scoped})
    if not group_ids:
        return warnings

    chunk_size = 80
    chunks = [group_ids[i : i + chunk_size] for i in range(0, len(group_ids), chunk_size)]
    groups: dict[str, dict[str, Any]] = {}
    try:
        for chunk in chunks:
            recs, _ = _paginate_table(
                client=client,
                table="sys_user_group",
                query=f"sys_idIN{','.join(chunk)}",
                fields=["sys_id", "name", "active", "type"],
                page_size=page_size,
                display_value="all",
                use_keyset=True,
                label="sys_user_group",
                logger=logger,
            )
            for rec in recs:
                sid_dv, sid_rv = _extract_field(rec, "sys_id")
                sid = (sid_rv or sid_dv).strip()
                act_dv, act_rv = _extract_field(rec, "active")
                type_dv, type_rv = _extract_field(rec, "type")
                groups[sid] = {
                    "active": (act_rv or act_dv).strip().lower() == "true",
                    "type_ids": [t.strip() for t in type_rv.split(",") if t.strip()],
                    "type_display": [t.strip() for t in type_dv.split(",") if t.strip()],
                }
    except Exception as exc:
        warnings.append(f"Unable to read sys_user_group; support group assignability check skipped ({exc}).")
        return warnings

    # Resolve group type names (glide_list of sys_user_group_type) from the type table, display value as fallback
    type_ids = sorted({t for g in groups.values() for t in g["type_ids"]})
    type_names: dict[str, str] = {}
    if type_ids:
        try:
            for start in range(0, len(type_ids), chunk_size):
                recs, _ = _paginate_table(
                    client=client,
                    table="sys_user_group_type",
                    query=f"sys_idIN{','.join(type_ids[start : start + chunk_size])}",
                    fields=["sys_id", "name"],
                    page_size=page_size,
                    display_value="all",
                    use_keyset=True,
                    label="sys_user_group_type",
                    logger=logger,
                )
                for rec in recs:
                    sid_dv, sid_rv = _extract_field(rec, "sys_id")
                    n_dv, n_rv = _extract_field(rec, "name")
                    type_names[(sid_rv or sid_dv).strip()] = _normalize_spaces(n_rv or n_dv)
        except Exception as exc:
            warnings.append(f"Unable to read sys_user_group_type, using display values ({exc}).")

    member_counts: dict[str, int] | None = {}
    if cfg.get("require_active_member", True):
        try:
            for chunk in chunks:
                for row in query_aggregate_stats(
                    client, "sys_user_grmember", f"groupIN{','.join(chunk)}^user.active=true", "group"
                ):
                    member_counts[row["group_value"]] = member_counts.get(row["group_value"], 0) + row["count"]
        except Exception as exc:
            try:
                member_counts = {}
                for chunk in chunks:
                    recs, _ = _paginate_table(
                        client=client,
                        table="sys_user_grmember",
                        query=f"groupIN{','.join(chunk)}^user.active=true",
                        fields=["sys_id", "group"],
                        page_size=page_size,
                        display_value="false",
                        use_keyset=True,
                        label="sys_user_grmember",
                        logger=logger,
                    )
                    for rec in recs:
                        _, g_rv = _extract_field(rec, "group")
                        if g_rv.strip():
                            member_counts[g_rv.strip()] = member_counts.get(g_rv.strip(), 0) + 1
            except Exception as exc2:
                member_counts = None
                warnings.append(f"Unable to count active group members, member criterion skipped ({exc}; {exc2}).")

    for ci in scoped:
        gid = ci["support_group_sys_id"].strip()
        grp = groups.get(gid)
        if grp is None:
            ci["support_group_info"] = {"found": False, "active": False, "types": [], "active_members": None}
            continue
        names = [type_names.get(t, "") for t in grp["type_ids"]]
        if not all(names):
            names = grp["type_display"] or [n for n in names if n]
        ci["support_group_info"] = {
            "found": True,
            "active": grp["active"],
            "types": names,
            "active_members": None if member_counts is None else member_counts.get(gid, 0),
        }
    return warnings


def fetch_assignable_support_groups(
    client: ServiceNowOAuthClient,
    sg_check_cfg: dict[str, Any] | None = None,
    page_size: int = 2000,
) -> tuple[list[dict[str, Any]], list[str]]:
    """List sys_user_group records that can receive ticket assignments (same criteria as FLD-SG-NOT-ASSIGNABLE)."""
    cfg = sg_check_cfg or {}
    allowed = {str(t).strip().lower() for t in (cfg.get("allowed_types") or ["itsm"]) if str(t).strip()}
    require_active = bool(cfg.get("require_active", True))
    require_member = bool(cfg.get("require_active_member", True))
    warnings: list[str] = []

    type_names: dict[str, str] = {}
    try:
        recs, _ = _paginate_table(
            client=client,
            table="sys_user_group_type",
            query="",
            fields=["sys_id", "name"],
            page_size=page_size,
            display_value="all",
        )
        for rec in recs:
            sid_dv, sid_rv = _extract_field(rec, "sys_id")
            n_dv, n_rv = _extract_field(rec, "name")
            type_names[(sid_rv or sid_dv).strip()] = _normalize_spaces(n_rv or n_dv)
    except Exception as exc:
        warnings.append(f"Unable to read sys_user_group_type, using display values ({exc}).")

    recs, _ = _paginate_table(
        client=client,
        table="sys_user_group",
        query="active=true" if require_active else "",
        fields=["sys_id", "name", "active", "type"],
        page_size=page_size,
        display_value="all",
    )

    candidates: list[dict[str, Any]] = []
    for rec in recs:
        sid_dv, sid_rv = _extract_field(rec, "sys_id")
        sid = (sid_rv or sid_dv).strip()
        n_dv, n_rv = _extract_field(rec, "name")
        name = _normalize_spaces(n_dv or n_rv)
        act_dv, act_rv = _extract_field(rec, "active")
        if not sid or (require_active and (act_rv or act_dv).strip().lower() != "true"):
            continue
        type_dv, type_rv = _extract_field(rec, "type")
        type_ids = [t.strip() for t in type_rv.split(",") if t.strip()]
        types = [type_names.get(t, "") for t in type_ids]
        if not all(types):
            types = [t.strip() for t in type_dv.split(",") if t.strip()] or [t for t in types if t]
        if not any(t.lower() in allowed for t in types):
            continue
        candidates.append({"sys_id": sid, "name": name or sid, "types": types, "active_members": None})

    if require_member and candidates:
        # Fail closed: a group whose active members cannot be counted is never offered as assignable.
        member_counts: dict[str, int] = {}
        try:
            for row in query_aggregate_stats(client, "sys_user_grmember", "user.active=true", "group"):
                member_counts[row["group_value"]] = member_counts.get(row["group_value"], 0) + row["count"]
        except Exception as exc:
            member_counts = {}
            ids = [g["sys_id"] for g in candidates]
            try:
                for i in range(0, len(ids), 100):
                    m_recs, _ = _paginate_table(
                        client=client,
                        table="sys_user_grmember",
                        query=f"groupIN{','.join(ids[i:i + 100])}^user.active=true",
                        fields=["sys_id", "group"],
                        page_size=page_size,
                        display_value="false",
                    )
                    for m in m_recs:
                        _, g_rv = _extract_field(m, "group")
                        if g_rv.strip():
                            member_counts[g_rv.strip()] = member_counts.get(g_rv.strip(), 0) + 1
            except Exception as exc2:
                raise RuntimeError(
                    f"Unable to count active members of support groups ({exc}; {exc2}); "
                    "assignable groups cannot be verified."
                ) from exc2
        for g in candidates:
            g["active_members"] = member_counts.get(g["sys_id"], 0)
        candidates = [g for g in candidates if g["active_members"] > 0]

    groups = candidates
    groups.sort(key=lambda g: (g["name"].lower(), g["sys_id"]))
    return groups, warnings


def _normalize_relationship_record(
    rec: dict[str, Any],
    fqdn: str,
    cis_by_id: dict[str, dict[str, Any]],
    dotwalk_used: bool = True,
    rel_types_by_id: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    """Normalize a cmdb_rel_ci record (enriched via cis_by_id then dot-walk)."""
    rsid_dv, rsid_rv = _extract_field(rec, "sys_id")
    rel_sys_id = (rsid_rv or rsid_dv).strip()

    p_dv, p_rv = _extract_field(rec, "parent")
    c_dv, c_rv = _extract_field(rec, "child")
    parent_id = (p_rv or p_dv).strip()
    child_id = (c_rv or c_dv).strip()
    if not parent_id or not child_id:
        return None

    t_dv, t_rv = _extract_field(rec, "type")
    rel_type_sys_id = t_rv.strip()
    rel_type = _normalize_spaces(t_dv or t_rv)
    if rel_types_by_id and rel_type_sys_id and (not rel_type or rel_type == rel_type_sys_id):
        rel_type = rel_types_by_id.get(rel_type_sys_id, rel_type)

    def _side_info(side_prefix: str, side_id: str, ref_display: str) -> dict[str, str]:
        ci = cis_by_id.get(side_id)
        if ci:
            return {
                "name": ci["name"],
                "raw_class": ci["raw_class_name"],
                "class_label": ci["sys_class_name"],
                "op_raw": ci["operational_status_raw"],
                "op_label": ci["operational_status"],
            }
        if dotwalk_used:
            s_name_dv, s_name_rv = _extract_field(rec, f"{side_prefix}.name")
            s_cls_dv, s_cls_rv = _extract_field(rec, f"{side_prefix}.sys_class_name")
            s_op_dv, s_op_rv = _extract_field(rec, f"{side_prefix}.operational_status")
            return {
                "name": _normalize_spaces(s_name_dv or s_name_rv or ref_display),
                "raw_class": (s_cls_rv or s_cls_dv).strip(),
                "class_label": _normalize_spaces(s_cls_dv or s_cls_rv),
                "op_raw": s_op_rv.strip(),
                "op_label": _normalize_spaces(s_op_dv or s_op_rv),
            }
        return {
            "name": _normalize_spaces(ref_display or side_id),
            "raw_class": "",
            "class_label": "",
            "op_raw": "",
            "op_label": "",
        }

    p_info = _side_info("parent", parent_id, p_dv)
    c_info = _side_info("child", child_id, c_dv)

    return {
        "sys_id": rel_sys_id,
        "parent_id": parent_id,
        "parent_name": p_info["name"],
        "parent_raw_class": p_info["raw_class"],
        "parent_class_label": p_info["class_label"],
        "parent_op_raw": p_info["op_raw"],
        "parent_op_label": p_info["op_label"],
        "child_id": child_id,
        "child_name": c_info["name"],
        "child_raw_class": c_info["raw_class"],
        "child_class_label": c_info["class_label"],
        "child_op_raw": c_info["op_raw"],
        "child_op_label": c_info["op_label"],
        "type": rel_type,
        "type_sys_id": rel_type_sys_id,
        "rel_snow_url": build_snow_rel_url(fqdn, rel_sys_id),
    }


def fetch_unified_relationships(
    client: ServiceNowOAuthClient,
    cis_by_id: dict[str, dict[str, Any]],
    mode: str = "auto",
    page_size: int = 2000,
    chunk_size: int = 80,
    workers: int = 4,
    rel_types_by_id: dict[str, str] | None = None,
    logger: ProgressLogger | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Fetch cmdb_rel_ci once while preserving exact duplicates by relationship sys_id."""
    if not cis_by_id:
        return [], {"fetch_mode": mode, "total_table_count": None, "total_fetched": 0, "kept_relations": 0, "dotwalk_used": True, "warnings": []}

    chosen_mode = mode
    total_table_count: int | None = None
    warnings: list[str] = []

    if chosen_mode == "auto":
        try:
            _, probe_headers = client.request_json(
                "GET",
                "/api/now/table/cmdb_rel_ci",
                {
                    "sysparm_query": "ORDERBYsys_id",
                    "sysparm_fields": "sys_id",
                    "sysparm_limit": "1",
                },
            )
            raw_total = probe_headers.get("x-total-count", "")
            if raw_total.isdigit():
                total_table_count = int(raw_total)
        except Exception:
            total_table_count = None

        if (total_table_count is not None and total_table_count <= 150000) or len(cis_by_id) > 1200:
            chosen_mode = "full"
        else:
            chosen_mode = "chunked"

    def _run_with_fields(fields: list[str]) -> list[dict[str, Any]]:
        if chosen_mode == "full":
            recs, _ = _paginate_table(
                client=client,
                table="cmdb_rel_ci",
                query="",
                fields=fields,
                page_size=page_size,
                display_value="all",
                use_keyset=True,
                label="cmdb_rel_ci",
                logger=logger,
                expected_total=total_table_count,
            )
            return recs
        if chosen_mode == "chunked":
            valid_ids = sorted(cis_by_id.keys())
            chunk_queries: list[str] = []
            for start in range(0, len(valid_ids), chunk_size):
                joined = ",".join(valid_ids[start : start + chunk_size])
                chunk_queries.append(f"parentIN{joined}")
                chunk_queries.append(f"childIN{joined}")
            collected: list[dict[str, Any]] = []
            max_w = max(1, min(workers, len(chunk_queries)))

            def _fetch_one(q: str) -> list[dict[str, Any]]:
                recs, _ = _paginate_table(
                    client=client,
                    table="cmdb_rel_ci",
                    query=q,
                    fields=fields,
                    page_size=page_size,
                    display_value="all",
                    use_keyset=True,
                )
                return recs

            with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as pool:
                futures = [pool.submit(_fetch_one, q) for q in chunk_queries]
                completed = 0
                for fut in concurrent.futures.as_completed(futures):
                    collected.extend(fut.result())
                    completed += 1
                    if logger and (completed == len(chunk_queries) or completed % max(1, len(chunk_queries) // 4) == 0):
                        logger.log(f"  [cmdb_rel_ci] chunks {completed}/{len(chunk_queries)} ({len(collected)} edges)")
            return collected
        raise ValueError(f"Unknown relationship fetch mode: {mode!r}")

    dotwalk_used = True
    try:
        raw_records = _run_with_fields(REL_FIELDS_DOTWALK)
    except Exception as exc:
        dotwalk_used = False
        warnings.append(f"Dot-walked fields unavailable on cmdb_rel_ci ({exc}): falling back to basic fields.")
        if logger:
            logger.log(f"  [WARN] Fallback without dot-walk on cmdb_rel_ci ({exc})")
        raw_records = _run_with_fields(REL_FIELDS_BASIC)

    relationships: list[dict[str, Any]] = []
    seen_rel_ids: set[str] = set()
    seen_fallback_keys: set[tuple[str, str, str]] = set()

    for rec in raw_records:
        norm = _normalize_relationship_record(
            rec,
            client.fqdn,
            cis_by_id,
            dotwalk_used=dotwalk_used,
            rel_types_by_id=rel_types_by_id,
        )
        if norm is None:
            continue
        if norm["parent_id"] not in cis_by_id and norm["child_id"] not in cis_by_id:
            continue
        rel_id = norm["sys_id"]
        if rel_id:
            # IMPORTANT: deduplicate strictly by rel sys_id to preserve REL-DUPLICATE findings
            if rel_id in seen_rel_ids:
                continue
            seen_rel_ids.add(rel_id)
        else:
            fb_key = (norm["parent_id"], norm["child_id"], norm["type"])
            if fb_key in seen_fallback_keys:
                continue
            seen_fallback_keys.add(fb_key)
        relationships.append(norm)

    rel_meta = {
        "fetch_mode": chosen_mode,
        "total_table_count": total_table_count,
        "total_fetched": len(raw_records),
        "kept_relations": len(relationships),
        "dotwalk_used": dotwalk_used,
        "warnings": warnings,
    }
    return relationships, rel_meta


def _merge_ticket_entry(
    tickets_by_ci: dict[str, dict[str, dict[str, Any]]],
    ci_sys_id: str,
    task_sys_id: str,
    number: str,
    task_class: str,
    active: bool,
    updated_on: str,
    created_on: str,
    channel: str,
    count: int = 1,
    is_aggregate: bool = False,
) -> None:
    if not ci_sys_id or not task_sys_id:
        return
    ci_bucket = tickets_by_ci.setdefault(ci_sys_id, {})
    existing = ci_bucket.get(task_sys_id)
    if existing is None:
        ci_bucket[task_sys_id] = {
            "task_sys_id": task_sys_id,
            "number": number,
            "sys_class_name": task_class,
            "active": bool(active),
            "sys_updated_on": updated_on,
            "sys_created_on": created_on,
            "channels": [channel],
            "count": int(count),
            "is_aggregate": bool(is_aggregate),
        }
    else:
        if channel not in existing["channels"]:
            existing["channels"] = sorted([*existing["channels"], channel])
        if active:
            existing["active"] = True
        if is_aggregate:
            existing["count"] = int(existing.get("count", 1)) + int(count)
            existing["is_aggregate"] = True
        if updated_on and (not existing["sys_updated_on"] or updated_on > existing["sys_updated_on"]):
            existing["sys_updated_on"] = updated_on


def fetch_extended_ticket_activity(
    client: ServiceNowOAuthClient,
    scoped_sys_ids: list[str],
    cutoff_utc_str: str,
    page_size: int = 2000,
    ticket_mode: str = "auto",
    workers: int = 4,
    logger: ProgressLogger | None = None,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any]]:
    """Collect open or recent tickets across 5 channels (fast Aggregate API by default)."""
    id_set = {sid for sid in scoped_sys_ids if sid}
    tickets_by_ci: dict[str, dict[str, dict[str, Any]]] = {}
    warnings: list[str] = []
    channel_counts: dict[str, int] = collections.Counter()

    if not id_set:
        return {}, {
            "warnings": warnings,
            "channel_counts": {},
            "unique_ci_task_pairs": 0,
            "ticket_mode_used": ticket_mode,
        }

    specs = [
        {"table": "task", "field": "cmdb_ci", "channel": "task.cmdb_ci", "is_open": True, "query": "active=true^cmdb_ciISNOTEMPTY", "max_field": "sys_updated_on", "is_m2m": False},
        {"table": "task", "field": "cmdb_ci", "channel": "task.cmdb_ci", "is_open": False, "query": f"active=false^sys_updated_on>={cutoff_utc_str}^cmdb_ciISNOTEMPTY", "max_field": "sys_updated_on", "is_m2m": False},
        {"table": "task", "field": "business_service", "channel": "task.business_service", "is_open": True, "query": "active=true^business_serviceISNOTEMPTY", "max_field": "sys_updated_on", "is_m2m": False},
        {"table": "task", "field": "business_service", "channel": "task.business_service", "is_open": False, "query": f"active=false^sys_updated_on>={cutoff_utc_str}^business_serviceISNOTEMPTY", "max_field": "sys_updated_on", "is_m2m": False},
        {"table": "task", "field": "service_offering", "channel": "task.service_offering", "is_open": True, "query": "active=true^service_offeringISNOTEMPTY", "max_field": "sys_updated_on", "is_m2m": False},
        {"table": "task", "field": "service_offering", "channel": "task.service_offering", "is_open": False, "query": f"active=false^sys_updated_on>={cutoff_utc_str}^service_offeringISNOTEMPTY", "max_field": "sys_updated_on", "is_m2m": False},
        {"table": "task_ci", "field": "ci_item", "channel": "task_ci", "is_open": True, "query": "task.active=true^ci_itemISNOTEMPTY", "max_field": "task.sys_updated_on", "is_m2m": True},
        {"table": "task_ci", "field": "ci_item", "channel": "task_ci", "is_open": False, "query": f"task.active=false^task.sys_updated_on>={cutoff_utc_str}^ci_itemISNOTEMPTY", "max_field": "task.sys_updated_on", "is_m2m": True},
        {"table": "task_cmdb_ci_service", "field": "cmdb_ci_service", "channel": "task_cmdb_ci_service", "is_open": True, "query": "task.active=true^cmdb_ci_serviceISNOTEMPTY", "max_field": "task.sys_updated_on", "is_m2m": True},
        {"table": "task_cmdb_ci_service", "field": "cmdb_ci_service", "channel": "task_cmdb_ci_service", "is_open": False, "query": f"task.active=false^task.sys_updated_on>={cutoff_utc_str}^cmdb_ci_serviceISNOTEMPTY", "max_field": "task.sys_updated_on", "is_m2m": True},
    ]

    def _is_active_flag(rec: dict[str, Any], field_name: str = "active") -> bool:
        dv, rv = _extract_field(rec, field_name)
        return (rv or dv).strip().lower() in {"true", "1"}

    def _run_table_channel(spec: dict[str, Any]) -> tuple[list[dict[str, Any]], str | None]:
        table = spec["table"]
        ci_field = spec["field"]
        is_m2m = spec["is_m2m"]
        fields = (
            ["sys_id", "task", "task.number", "task.sys_class_name", "task.active", "task.sys_updated_on", "task.sys_created_on", ci_field]
            if is_m2m
            else ["sys_id", "number", "sys_class_name", "active", "sys_updated_on", "sys_created_on", ci_field]
        )
        try:
            recs, _ = _paginate_table(
                client=client,
                table=table,
                query=spec["query"],
                fields=fields,
                page_size=page_size,
                display_value="false",
                use_keyset=True,
            )
            return recs, None
        except Exception as exc:
            return [], str(exc)

    def _ingest_table_records(spec: dict[str, Any], recs: list[dict[str, Any]]) -> int:
        ci_field = spec["field"]
        channel = spec["channel"]
        is_m2m = spec["is_m2m"]
        matched = 0
        for rec in recs:
            _, ci_id = _extract_field(rec, ci_field)
            if ci_id not in id_set:
                continue
            matched += 1
            if is_m2m:
                t_num_ref, t_id = _extract_field(rec, "task")
                num_dv, _ = _extract_field(rec, "task.number")
                cls_dv, cls_rv = _extract_field(rec, "task.sys_class_name")
                upd_dv, upd_rv = _extract_field(rec, "task.sys_updated_on")
                cre_dv, cre_rv = _extract_field(rec, "task.sys_created_on")
                _merge_ticket_entry(
                    tickets_by_ci=tickets_by_ci,
                    ci_sys_id=ci_id,
                    task_sys_id=t_id,
                    number=_normalize_spaces(num_dv or t_num_ref),
                    task_class=_normalize_spaces(cls_dv or cls_rv),
                    active=_is_active_flag(rec, "task.active"),
                    updated_on=_normalize_spaces(upd_rv or upd_dv),
                    created_on=_normalize_spaces(cre_rv or cre_dv),
                    channel=channel,
                )
            else:
                _, t_id = _extract_field(rec, "sys_id")
                num_dv, _ = _extract_field(rec, "number")
                cls_dv, cls_rv = _extract_field(rec, "sys_class_name")
                upd_dv, upd_rv = _extract_field(rec, "sys_updated_on")
                cre_dv, cre_rv = _extract_field(rec, "sys_created_on")
                _merge_ticket_entry(
                    tickets_by_ci=tickets_by_ci,
                    ci_sys_id=ci_id,
                    task_sys_id=t_id,
                    number=_normalize_spaces(num_dv),
                    task_class=_normalize_spaces(cls_dv or cls_rv),
                    active=_is_active_flag(rec, "active"),
                    updated_on=_normalize_spaces(upd_rv or upd_dv),
                    created_on=_normalize_spaces(cre_rv or cre_dv),
                    channel=channel,
                )
        return matched

    mode_used = ticket_mode
    fallback_specs: list[dict[str, Any]] = []

    if ticket_mode in ("auto", "stats"):
        mode_used = "stats"
        max_w = max(1, min(workers, len(specs)))

        def _run_stats_one(idx: int, spec: dict[str, Any]) -> tuple[int, dict[str, Any], list[dict[str, Any]] | None, str | None, float]:
            t0 = time.monotonic()
            try:
                rows = query_aggregate_stats(
                    client=client,
                    table=spec["table"],
                    query=spec["query"],
                    group_by=spec["field"],
                    max_field=spec["max_field"],
                )
                return idx, spec, rows, None, time.monotonic() - t0
            except Exception as exc:
                return idx, spec, None, str(exc), time.monotonic() - t0

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as pool:
            futs = [pool.submit(_run_stats_one, idx, sp) for idx, sp in enumerate(specs, start=1)]
            completed = 0
            for fut in concurrent.futures.as_completed(futs):
                completed += 1
                idx, spec, rows, err, dt = fut.result()
                state_lbl = "open" if spec["is_open"] else "recent"
                if err is not None:
                    if ticket_mode == "auto":
                        fallback_specs.append(spec)
                        if logger:
                            logger.log(
                                f"  [{completed}/{len(specs)}] {spec['channel']} ({state_lbl}): stats unavailable -> Table API fallback ({dt:.1f}s)"
                            )
                    else:
                        msg = (
                            f"Skipped reading {spec['table']} ({err})."
                            if spec["is_m2m"]
                            else f"Stats error on {spec['channel']} ({spec['query']}): {err}"
                        )
                        warnings.append(msg)
                        if logger:
                            logger.log(f"  [{completed}/{len(specs)}] {spec['channel']} ({state_lbl}): skipped ({err})")
                else:
                    matched_cis = 0
                    for row in rows or []:
                        ci_id = row["group_value"]
                        if ci_id not in id_set:
                            continue
                        matched_cis += 1
                        synth_id = f"__agg__:{spec['channel']}:{'open' if spec['is_open'] else 'recent'}"
                        upd = row.get("max_updated_on") or (cutoff_utc_str if not spec["is_open"] else "")
                        _merge_ticket_entry(
                            tickets_by_ci=tickets_by_ci,
                            ci_sys_id=ci_id,
                            task_sys_id=synth_id,
                            number="",
                            task_class="Stats aggregate",
                            active=spec["is_open"],
                            updated_on=upd,
                            created_on="",
                            channel=spec["channel"],
                            count=row["count"],
                            is_aggregate=True,
                        )
                        channel_counts[spec["channel"]] += row["count"]
                    if logger:
                        logger.log(
                            f"  [{completed}/{len(specs)}] {spec['channel']} ({state_lbl}): {matched_cis} active CIs ({dt:.1f}s)"
                        )

    if ticket_mode == "table":
        fallback_specs = list(specs)
        mode_used = "table"
    elif fallback_specs:
        mode_used = "mixed" if len(fallback_specs) < len(specs) else "table"

    if fallback_specs:
        max_w = max(1, min(workers, len(fallback_specs)))
        failed_m2m: set[str] = set()
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as pool:
            fut_map = {pool.submit(_run_table_channel, sp): sp for sp in fallback_specs}
            done = 0
            for fut in concurrent.futures.as_completed(fut_map):
                done += 1
                sp = fut_map[fut]
                recs, err = fut.result()
                state_lbl = "open" if sp["is_open"] else "recent"
                if err is not None:
                    if sp["is_m2m"]:
                        if sp["table"] not in failed_m2m:
                            failed_m2m.add(sp["table"])
                            warnings.append(f"Skipped reading {sp['table']} ({err}).")
                    else:
                        warnings.append(f"Read error on {sp['channel']} ({sp['query']}): {err}")
                    if logger:
                        logger.log(f"  [Table {done}/{len(fallback_specs)}] {sp['channel']} ({state_lbl}): skipped ({err})")
                else:
                    matched = _ingest_table_records(sp, recs)
                    channel_counts[sp["channel"]] += matched
                    if logger:
                        logger.log(
                            f"  [Table {done}/{len(fallback_specs)}] {sp['channel']} ({state_lbl}): {matched} link(s)"
                        )

    finalized = {
        ci_id: sorted(task_map.values(), key=lambda x: x.get("sys_updated_on", ""), reverse=True)
        for ci_id, task_map in tickets_by_ci.items()
    }
    total_pairs = sum(int(item.get("count", 1)) for items in finalized.values() for item in items)
    return finalized, {
        "warnings": warnings,
        "channel_counts": dict(channel_counts),
        "unique_ci_task_pairs": total_pairs,
        "ticket_mode_used": mode_used,
    }


def fetch_historical_ticket_stats_for_candidates(
    client: ServiceNowOAuthClient,
    candidate_sys_ids: list[str],
    chunk_size: int = 80,
    workers: int = 4,
    logger: ProgressLogger | None = None,
) -> tuple[dict[str, dict[str, Any]], list[str], bool]:
    """Check the date of the latest historical ticket (unbounded) via Aggregate API for candidates."""
    valid_ids = [sid for sid in candidate_sys_ids if sid]
    id_set = set(valid_ids)
    warnings: list[str] = []
    if not valid_ids:
        return {}, warnings, True

    channel_specs = [
        ("task", "cmdb_ci", "task.cmdb_ci", "sys_updated_on", False),
        ("task", "business_service", "task.business_service", "sys_updated_on", False),
        ("task", "service_offering", "task.service_offering", "sys_updated_on", False),
        ("task_ci", "ci_item", "task_ci", "task.sys_updated_on", True),
        ("task_cmdb_ci_service", "cmdb_ci_service", "task_cmdb_ci_service", "task.sys_updated_on", True),
    ]

    jobs: list[tuple[int, str, str, str, str, bool, str]] = []
    for start in range(0, len(valid_ids), chunk_size):
        joined = ",".join(valid_ids[start : start + chunk_size])
        for tbl, fld, ch_lbl, max_fld, is_m2m in channel_specs:
            jobs.append((start // chunk_size, tbl, fld, ch_lbl, max_fld, is_m2m, f"{fld}IN{joined}"))

    per_ci_channel: dict[str, dict[str, dict[str, Any]]] = {}
    task_cmdb_ci_ok = False
    warn_seen: set[str] = set()
    lock = threading.Lock()

    def _run_job(job: tuple[int, str, str, str, str, bool, str]) -> tuple[str, str, bool, list[dict[str, Any]] | None, str | None]:
        _, tbl, fld, ch_lbl, max_fld, is_m2m, qry = job
        try:
            rows = query_aggregate_stats(
                client=client,
                table=tbl,
                query=qry,
                group_by=fld,
                max_field=max_fld,
            )
            return ch_lbl, tbl, is_m2m, rows, None
        except Exception as exc:
            return ch_lbl, tbl, is_m2m, None, str(exc)

    max_w = max(1, min(workers, len(jobs)))
    completed = 0
    total_jobs = len(jobs)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as pool:
        futs = [pool.submit(_run_job, j) for j in jobs]
        for fut in concurrent.futures.as_completed(futs):
            completed += 1
            ch_lbl, tbl, is_m2m, rows, err = fut.result()
            with lock:
                if err is not None:
                    if ch_lbl not in warn_seen:
                        warn_seen.add(ch_lbl)
                        warnings.append(f"Historical stats check skipped on {ch_lbl} ({err}).")
                else:
                    if ch_lbl == "task.cmdb_ci":
                        task_cmdb_ci_ok = True
                    for row in rows or []:
                        ci_id = row["group_value"]
                        if ci_id not in id_set:
                            continue
                        bucket = per_ci_channel.setdefault(ci_id, {})
                        prev = bucket.get(ch_lbl)
                        upd = row.get("max_updated_on", "")
                        cnt = int(row.get("count", 0))
                        if prev is None:
                            bucket[ch_lbl] = {"count": cnt, "max_updated_on": upd}
                        else:
                            prev["count"] += cnt
                            if upd and (not prev["max_updated_on"] or upd > prev["max_updated_on"]):
                                prev["max_updated_on"] = upd
                if logger and (completed == total_jobs or completed % max(1, total_jobs // 4) == 0):
                    logger.log(
                        f"  [Historical stats] batches {completed}/{total_jobs} — {len(per_ci_channel)} candidate(s) with historical ticket(s)"
                    )

    results: dict[str, dict[str, Any]] = {}
    for ci_id, ch_map in per_ci_channel.items():
        c_cmdb = ch_map.get("task.cmdb_ci", {}).get("count", 0)
        c_tci = ch_map.get("task_ci", {}).get("count", 0)
        other_cnt = sum(v["count"] for k, v in ch_map.items() if k not in ("task.cmdb_ci", "task_ci"))
        total_hist = max(c_cmdb, c_tci) + other_cnt

        best_upd = ""
        best_ch = ""
        for ch_lbl, info in ch_map.items():
            upd = info.get("max_updated_on", "")
            if upd > best_upd or not best_ch:
                best_upd = upd
                best_ch = ch_lbl
        channels_sorted = sorted(ch_map.keys())
        if not best_ch and channels_sorted:
            best_ch = channels_sorted[0]

        results[ci_id] = {
            "task_sys_id": "",
            "number": "",
            "sys_class_name": "Stats aggregate",
            "active": False,
            "sys_updated_on": best_upd,
            "channel": best_ch,
            "channels": channels_sorted,
            "count": total_hist,
            "is_aggregate": True,
        }

    return results, warnings, task_cmdb_ci_ok


def lookup_last_historical_ticket(
    client: ServiceNowOAuthClient,
    candidate_sys_ids: list[str],
    limit: int = 500,
    workers: int = 4,
    logger: ProgressLogger | None = None,
    known_historical_ids: set[str] | None = None,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Look up in parallel the latest historical ticket for a bounded list of candidates."""
    warnings: list[str] = []
    results: dict[str, dict[str, Any]] = {}
    filtered_candidates = [
        sid for sid in candidate_sys_ids
        if sid and (known_historical_ids is None or sid in known_historical_ids)
    ]
    targets = filtered_candidates[:limit]
    if len(filtered_candidates) > limit:
        warnings.append(
            f"--lookup-last-ticket capped at {limit} candidates out of {len(filtered_candidates)}."
        )

    if not targets:
        return results, warnings

    m2m_disabled: set[str] = set()
    m2m_lock = threading.Lock()
    warn_lock = threading.Lock()

    def _lookup_one(ci_id: str) -> tuple[str, dict[str, Any] | None]:
        best: dict[str, Any] | None = None
        try:
            recs, _ = _paginate_table(
                client=client,
                table="task",
                query=f"cmdb_ci={ci_id}^ORbusiness_service={ci_id}^ORservice_offering={ci_id}^ORDERBYDESCsys_updated_on",
                fields=[
                    "sys_id", "number", "sys_class_name", "active", "sys_updated_on",
                    "cmdb_ci", "business_service", "service_offering",
                ],
                page_size=1,
                max_pages=1,
                display_value="false",
                use_keyset=False,
            )
            if recs:
                rec = recs[0]
                _, t_id = _extract_field(rec, "sys_id")
                num_dv, _ = _extract_field(rec, "number")
                cls_dv, cls_rv = _extract_field(rec, "sys_class_name")
                upd_dv, upd_rv = _extract_field(rec, "sys_updated_on")
                act_dv, act_rv = _extract_field(rec, "active")
                _, c_ci = _extract_field(rec, "cmdb_ci")
                _, c_bs = _extract_field(rec, "business_service")
                ch_lbl = (
                    "task.cmdb_ci"
                    if c_ci == ci_id
                    else ("task.business_service" if c_bs == ci_id else "task.service_offering")
                )
                best = {
                    "task_sys_id": t_id,
                    "number": _normalize_spaces(num_dv),
                    "sys_class_name": _normalize_spaces(cls_dv or cls_rv),
                    "active": (act_rv or act_dv).strip().lower() in {"true", "1"},
                    "sys_updated_on": _normalize_spaces(upd_rv or upd_dv),
                    "channel": ch_lbl,
                }
        except Exception as exc:
            with warn_lock:
                warnings.append(f"Historical lookup interrupted on task: {exc}")

        for table_name, ci_field, channel_label in (
            ("task_ci", "ci_item", "task_ci"),
            ("task_cmdb_ci_service", "cmdb_ci_service", "task_cmdb_ci_service"),
        ):
            with m2m_lock:
                if table_name in m2m_disabled:
                    continue
            try:
                recs, _ = _paginate_table(
                    client=client,
                    table=table_name,
                    query=f"{ci_field}={ci_id}^ORDERBYDESCtask.sys_updated_on",
                    fields=[
                        "task",
                        "task.number",
                        "task.sys_class_name",
                        "task.active",
                        "task.sys_updated_on",
                    ],
                    page_size=1,
                    max_pages=1,
                    display_value="false",
                    use_keyset=False,
                )
            except Exception as exc:
                with m2m_lock:
                    if table_name not in m2m_disabled:
                        m2m_disabled.add(table_name)
                        with warn_lock:
                            warnings.append(f"Historical lookup disabled on {table_name} ({exc}).")
                continue
            if recs:
                rec = recs[0]
                t_num_ref, t_id = _extract_field(rec, "task")
                num_dv, _ = _extract_field(rec, "task.number")
                cls_dv, cls_rv = _extract_field(rec, "task.sys_class_name")
                upd_dv, upd_rv = _extract_field(rec, "task.sys_updated_on")
                act_dv, act_rv = _extract_field(rec, "task.active")
                cand = {
                    "task_sys_id": t_id,
                    "number": _normalize_spaces(num_dv or t_num_ref),
                    "sys_class_name": _normalize_spaces(cls_dv or cls_rv),
                    "active": (act_rv or act_dv).strip().lower() in {"true", "1"},
                    "sys_updated_on": _normalize_spaces(upd_rv or upd_dv),
                    "channel": channel_label,
                }
                if best is None or cand["sys_updated_on"] > best["sys_updated_on"]:
                    best = cand

        return ci_id, best

    max_w = max(1, min(workers, len(targets)))
    completed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as pool:
        futures = [pool.submit(_lookup_one, cid) for cid in targets]
        for fut in concurrent.futures.as_completed(futures):
            completed += 1
            ci_id, best = fut.result()
            if best is not None:
                results[ci_id] = best
            if logger and (completed == len(targets) or completed % 50 == 0):
                logger.log(f"  [Historical lookup] {completed}/{len(targets)} candidates processed...")

    return results, warnings


def fetch_relationship_types(
    client: ServiceNowOAuthClient,
    page_size: int = 1000,
) -> dict[str, dict[str, str]]:
    """Load the cmdb_rel_type reference table (normalized name -> {sys_id, name})."""
    recs, _ = _paginate_table(
        client=client,
        table="cmdb_rel_type",
        query="ORDERBYsys_id",
        fields=["sys_id", "name"],
        page_size=page_size,
        display_value="all",
        use_keyset=True,
    )
    mapping: dict[str, dict[str, str]] = {}
    for rec in recs:
        sid_dv, sid_rv = _extract_field(rec, "sys_id")
        sys_id = (sid_rv or sid_dv).strip()
        name_dv, name_rv = _extract_field(rec, "name")
        name = _normalize_spaces(name_dv or name_rv)
        if sys_id and name:
            mapping[name.lower()] = {"sys_id": sys_id, "name": name}
    return mapping


def get_record(
    client: ServiceNowOAuthClient,
    table: str,
    sys_id: str,
    fields: list[str] | None = None,
) -> dict[str, Any] | None:
    """Read a ServiceNow record by sys_id (returns None on 404)."""
    params: dict[str, str] = {
        "sysparm_display_value": "all",
        "sysparm_exclude_reference_link": "true",
    }
    if fields:
        params["sysparm_fields"] = ",".join(fields)
    try:
        data, _ = client.request_json("GET", f"/api/now/table/{table}/{sys_id}", params)
    except ServiceNowAPIError as exc:
        if exc.status_code == 404:
            return None
        raise
    result = data.get("result")
    return result if isinstance(result, dict) else None


def create_record(
    client: ServiceNowOAuthClient,
    table: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Create a ServiceNow record via POST Table API."""
    data, _ = client.request_json(
        "POST",
        f"/api/now/table/{table}",
        query_params={"sysparm_display_value": "all", "sysparm_exclude_reference_link": "true"},
        body=payload,
    )
    result = data.get("result")
    return result if isinstance(result, dict) else {}


def patch_record(
    client: ServiceNowOAuthClient,
    table: str,
    sys_id: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Update a ServiceNow record via PATCH Table API."""
    data, _ = client.request_json(
        "PATCH",
        f"/api/now/table/{table}/{sys_id}",
        query_params={"sysparm_display_value": "all", "sysparm_exclude_reference_link": "true"},
        body=payload,
    )
    result = data.get("result")
    return result if isinstance(result, dict) else {}


def delete_record(
    client: ServiceNowOAuthClient,
    table: str,
    sys_id: str,
) -> None:
    """Delete a ServiceNow record by sys_id via DELETE Table API."""
    client.request_json("DELETE", f"/api/now/table/{table}/{sys_id}")


def create_relationship(
    client: ServiceNowOAuthClient,
    parent_id: str,
    child_id: str,
    type_sys_id: str,
) -> dict[str, Any]:
    """Create a cmdb_rel_ci relationship via POST Table API."""
    return create_record(
        client,
        "cmdb_rel_ci",
        {"parent": parent_id, "child": child_id, "type": type_sys_id},
    )


def delete_relationship(
    client: ServiceNowOAuthClient,
    rel_sys_id: str,
) -> None:
    """Delete a cmdb_rel_ci relationship by sys_id via DELETE Table API."""
    delete_record(client, "cmdb_rel_ci", rel_sys_id)


def find_matching_relationships(
    client: ServiceNowOAuthClient,
    parent_id: str,
    child_id: str,
    type_sys_id: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Search existing cmdb_rel_ci relationships for a parent/child pair (and optional type)."""
    parts = [f"parent={parent_id}", f"child={child_id}"]
    if type_sys_id:
        parts.append(f"type={type_sys_id}")
    data, _ = client.request_json(
        "GET",
        "/api/now/table/cmdb_rel_ci",
        {
            "sysparm_query": "^".join(parts) + "^ORDERBYsys_id",
            "sysparm_fields": "sys_id,parent,child,type",
            "sysparm_display_value": "all",
            "sysparm_exclude_reference_link": "true",
            "sysparm_limit": str(limit),
            "sysparm_no_count": "true",
        },
    )
    return list(data.get("result") or [])


def find_ci_relationships(
    client: ServiceNowOAuthClient,
    ci_sys_id: str,
    limit: int = 200,
) -> list[dict[str, Any]]:
    """Search all cmdb_rel_ci relationships attached to a CI."""
    data, _ = client.request_json(
        "GET",
        "/api/now/table/cmdb_rel_ci",
        {
            "sysparm_query": f"parent={ci_sys_id}^ORchild={ci_sys_id}^ORDERBYsys_id",
            "sysparm_fields": "sys_id,parent,child,type,parent.sys_class_name,child.sys_class_name",
            "sysparm_display_value": "all",
            "sysparm_exclude_reference_link": "true",
            "sysparm_limit": str(limit),
            "sysparm_no_count": "true",
        },
    )
    return list(data.get("result") or [])


def find_live_open_tasks_for_ci(
    client: ServiceNowOAuthClient,
    ci_sys_id: str,
    limit: int = 5,
) -> list[dict[str, str]]:
    """Check live whether open tickets (active=true) exist for this CI."""
    seen: dict[str, dict[str, str]] = {}
    for field_name in ("cmdb_ci", "business_service", "service_offering"):
        try:
            data, _ = client.request_json(
                "GET",
                "/api/now/table/task",
                {
                    "sysparm_query": f"active=true^{field_name}={ci_sys_id}^ORDERBYDESCsys_updated_on",
                    "sysparm_fields": "sys_id,number,sys_class_name,sys_updated_on",
                    "sysparm_display_value": "all",
                    "sysparm_exclude_reference_link": "true",
                    "sysparm_limit": str(limit),
                    "sysparm_no_count": "true",
                },
            )
        except Exception:
            continue
        for rec in data.get("result") or []:
            _, t_id = _extract_field(rec, "sys_id")
            if not t_id or t_id in seen:
                continue
            num_dv, _ = _extract_field(rec, "number")
            cls_dv, cls_rv = _extract_field(rec, "sys_class_name")
            upd_dv, upd_rv = _extract_field(rec, "sys_updated_on")
            seen[t_id] = {
                "sys_id": t_id,
                "number": _normalize_spaces(num_dv),
                "sys_class_name": _normalize_spaces(cls_dv or cls_rv),
                "sys_updated_on": _normalize_spaces(upd_rv or upd_dv),
            }
    return list(seen.values())[:limit]


def find_live_active_relationships_for_ci(
    client: ServiceNowOAuthClient,
    ci_sys_id: str,
    limit: int = 20,
) -> list[dict[str, str]]:
    """Check live for cmdb_rel_ci relationships pointing to non-Retired CIs."""
    results: list[dict[str, str]] = []
    seen: set[str] = set()
    for role_field, other_field in (("parent", "child"), ("child", "parent")):
        try:
            data, _ = client.request_json(
                "GET",
                "/api/now/table/cmdb_rel_ci",
                {
                    "sysparm_query": f"{role_field}={ci_sys_id}^ORDERBYsys_id",
                    "sysparm_fields": f"sys_id,parent,child,type,{other_field}.operational_status",
                    "sysparm_display_value": "all",
                    "sysparm_exclude_reference_link": "true",
                    "sysparm_limit": str(limit),
                    "sysparm_no_count": "true",
                },
            )
        except Exception:
            try:
                data, _ = client.request_json(
                    "GET",
                    "/api/now/table/cmdb_rel_ci",
                    {
                        "sysparm_query": f"{role_field}={ci_sys_id}^ORDERBYsys_id",
                        "sysparm_fields": "sys_id,parent,child,type",
                        "sysparm_display_value": "all",
                        "sysparm_exclude_reference_link": "true",
                        "sysparm_limit": str(limit),
                        "sysparm_no_count": "true",
                    },
                )
            except Exception:
                continue

        for rec in data.get("result") or []:
            _, r_id = _extract_field(rec, "sys_id")
            if not r_id or r_id in seen:
                continue
            other_dv, other_id = _extract_field(rec, other_field)
            op_dv, op_rv = _extract_field(rec, f"{other_field}.operational_status")
            if op_rv.strip() == "6" or op_dv.strip().lower() == "retired":
                continue
            seen.add(r_id)
            t_dv, _ = _extract_field(rec, "type")
            results.append(
                {
                    "rel_sys_id": r_id,
                    "other_sys_id": other_id,
                    "other_name": _normalize_spaces(other_dv or other_id),
                    "type": _normalize_spaces(t_dv),
                }
            )
    return results[:limit]


def collect_unified_servicenow_data(
    client: ServiceNowOAuthClient,
    enabled_checks: set[str],
    relations_model: dict[str, Any] | None = None,
    duplicates_kb: dict[str, Any] | None = None,
    unused_config: dict[str, Any] | None = None,
    *,
    include_end_user: bool = False,
    explicit_classes: list[str] | None = None,
    exclude_classes: list[str] | None = None,
    extra_query: str = "",
    dup_include_retired: bool = False,
    dup_check_relations: bool = True,
    rel_fetch_mode: str = "auto",
    inactive_days: int = 365,
    ticket_mode: str = "auto",
    workers: int = 4,
    page_size: int = 2000,
    logger: ProgressLogger | None = None,
) -> dict[str, Any]:
    """Shared ServiceNow collection: 1 CI pass, 1 cmdb_rel_ci pass, and tickets only if unused is enabled."""
    log = logger or ProgressLogger(quiet=False)
    warnings: list[str] = []
    retired_raw = str((relations_model or {}).get("retired_operational_status_raw", "6"))

    log.log("Step 1/4: Reading CMDB class hierarchy (sys_db_object) and relationship types...")
    hierarchy, hier_warnings = fetch_cmdb_class_hierarchy(client, page_size=min(page_size, 1000), logger=log)
    warnings.extend(hier_warnings)
    ancestors_map = build_class_ancestors(hierarchy)

    rel_types: dict[str, dict[str, str]] = {}
    rel_types_by_id: dict[str, str] = {}
    need_rels = (
        ("relations" in enabled_checks)
        or ("unused" in enabled_checks)
        or ("duplicates" in enabled_checks and dup_check_relations)
    )
    if need_rels:
        try:
            rel_types = fetch_relationship_types(client, page_size=min(page_size, 1000))
            rel_types_by_id = {v["sys_id"]: v["name"] for v in rel_types.values() if v.get("sys_id")}
        except Exception as exc:
            warnings.append(f"Unable to load cmdb_rel_type ({exc}).")

    all_cis_by_id: dict[str, dict[str, Any]] = {}
    unused_scope_ids: list[str] = []
    unused_meta: dict[str, Any] = {}

    log.log("Step 2/4: Shared CI extraction (cmdb_ci)...")
    if "unused" in enabled_checks:
        cfg = unused_config or {}
        resolved_explicit = resolve_explicit_classes(hierarchy, explicit_classes)
        excluded_classes = compute_excluded_classes(
            hierarchy=hierarchy,
            config=cfg,
            extra_exclude=exclude_classes,
            include_end_user=include_end_user,
        )
        unused_rows, unused_meta = fetch_non_retired_cis(
            client=client,
            excluded_classes=excluded_classes,
            explicit_classes=resolved_explicit,
            extra_query=extra_query,
            page_size=page_size,
            logger=log,
            retired_raw=retired_raw,
        )
        for ci in unused_rows:
            all_cis_by_id[ci["sys_id"]] = ci
            unused_scope_ids.append(ci["sys_id"])

        # If --classes / --exclude-classes / --extra-query filtered unused, ensure active CIs
        # needed by relations or duplicates are still loaded in all_cis_by_id
        filtered_unused = bool(resolved_explicit or exclude_classes or extra_query.strip())
        if filtered_unused and "relations" in enabled_checks and relations_model:
            for ci in _fetch_model_tables_cis(client, relations_model, only_retired=False, page_size=page_size, logger=log):
                existing = all_cis_by_id.get(ci["sys_id"])
                if existing is None:
                    all_cis_by_id[ci["sys_id"]] = ci
                elif not existing.get("logical_class") and ci.get("logical_class"):
                    existing["logical_class"] = ci["logical_class"]
                    existing["logical_label"] = ci["logical_label"]
        if filtered_unused and "duplicates" in enabled_checks and duplicates_kb:
            scope_labels = list(duplicates_kb.get("scope_classes") or [])
            dup_classes = _resolve_duplicate_class_names(hierarchy, scope_labels)
            dup_recs, _ = _paginate_table(
                client=client,
                table="cmdb_ci",
                query=f"sys_class_nameIN{','.join(dup_classes)}^operational_status!={retired_raw}",
                fields=CMDB_CI_FIELDS,
                page_size=page_size,
                display_value="all",
                use_keyset=True,
                label="cmdb_ci(duplicates)",
                logger=log,
            )
            for rec in dup_recs:
                ci = _normalize_ci_record(rec, client.fqdn, retired_raw=retired_raw)
                if ci and ci["sys_id"] not in all_cis_by_id:
                    all_cis_by_id[ci["sys_id"]] = ci
    else:
        # Unused disabled: only load classes needed for relations and/or duplicates
        if "relations" in enabled_checks and relations_model:
            for ci in _fetch_model_tables_cis(client, relations_model, only_retired=False, page_size=page_size, logger=log):
                all_cis_by_id[ci["sys_id"]] = ci
        if "duplicates" in enabled_checks and duplicates_kb:
            scope_labels = list(duplicates_kb.get("scope_classes") or [])
            dup_classes = _resolve_duplicate_class_names(hierarchy, scope_labels, explicit_classes=explicit_classes)
            q_parts = [f"sys_class_nameIN{','.join(dup_classes)}"]
            if not dup_include_retired:
                q_parts.append(f"operational_status!={retired_raw}")
            if extra_query.strip():
                q_parts.append(extra_query.strip())
            dup_recs, _ = _paginate_table(
                client=client,
                table="cmdb_ci",
                query="^".join(q_parts),
                fields=CMDB_CI_FIELDS,
                page_size=page_size,
                display_value="all",
                use_keyset=True,
                label="cmdb_ci(duplicates)",
                logger=log,
            )
            for rec in dup_recs:
                ci = _normalize_ci_record(rec, client.fqdn, retired_raw=retired_raw)
                if ci and ci["sys_id"] not in all_cis_by_id:
                    all_cis_by_id[ci["sys_id"]] = ci

    # Retired CIs for the relations axis (always needed to detect LC-*-RET)
    if "relations" in enabled_checks and relations_model:
        # If unused was active (or only active CIs were loaded), load Retired CIs from the 7 model tables
        if "unused" in enabled_checks:
            for ci in _fetch_model_tables_cis(client, relations_model, only_retired=True, page_size=page_size, logger=log):
                existing = all_cis_by_id.get(ci["sys_id"])
                if existing is None:
                    all_cis_by_id[ci["sys_id"]] = ci
                elif not existing.get("logical_class") and ci.get("logical_class"):
                    existing["logical_class"] = ci["logical_class"]
                    existing["logical_label"] = ci["logical_label"]
        # If sys_db_object was empty and unused was active, enforce logical_class tagging via the 7 tables
        if not hierarchy and "unused" in enabled_checks:
            for ci in _fetch_model_tables_cis(client, relations_model, only_retired=False, page_size=page_size, logger=log):
                existing = all_cis_by_id.get(ci["sys_id"])
                if existing is None:
                    all_cis_by_id[ci["sys_id"]] = ci
                else:
                    existing["logical_class"] = ci["logical_class"]
                    existing["logical_label"] = ci["logical_label"]

    # Retired CIs if duplicates is active with --include-retired (and not yet covered)
    if "duplicates" in enabled_checks and dup_include_retired and duplicates_kb and "unused" in enabled_checks:
        scope_labels = list(duplicates_kb.get("scope_classes") or [])
        dup_classes = _resolve_duplicate_class_names(hierarchy, scope_labels)
        ret_dup_recs, _ = _paginate_table(
            client=client,
            table="cmdb_ci",
            query=f"sys_class_nameIN{','.join(dup_classes)}^operational_status={retired_raw}",
            fields=CMDB_CI_FIELDS,
            page_size=page_size,
            display_value="all",
            use_keyset=True,
            label="cmdb_ci(dup-retired)",
            logger=log,
        )
        for rec in ret_dup_recs:
            ci = _normalize_ci_record(rec, client.fqdn, retired_raw=retired_raw)
            if ci and ci["sys_id"] not in all_cis_by_id:
                all_cis_by_id[ci["sys_id"]] = ci

    if "relations" in enabled_checks and relations_model:
        warnings.extend(
            _enrich_model_extra_fields_and_refs(
                client=client,
                all_cis_by_id=all_cis_by_id,
                relations_model=relations_model,
                page_size=page_size,
                logger=log,
                fetch_tables=("unused" in enabled_checks),
            )
        )

    assign_logical_classes(all_cis_by_id, relations_model, ancestors_map)

    if "relations" in enabled_checks and relations_model:
        warnings.extend(
            _enrich_support_group_assignability(
                client, all_cis_by_id, relations_model, page_size=page_size, logger=log
            )
        )

    relationships: list[dict[str, Any]] = []
    rel_meta: dict[str, Any] = {"fetch_mode": "skipped", "kept_relations": 0, "warnings": []}
    if need_rels:
        log.log("Step 3/4: Shared relationship extraction (cmdb_rel_ci)...")
        relationships, rel_meta = fetch_unified_relationships(
            client=client,
            cis_by_id=all_cis_by_id,
            mode=rel_fetch_mode,
            page_size=page_size,
            workers=workers,
            rel_types_by_id=rel_types_by_id,
            logger=log,
        )
        warnings.extend(rel_meta.get("warnings") or [])
    else:
        log.log("Step 3/4: cmdb_rel_ci relationships not required by selected checks (skipped).")

    ticket_activity: dict[str, list[dict[str, Any]]] = {}
    ticket_meta: dict[str, Any] = {"warnings": [], "channel_counts": {}, "unique_ci_task_pairs": 0, "ticket_mode_used": "skipped"}
    if "unused" in enabled_checks:
        now_utc = datetime.datetime.now(datetime.timezone.utc)
        cutoff_dt = now_utc - datetime.timedelta(days=inactive_days)
        cutoff_str = cutoff_dt.strftime("%Y-%m-%d %H:%M:%S")
        log.log(f"Step 4/4: Collecting ticket activity since {cutoff_str} UTC ({inactive_days}d)...")
        ticket_activity, ticket_meta = fetch_extended_ticket_activity(
            client=client,
            scoped_sys_ids=unused_scope_ids,
            cutoff_utc_str=cutoff_str,
            page_size=page_size,
            ticket_mode=ticket_mode,
            workers=workers,
            logger=log,
        )
        warnings.extend(ticket_meta.get("warnings") or [])
    else:
        log.log("Step 4/4: Ticket collection skipped ('unused' check not enabled).")

    return {
        "source": "servicenow",
        "fqdn": client.fqdn,
        "captured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "enabled_checks": sorted(enabled_checks),
        "class_hierarchy": hierarchy,
        "ancestors_map": ancestors_map,
        "rel_types": rel_types,
        "cis_by_id": all_cis_by_id,
        "unused_scope_ids": unused_scope_ids,
        "relationships": relationships,
        "ticket_activity": ticket_activity,
        "ticket_meta": ticket_meta,
        "historical_stats": {},
        "last_tickets": {},
        "meta": {
            "total_cis": len(all_cis_by_id),
            "active_cis": sum(1 for c in all_cis_by_id.values() if not c.get("is_retired")),
            "retired_cis": sum(1 for c in all_cis_by_id.values() if c.get("is_retired")),
            "unused_scope_count": len(unused_scope_ids),
            "unused_meta": unused_meta,
            "rel_meta": rel_meta,
            "warnings": warnings,
        },
    }


def save_unified_snapshot(collected: dict[str, Any], out_path: Path) -> None:
    """Save the unified JSON snapshot for offline replay."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": 1,
        "captured_at": collected.get("captured_at") or datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "source": "snapshot",
        "fqdn": collected.get("fqdn", ""),
        "enabled_checks": collected.get("enabled_checks", []),
        "meta": collected.get("meta", {}),
        "class_hierarchy": collected.get("class_hierarchy", {}),
        "rel_types": collected.get("rel_types", {}),
        "cis_by_id": collected.get("cis_by_id", {}),
        "unused_scope_ids": collected.get("unused_scope_ids", []),
        "relationships": collected.get("relationships", []),
        "ticket_activity": collected.get("ticket_activity", {}),
        "ticket_meta": collected.get("ticket_meta", {}),
        "historical_stats": collected.get("historical_stats", {}),
        "last_tickets": collected.get("last_tickets", {}),
    }
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def load_unified_snapshot(snapshot_path: Path, relations_model: dict[str, Any] | None = None) -> dict[str, Any]:
    """Reload a unified JSON snapshot for offline execution."""
    if not snapshot_path.exists():
        raise FileNotFoundError(f"Unified snapshot not found: {snapshot_path}")
    data = json.loads(snapshot_path.read_text(encoding="utf-8"))
    hierarchy = data.get("class_hierarchy") or {}
    ancestors_map = build_class_ancestors(hierarchy)
    cis_raw = data.get("cis_by_id")
    if isinstance(cis_raw, list):
        cis_by_id = {str(c["sys_id"]): c for c in cis_raw if isinstance(c, dict) and c.get("sys_id")}
    elif isinstance(cis_raw, dict):
        cis_by_id = dict(cis_raw)
    else:
        cis_by_id = {}

    if relations_model:
        assign_logical_classes(cis_by_id, relations_model, ancestors_map)

    unused_scope_ids = list(data.get("unused_scope_ids") or [])
    if not unused_scope_ids:
        unused_scope_ids = [sid for sid, ci in cis_by_id.items() if not ci.get("is_retired")]

    meta = dict(data.get("meta") or {})
    meta["source"] = "snapshot"
    meta["snapshot_path"] = str(snapshot_path)

    return {
        "source": "snapshot",
        "fqdn": data.get("fqdn", ""),
        "captured_at": data.get("captured_at", ""),
        "enabled_checks": data.get("enabled_checks", []),
        "class_hierarchy": hierarchy,
        "ancestors_map": ancestors_map,
        "rel_types": data.get("rel_types") or {},
        "cis_by_id": cis_by_id,
        "unused_scope_ids": unused_scope_ids,
        "relationships": list(data.get("relationships") or []),
        "ticket_activity": data.get("ticket_activity") or {},
        "ticket_meta": data.get("ticket_meta") or {},
        "historical_stats": data.get("historical_stats") or {},
        "last_tickets": data.get("last_tickets") or {},
        "meta": meta,
    }
