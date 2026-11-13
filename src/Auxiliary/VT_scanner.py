#!/usr/bin/env python3
"""Scan files with VirusTotal and export cached results to Excel.

The free tier allows four requests per minute. Results are cached by SHA-256.
"""

import argparse
import hashlib
import json
import os
import sqlite3
import time
import traceback
from collections import Counter
from datetime import datetime, timezone
from openpyxl import Workbook, load_workbook
from openpyxl.styles import Font, PatternFill, Alignment

import requests
from dotenv import load_dotenv

H = "https://www.virustotal.com/api/v3"
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DB = os.path.join(PROJECT_ROOT, "vt_results.db")
EXE_EXTS = {".exe", ".dll", ".sys"}
DEFAULT_XLSX = os.path.join(PROJECT_ROOT, "Results", "comparisons.xlsx")

# Rate limiting
class VTThrottle:
    """Limit requests to the VirusTotal free-tier rate."""
    MIN_INTERVAL = 16.0

    def __init__(self):
        self._last = 0.0

    def wait(self, interval=None):
        interval = self.MIN_INTERVAL if interval is None else interval
        now = time.time()
        delta = now - self._last
        if delta < interval:
            time.sleep(interval - delta)
        self._last = time.time()

throttle = VTThrottle()


def vt_request(method, url, api_key, interval=16.0, max_retries=10,
               allow_404=False, **kw):
    """Make a rate-limited VT request, retrying transient failures."""
    headers = dict(kw.pop("headers", {}))
    headers["x-apikey"] = api_key
    attempt = 0
    while True:
        attempt += 1
        throttle.wait(interval)
        try:
            response = requests.request(
                method, url, headers=headers, timeout=120, **kw
            )
        except requests.exceptions.RequestException as exc:
            if attempt > max_retries:
                raise RuntimeError(
                    f"{method} {url} failed after {attempt} attempts: {exc}"
                ) from exc
            wait = min(60, 5 * attempt)
            print(f"  [network error] {exc} -- retry {attempt}/{max_retries} in {wait}s")
            time.sleep(wait)
            continue

        if allow_404 and response.status_code == 404:
            return response
        if response.status_code < 400:
            return response
        if 400 <= response.status_code < 500 and response.status_code not in (408, 429):
            raise RuntimeError(
                f"{method} {url} failed with HTTP {response.status_code}: "
                f"{response.text[:200]!r}"
            )
        if attempt > max_retries:
            raise RuntimeError(
                f"{method} {url} failed after {attempt} attempts "
                f"(HTTP {response.status_code}: {response.text[:200]!r})"
            )
        if response.status_code == 429:
            retry_after = response.headers.get("Retry-After")
            try:
                wait = min(120, float(retry_after)) if retry_after else min(60, interval * 2)
            except ValueError:
                wait = min(60, interval * 2)
        else:
            wait = min(30, 3 * attempt)
        print(f"  [HTTP {response.status_code}] retry {attempt}/{max_retries} in {wait:g}s")
        time.sleep(wait)

# Storage
def _db():
    con = sqlite3.connect(DB)
    # Add the filename column when opening a database created by older versions.
    con.execute("""CREATE TABLE IF NOT EXISTS scans (
        sha256 TEXT PRIMARY KEY, detection_count INTEGER,
        engines_total INTEGER, detections_json TEXT, scan_date TEXT,
        file_name TEXT, file_report_json TEXT, unique_ttps_json TEXT,
        ttp_rows_json TEXT, file_path TEXT)""")
    cols = [r[1] for r in con.execute("PRAGMA table_info(scans)").fetchall()]
    migrations = {
        "file_name": "TEXT",
        "file_report_json": "TEXT",
        "unique_ttps_json": "TEXT",
        "ttp_rows_json": "TEXT",
        "file_path": "TEXT",
    }
    for column, column_type in migrations.items():
        if column not in cols:
            con.execute(f"ALTER TABLE scans ADD COLUMN {column} {column_type}")
        con.commit()
    return con


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _save(con, j, file_name=None, file_path=None,
          unique_ttps=None, ttp_rows=None):
    data = j.get("data", {})
    attrs = data.get("attributes", {})
    stats = attrs.get("last_analysis_stats", {}) or {}
    results = attrs.get("last_analysis_results", {}) or {}
    scan_date = datetime.fromtimestamp(
        attrs.get("last_analysis_date", time.time()), tz=timezone.utc
    ).isoformat()
    con.execute(
        """INSERT OR REPLACE INTO scans
        (sha256, detection_count, engines_total, detections_json, scan_date,
         file_name, file_report_json, unique_ttps_json, ttp_rows_json, file_path)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            data.get("id", ""),
            stats.get("malicious", 0),
            sum(stats.values()),
            json.dumps({
                "last_analysis_stats": stats,
                "last_analysis_results": results,
            }),
            scan_date,
            file_name,
            json.dumps(j),
            json.dumps(unique_ttps or []),
            json.dumps(ttp_rows or []),
            file_path,
        ),
    )

# Scanning
def vt_lookup_existing_report(sha256, api_key, interval, max_retries):
    response = vt_request(
        "GET", f"{H}/files/{sha256}", api_key, interval, max_retries,
        allow_404=True,
    )
    return None if response.status_code == 404 else response.json()["data"]


def vt_request_rescan(sha256, api_key, interval, max_retries):
    response = vt_request(
        "POST", f"{H}/files/{sha256}/analyse", api_key, interval, max_retries
    )
    return response.json()["data"]["id"]


def vt_upload_file(path, api_key, interval, max_retries):
    size = os.path.getsize(path)
    if size > 32 * 1024 * 1024:
        response = vt_request(
            "GET", f"{H}/files/upload_url", api_key, interval, max_retries
        )
        upload_url = response.json()["data"]
    else:
        upload_url = f"{H}/files"
    with open(path, "rb") as file_handle:
        response = vt_request(
            "POST", upload_url, api_key, interval, max_retries,
            files={"file": (os.path.basename(path), file_handle)},
        )
    return response.json()["data"]["id"]


def vt_poll_analysis(analysis_id, api_key, interval, max_retries,
                    poll_interval, max_wait):
    start = time.time()
    while True:
        response = vt_request(
            "GET", f"{H}/analyses/{analysis_id}", api_key,
            interval, max_retries,
        )
        data = response.json()["data"]
        if data.get("attributes", {}).get("status") == "completed":
            return data
        if time.time() - start > max_wait:
            raise TimeoutError(
                f"Analysis {analysis_id} did not complete within {max_wait}s"
            )
        print(f"  status={data.get('attributes', {}).get('status', 'unknown')}; "
              f"waiting {poll_interval}s...")
        time.sleep(poll_interval)


def vt_get_mitre_ttps(sha256, api_key, interval, max_retries):
    """Fetch behavior techniques, deduplicated by technique ID."""
    response = vt_request(
        "GET", f"{H}/files/{sha256}/behaviour_mitre_trees", api_key,
        interval, max_retries, allow_404=True,
    )
    if response.status_code == 404:
        return [], []
    payload = response.json().get("data", {}) or {}
    rows = []
    unique = {}
    for sandbox, sandbox_data in payload.items():
        for tactic in sandbox_data.get("tactics", []) or []:
            for technique in tactic.get("techniques", []) or []:
                tech_id = technique.get("id", "")
                tech_name = technique.get("name", "")
                if tech_id:
                    unique.setdefault(tech_id, tech_name)
                rows.append({
                    "sandbox": sandbox,
                    "tactic_id": tactic.get("id", ""),
                    "tactic_name": tactic.get("name", ""),
                    "technique_id": tech_id,
                    "technique_name": tech_name,
                    "signature": technique.get("signature_description", ""),
                })
    return sorted(unique.items()), rows


def scan_file(path, api_key, max_poll=None, poll_interval=None,
              interval=None, max_retries=None, force_rescan=False):
    """Scan or reuse a report; return malicious detections for pipeline callers."""
    max_poll = float(max_poll if max_poll is not None
                     else os.environ.get("VT_MAX_WAIT", 600))
    poll_interval = float(poll_interval if poll_interval is not None
                          else os.environ.get("VT_POLL_INTERVAL", 20))
    interval = float(interval if interval is not None
                     else os.environ.get("VT_RATE_LIMIT_INTERVAL", 16))
    max_retries = int(max_retries if max_retries is not None
                      else os.environ.get("VT_MAX_RETRIES", 10))
    sha = sha256_of(path)
    fname = os.path.basename(path)
    file_path = os.path.abspath(path)
    _db().close()

    with sqlite3.connect(DB) as con:
        con.row_factory = sqlite3.Row
        cached = con.execute(
            "SELECT * FROM scans WHERE sha256=?", (sha,)
        ).fetchone()
        if cached and not force_rescan:
            if (cached["file_report_json"] is not None
                    and cached["unique_ttps_json"] is not None
                    and cached["ttp_rows_json"] is not None):
                print(f"  cached: {sha[:16]}... -> "
                      f"{cached['detection_count']}/{cached['engines_total']} detections")
                return cached["detection_count"]
            print(f"  refreshing legacy cache details for {sha[:16]}...")
            file_data = vt_lookup_existing_report(
                sha, api_key, interval, max_retries
            )
            if file_data is None:
                print("  VirusTotal no longer has this report; using cached detections")
                return cached["detection_count"]
            unique_ttps, ttp_rows = vt_get_mitre_ttps(
                sha, api_key, interval, max_retries
            )
            _save(
                con, {"data": file_data}, file_name=fname,
                file_path=file_path, unique_ttps=unique_ttps,
                ttp_rows=ttp_rows,
            )
            con.commit()
            return file_data.get("attributes", {}).get(
                "last_analysis_stats", {}
            ).get("malicious", cached["detection_count"])

        file_data = vt_lookup_existing_report(sha, api_key, interval, max_retries)
        if file_data is not None and force_rescan:
            print(f"  requesting rescan for {sha[:16]}...")
            analysis_id = vt_request_rescan(sha, api_key, interval, max_retries)
            file_data = None
        elif file_data is None:
            print(f"  submitting {fname} to VirusTotal...")
            analysis_id = vt_upload_file(path, api_key, interval, max_retries)
            file_data = None
        else:
            print(f"  found existing VT report for {sha[:16]}..., reusing it")
            analysis_id = None

        if analysis_id is not None:
            print("  waiting for analysis to complete...")
            vt_poll_analysis(
                analysis_id, api_key, interval, max_retries,
                poll_interval, max_poll,
            )
            file_data = vt_lookup_existing_report(
                sha, api_key, interval, max_retries
            )
            if file_data is None:
                raise RuntimeError(
                    f"VirusTotal completed analysis but has no report for {sha}"
                )

        report = {"data": file_data}
        unique_ttps, ttp_rows = vt_get_mitre_ttps(
            sha, api_key, interval, max_retries
        )
        _save(
            con, report, file_name=fname, file_path=file_path,
            unique_ttps=unique_ttps, ttp_rows=ttp_rows,
        )
        con.commit()
        detections = (file_data.get("attributes", {})
                      .get("last_analysis_stats", {})
                      .get("malicious", 0))
        print(f"  complete: {sha[:16]}... -> {detections} malicious detections; "
              f"{len(unique_ttps)} unique TTP(s)")
        return detections


def report():
    con = _db()
    rows = con.execute("SELECT sha256, detection_count, engines_total, "
                       "scan_date, file_name FROM scans "
                       "ORDER BY scan_date").fetchall()
    print(f"\n{'sha256':<20} {'det':>5} {'eng':>5}  {'name':<28} scan_date")
    print("-" * 90)
    for sha, det, total, date, name in rows:
        print(f"{sha[:18]}... {det:>5}/{total:<3}  {name or '?':<28} {date}")
    print(f"\n{len(rows)} cached result(s) in {DB}")

# CLI helpers
def collect_files(target, scan_all_exts):
    if os.path.isfile(target):
        return [target]
    out = []
    for root, _, files in os.walk(target):
        for f in sorted(files):
            p = os.path.join(root, f)
            if scan_all_exts or os.path.splitext(f)[1].lower() in EXE_EXTS:
                out.append(p)
    return out


def _write_detailed_vt_sheets(workbook, con):
    """Refresh detailed VirusTotal sheets without disturbing pipeline sheets."""
    sheet_specs = (
        ("VirusTotal Summary", [
            "File Name", "File Path", "SHA256", "MD5", "File Size (bytes)",
            "Detection Ratio", "Malicious", "Suspicious", "Undetected",
            "Harmless", "Timeout", "Total Engines", "TTP Count", "TTP Names",
            "First Submission Date", "Last Analysis Date", "VirusTotal Link",
        ]),
        ("VT Engine Results", [
            "File Name", "File Path", "SHA256", "Engine Name", "Category",
            "Result", "Method", "Engine Version",
        ]),
        ("VT TTPs", [
            "File Name", "File Path", "SHA256", "Sandbox", "Tactic ID",
            "Tactic Name", "Technique ID", "Technique Name",
            "Signature Description",
        ]),
        ("VT Unique TTPs", [
            "File Name", "File Path", "SHA256", "Technique ID", "Technique Name",
        ]),
    )
    sheets = {}
    for title, headers in sheet_specs:
        if title in workbook.sheetnames:
            del workbook[title]
        sheet = workbook.create_sheet(title)
        sheet.append(headers)
        for cell in sheet[1]:
            cell.font = Font(bold=True)
            cell.fill = PatternFill("solid", fgColor="DDDDDD")
            cell.alignment = Alignment(wrap_text=True, vertical="top")
        sheet.freeze_panes = "A2"
        sheets[title] = sheet

    rows = con.execute(
        """SELECT sha256, detections_json, scan_date, file_name,
                  file_report_json, unique_ttps_json, ttp_rows_json, file_path
           FROM scans ORDER BY scan_date"""
    ).fetchall()
    for (sha, detections_json, scan_date, file_name, report_json,
         unique_json, ttps_json, file_path) in rows:
        report_data = json.loads(report_json) if report_json else {}
        attrs = report_data.get("data", {}).get("attributes", {})
        cached = json.loads(detections_json) if detections_json else {}
        stats = attrs.get("last_analysis_stats") or cached.get("last_analysis_stats", {})
        engines = attrs.get("last_analysis_results") or cached.get("last_analysis_results", {})
        stats = stats or {}
        engines = engines or {}
        unique_ttps = json.loads(unique_json) if unique_json else []
        ttp_rows = json.loads(ttps_json) if ttps_json else []
        fname = file_name or sha[:12] + ".bin"
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        harmless = stats.get("harmless", 0)
        timeout_count = stats.get("timeout", 0)
        total = sum(stats.values()) if stats else 0
        ratio = f"{malicious}/{total}" if total else "N/A"

        def date_string(value):
            if not value:
                return ""
            if isinstance(value, (int, float)):
                return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(value))
            return str(value)

        unique_ttps = [tuple(item) for item in unique_ttps]
        names = "; ".join(f"{tech_id} - {name}" for tech_id, name in unique_ttps)
        summary = sheets["VirusTotal Summary"]
        summary.append([
            fname, file_path or "", sha, attrs.get("md5", ""),
            attrs.get("size", ""), ratio, malicious, suspicious, undetected,
            harmless, timeout_count, total, len(unique_ttps), names,
            date_string(attrs.get("first_submission_date")),
            date_string(attrs.get("last_analysis_date") or scan_date),
            f"https://www.virustotal.com/gui/file/{sha}" if sha else "",
        ])
        for engine_name, info in sorted(engines.items()):
            sheets["VT Engine Results"].append([
                fname, file_path or "", sha, engine_name,
                info.get("category", ""), info.get("result", ""),
                info.get("method", ""), info.get("engine_version", ""),
            ])
        for ttp in ttp_rows:
            sheets["VT TTPs"].append([
                fname, file_path or "", sha, ttp.get("sandbox", ""),
                ttp.get("tactic_id", ""), ttp.get("tactic_name", ""),
                ttp.get("technique_id", ""), ttp.get("technique_name", ""),
                ttp.get("signature", ""),
            ])
        for tech_id, tech_name in unique_ttps:
            sheets["VT Unique TTPs"].append([
                fname, file_path or "", sha, tech_id, tech_name,
            ])

    for title, sheet in sheets.items():
        sheet.column_dimensions["A"].width = 28
        sheet.column_dimensions["B"].width = 50
        if title == "VirusTotal Summary":
            sheet.column_dimensions["N"].width = 60
        elif title == "VT TTPs":
            sheet.column_dimensions["I"].width = 50


def export_excel(xlsx_path=DEFAULT_XLSX,
                 manifest_path="variants/manifest.json",
                 baseline_sha=None):

    con = _db()
    rows = con.execute(
        "SELECT sha256, detection_count, engines_total, detections_json, "
        "scan_date, file_name FROM scans ORDER BY scan_date").fetchall()

    # Map scanned binaries to their variant metadata.
    prov = {}
    if manifest_path and os.path.isfile(manifest_path):
        with open(manifest_path, encoding="utf-8") as f:
            for v in json.load(f):
                exe = None
                for cand in ("linked.exe", "a.exe", "out.exe"):
                    p = os.path.join(v.get("dir", ""), cand)
                    if os.path.isfile(p):
                        exe = p
                        break
                if exe and os.path.isfile(exe):
                    prov[sha256_of(exe)] = {
                        "variant_id": v.get("id"),
                        "plan": " > ".join(v.get("plan", [])),
                        "n_techniques": len(v.get("plan", [])),
                        "subset_size": len(v.get("subset", [])),
                        "seed": v.get("seed"),
                        "dir": v.get("dir"),
                    }

    if os.path.exists(xlsx_path):
        wb = load_workbook(xlsx_path)
    else:
        wb = Workbook()

    variants_title = "Variants"
    counter = 1
    while variants_title in wb.sheetnames:
        variants_title = f"Variants_{counter}"
        counter += 1

    summary_title = "Summary"
    counter = 1
    while summary_title in wb.sheetnames:
        summary_title = f"Summary_{counter}"
        counter += 1

    # Add a new variants sheet without replacing previous exports.
    if len(wb.sheetnames) == 1 and wb.sheetnames[0] == "Sheet" and not os.path.exists(xlsx_path):
        ws = wb.active
        ws.title = variants_title
    else:
        ws = wb.create_sheet(title=variants_title)

    headers = [
        "File Name", "SHA256", "Detection Rate (%)", "Detections",
        "Engines Total", "Malicious", "Suspicious", "Undetected",
        "Delta vs Baseline (pp)", "Variant ID", "Plan (technique order)",
        "# Techniques", "Subset Size", "Seed", "Scan Date (UTC)",
        "Top Detection Names", "First Seen (days)",
    ]
    ws.append(headers)
    for c in ws[1]:
        c.font = Font(bold=True)
        c.fill = PatternFill("solid", fgColor="DDDDDD")
        c.alignment = Alignment(wrap_text=True, vertical="top")

    baseline_det = None
    enriched = []
    for sha, det, total, detj, date, db_name in rows:
        rec = json.loads(detj)
        # Support both the current and legacy cache formats.
        if "last_analysis_stats" in rec:
            rec = rec["last_analysis_results"]
        engines = rec.values() if isinstance(rec, dict) else []
        names = [e.get("result") for e in engines
                 if isinstance(e, dict) and e.get("result")]
        fam = Counter()
        for n in names:
            fam[" ".join(str(n).split()[:2])] += 1
        top_fams = "; ".join(f"{k} ({v})" for k, v in fam.most_common(5))
        days = None
        for e in engines:
            fd = e.get("first_seen") if isinstance(e, dict) else None
            if fd:
                try:
                    d = datetime.fromisoformat(fd.replace("Z", "+00:00"))
                    days = (datetime.now(timezone.utc) - d).days
                    break
                except Exception:
                    pass
        is_baseline = (baseline_sha and sha == baseline_sha)
        if is_baseline:
            baseline_det = det
        enriched.append((sha, det, total, rec, date, names, top_fams,
                         days, is_baseline, db_name))

    # Prefer the cached filename, then manifest metadata, then the hash.
    for (sha, det, total, rec, date, names, top_fams, days,
         is_baseline, db_name) in enriched:
        fname = (db_name
                 or os.path.basename(prov.get(sha, {}).get("dir", ""))
                 or sha[:12] + ".bin")

        # Reconstruct category totals from the per-engine results.
        n_malicious = sum(1 for e in rec.values()
                          if isinstance(e, dict)
                          and e.get("category") == "malicious")
        n_suspicious = sum(1 for e in rec.values()
                           if isinstance(e, dict)
                           and e.get("category") == "suspicious")
        n_undetected = sum(1 for e in rec.values()
                           if isinstance(e, dict)
                           and e.get("category") == "undetected")

        delta = (det - baseline_det) if baseline_det is not None else None
        ws.append([
            fname, sha,
            round(100.0 * det / total, 2) if total else None,
            det, total,
            n_malicious, n_suspicious, n_undetected,
            delta if delta is not None else "",
            prov.get(sha, {}).get("variant_id",
                                  "baseline" if is_baseline else ""),
            prov.get(sha, {}).get("plan", ""),
            prov.get(sha, {}).get("n_techniques", ""),
            prov.get(sha, {}).get("subset_size", ""),
            prov.get(sha, {}).get("seed", ""),
            date, top_fams, days,
        ])
    ws.column_dimensions["A"].width = 30
    ws.column_dimensions["B"].width = 68
    for col in ("C", "I"):
        ws.column_dimensions[col].width = 14
    ws.column_dimensions["K"].width = 46
    ws.column_dimensions["P"].width = 46
    ws.freeze_panes = "A2"

    # Summarize the baseline comparison and technique effects.
    ws2 = wb.create_sheet(title=summary_title)
    ws2.append(["Summary", ""])
    ws2["A1"].font = Font(bold=True, size=13)

    if baseline_det is not None:
        var_rows = [entry for entry in enriched if not entry[9]]
        dets = [entry[1] for entry in var_rows]
        rates = [100.0 * entry[1] / entry[2] if entry[2] else 0 for entry in var_rows]
        b_total = next((entry[2] for entry in enriched if entry[9]), 1)
        ws2.append(["Baseline detection",
                    f"{baseline_det} ({100.0 * baseline_det / (b_total or 1):.1f}%)"])
        if dets:
            ws2.append(["Variants scanned", len(dets)])
            ws2.append(["Mean variant detections",
                        round(sum(dets) / len(dets), 2)])
            ws2.append(["Mean detection rate (%)",
                        round(sum(rates) / len(rates), 2)])
            ws2.append(["Min / Max detections", f"{min(dets)} / {max(dets)}"])
            below = sum(1 for d in dets if d < baseline_det)
            ws2.append(["Variants below baseline",
                        f"{below} ({100.0 * below / len(dets):.1f}%)"
                        if dets else "0"])
            ws2.append(["Fully undetected (0 engines)",
                        sum(1 for d in dets if d == 0)])

    # Compare average detections for variants with and without each technique.
    ws2.append([])
    ws2.append(["Per-technique ablation", "mean detections WITH",
                "mean detections WITHOUT", "delta (pp)"])
    for c in ws2[ws2.max_row]:
        c.font = Font(bold=True)
    techniques = set()
    for p in prov.values():
        if p.get("plan"):
            techniques.update(t.strip() for t in p["plan"].split(">"))
    for t in sorted(techniques):
        with_t = [e[1] for e in enriched
                  if not e[9]
                  and t in prov.get(e[0], {}).get("plan", "")]
        without_t = [e[1] for e in enriched
                     if not e[9]
                     and t not in prov.get(e[0], {}).get("plan", "")]
        if with_t and without_t:
            mw = sum(with_t) / len(with_t)
            wo = sum(without_t) / len(without_t)
            ws2.append([t, round(mw, 2), round(wo, 2), round(wo - mw, 2)])

    os.makedirs(os.path.dirname(os.path.abspath(xlsx_path)), exist_ok=True)
    _write_detailed_vt_sheets(wb, con)
    wb.save(xlsx_path)
    con.close()
    print(f"Excel written: {xlsx_path} "
          f"({len(rows)} data row(s), "
          f"baseline={'yes' if baseline_det is not None else 'not provided'})")
    return xlsx_path

# ---------------------------------------------------------------- main
def _workbook_sha256s(path):
    if not os.path.isfile(path):
        return set()
    workbook = load_workbook(path, read_only=True, data_only=True)
    hashes = set()
    for title in ("VirusTotal Summary", "Summary"):
        if title not in workbook.sheetnames:
            continue
        sheet = workbook[title]
        headers = [cell.value for cell in sheet[1]]
        if "SHA256" not in headers:
            continue
        column = headers.index("SHA256") + 1
        hashes.update(
            sheet.cell(row=row, column=column).value
            for row in range(2, sheet.max_row + 1)
            if sheet.cell(row=row, column=column).value
        )
    workbook.close()
    return hashes


def main():
    ap = argparse.ArgumentParser(
        description="Submit executable files to VirusTotal and export detailed results."
    )
    ap.add_argument("path", nargs="?", help="directory or single file to scan")
    ap.add_argument("--api-key", default=os.environ.get("VT_API_KEY"),
                    help="VirusTotal API key (default: VT_API_KEY environment variable)")
    ap.add_argument("--output-file", default="virustotal_report.xlsx",
                    help="combined workbook to write or update")
    ap.add_argument("--rate-limit-interval", type=float, default=16.0,
                    help="minimum seconds between API requests (default: 16)")
    ap.add_argument("--poll-interval", type=float, default=20.0,
                    help="seconds between analysis status checks (default: 20)")
    ap.add_argument("--max-wait", type=float, default=600.0,
                    help="maximum seconds to wait for analysis (default: 600)")
    ap.add_argument("--max-retries", type=int, default=10,
                    help="extra retries for failed API requests (default: 10)")
    ap.add_argument("--all", action="store_true",
                    help="scan all files, not just .exe/.dll/.sys")
    ap.add_argument("--force-rescan", action="store_true",
                    help="request a new analysis even when VT already knows the hash")
    ap.add_argument("--skip-existing", action="store_true",
                    help="skip hashes already present in the output workbook")
    ap.add_argument("--dry-run", action="store_true",
                    help="list matching files without contacting VirusTotal")
    ap.add_argument("--report", action="store_true",
                    help="print cached results and exit")
    ap.add_argument("--excel", metavar="XLSX", nargs="?",
                    const=DEFAULT_XLSX,
                    help="export cached results to Excel and exit "
                         "(or after scanning, if a path is also given)")
    ap.add_argument("--baseline-sha",
                    help="sha256 of the unobfuscated rebuild (enables the "
                         "delta-vs-baseline column and Summary sheet)")
    ap.add_argument("--manifest", default="variants/manifest.json",
                    help="variants manifest for provenance join")
    args = ap.parse_args()

    output_file = args.excel or args.output_file

    # -- standalone modes: report / excel-only (no API key needed) --
    if args.report or (args.excel and not args.path):
        if args.report:
            report()
        if args.excel:
            export_excel(output_file, args.manifest, args.baseline_sha)
        return

    # -- scan mode: API key required --
    if not args.path:
        ap.error("path is required unless using --report or --excel")
    if not os.path.exists(args.path):
        ap.error(f"path does not exist: {args.path}")
    if not args.dry_run and not args.api_key:
        ap.error("No API key provided. Set VT_API_KEY or pass --api-key.")
    load_dotenv()
    api_key = args.api_key or os.environ.get("VT_API_KEY")

    files = collect_files(args.path, args.all)
    print(f"Found {len(files)} file(s) under {os.path.abspath(args.path)}")
    if args.dry_run:
        for file_path in files:
            print(file_path)
        return
    if not files:
        ap.error(f"no files found under {args.path}")

    ok = failed = 0
    already_done = _workbook_sha256s(output_file) if args.skip_existing else set()
    for i, p in enumerate(files, 1):
        print(f"[{i}/{len(files)}] {p}")
        try:
            if args.skip_existing:
                sha = sha256_of(p)
                if sha in already_done:
                    print(f"  [skip] already in {os.path.basename(output_file)}")
                    ok += 1
                    continue
            n = scan_file(
                p, api_key, max_poll=args.max_wait,
                poll_interval=args.poll_interval,
                interval=args.rate_limit_interval,
                max_retries=args.max_retries,
                force_rescan=args.force_rescan,
            )
            ok += n is not None
            failed += n is None
            if n is not None:
                already_done.add(sha256_of(p))
        except SystemExit:
            raise
        except Exception as e:
            print(f"  ERROR: {e}")
            traceback.print_exc()
            failed += 1

    print(f"\nDone: {ok} scanned/known, {failed} failed.")
    print(f"Results cached in {DB}.")
    export_excel(output_file, args.manifest, args.baseline_sha)
    if failed:
        print("Rerun the same command later; cached files are skipped "
              "automatically and pending ones are picked up.")

if __name__ == "__main__":
    main()