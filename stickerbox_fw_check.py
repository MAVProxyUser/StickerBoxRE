#!/usr/bin/env python3
"""
Stickerbox firmware checker / downloader (v2 - corrected)
==========================================================

Verified flow from firmware disassembly (proper Xtensa CALL decoding):

  OTA task (0x4202f95c) on "perform OTA update" command
    -> calls ota_check_versions (0x4202f6f0)
       which builds URL = base + "/firmware/latest"
       and calls OTA download fn (0x4202dc70) with that URL.

  OTA download fn (0x4202dc70):
    - receives URL as parameter
    - validates hostname is *.stickerbox.com / *staging.stickerbox.com
    - selects production or staging cert
    - internally calls a sub-helper (0x4202ee2c) that does its own GET on
      "/version" and parses JSON {latest_version, storage_version}
    - then performs esp_ota_begin / esp_ota_write on the response body

So the device hits THREE endpoints:
  1. base + "/version"               - JSON version probe (sub-helper)
  2. base + "/firmware/latest"       - main OTA URL
  3. base + "/firmware/storage.bin"  - LittleFS image (separate path)

The earlier claim that "/firmware/latest is a stub" was WRONG. The live
flow does call the real OTA download function with the /firmware/latest URL.
The "No updates available (stub implementation)" log lives in a different,
small function (0x4202dbbc) reachable from a separate "background check"
command path - not the boot-time OTA path.

Authorization:
  No Authorization header is set on any of these requests. Verified by
  searching all l32r references to the rodata "Authorization" string -
  the only refs are in ESP-IDF library code, never the firmware app code.

Usage:
  python stickerbox_fw_check.py probe              # safe HEAD+ranged GET probes
  python stickerbox_fw_check.py check              # GET /version, parse versions
  python stickerbox_fw_check.py download-firmware  # GET /firmware/latest as binary
  python stickerbox_fw_check.py download-storage   # GET /firmware/storage.bin
  python stickerbox_fw_check.py download-all       # everything to a directory
"""

import argparse
import hashlib
import json
import logging
import os
import sys
import time

import requests

API_BASE_PROD     = "https://api.stickerbox.com"
API_BASE_STAGING  = "https://api-staging.stickerbox.com"

PATH_VERSION      = "/version"
PATH_LATEST       = "/firmware/latest"
PATH_STORAGE      = "/firmware/storage.bin"

USER_AGENT        = "ESP32 HTTP Client/1.0"
EMBEDDED_FW_VER   = "0.0.20"

DEFAULT_CA_BUNDLE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                 "stickerbox_prod_ca.pem")

logging.basicConfig(
    level=logging.INFO,
    format="I (%(relativeCreated)6d) FW: %(message)s",
)
log = logging.getLogger("fw")


def make_session(verify):
    s = requests.Session()
    s.headers["User-Agent"] = USER_AGENT
    if verify is None:
        s.verify = True
    elif isinstance(verify, str) and os.path.exists(verify):
        s.verify = verify
    else:
        log.warning("CA bundle not found at %s; using OS trust store", verify)
        s.verify = True
    return s


def probe_endpoint(session, base, path):
    """Probe an endpoint with HEAD then a small ranged GET to peek at content.
    Does NOT download large bodies."""
    url = base + path
    info = {
        "url": url,
        "head_status": None,
        "head_content_type": None,
        "head_content_length": None,
        "get_status": None,
        "get_content_type": None,
        "get_first_bytes_hex": None,
        "get_looks_like": None,
        "redirected_to": None,
        "error": None,
    }
    log.info("Probing %s", url)

    try:
        r = session.head(url, timeout=20, allow_redirects=False)
        info["head_status"] = r.status_code
        info["head_content_type"] = r.headers.get("Content-Type")
        info["head_content_length"] = r.headers.get("Content-Length")
        if r.status_code in (301, 302, 303, 307, 308):
            info["redirected_to"] = r.headers.get("Location")
            log.info("  HEAD %d -> redirect to %s",
                     r.status_code, info["redirected_to"])
        else:
            log.info("  HEAD %d  Content-Type=%s  Content-Length=%s",
                     r.status_code, info["head_content_type"],
                     info["head_content_length"])
    except requests.RequestException as e:
        info["error"] = f"HEAD failed: {e}"
        log.warning("  HEAD failed: %s", e)

    try:
        r = session.get(
            url,
            headers={"Range": "bytes=0-255"},
            timeout=20,
            stream=True,
            allow_redirects=True,
        )
        info["get_status"] = r.status_code
        info["get_content_type"] = r.headers.get("Content-Type")
        first_bytes = b""
        for chunk in r.iter_content(chunk_size=256):
            first_bytes += chunk
            if len(first_bytes) >= 256:
                first_bytes = first_bytes[:256]
                break
        r.close()
        info["get_first_bytes_hex"] = first_bytes.hex()

        if first_bytes.startswith(b"\xE9"):
            info["get_looks_like"] = "ESP32 firmware image (magic 0xE9)"
        elif first_bytes.startswith(b"{") or first_bytes.startswith(b"["):
            info["get_looks_like"] = "JSON (likely)"
        elif b"<html" in first_bytes.lower() or b"<!doctype" in first_bytes.lower():
            info["get_looks_like"] = "HTML (probably an error page)"
        else:
            info["get_looks_like"] = "unknown binary"

        log.info("  GET %d  CT=%s  first-bytes-look-like: %s",
                 r.status_code, info["get_content_type"],
                 info["get_looks_like"])
        log.info("  First bytes (hex): %s", first_bytes[:64].hex())
    except requests.RequestException as e:
        info["error"] = f"GET failed: {e}"
        log.warning("  GET failed: %s", e)

    return info


def cmd_probe(args):
    api_base = API_BASE_STAGING if args.staging else API_BASE_PROD
    session = make_session(verify=None if args.no_pin else args.ca_bundle)

    paths = [PATH_VERSION, PATH_LATEST, PATH_STORAGE]
    results = {}
    for path in paths:
        results[path] = probe_endpoint(session, api_base, path)
        log.info("")

    print()
    print("=== Probe results ===")
    print(json.dumps(results, indent=2))
    print()
    print("=== Summary ===")
    for path, info in results.items():
        looks = info.get("get_looks_like") or "?"
        status = info.get("get_status")
        ct = info.get("get_content_type")
        print(f"  {path:30s} -> HTTP {status}, {ct}, {looks}")
    return 0


def check_versions(session, base, path=PATH_VERSION):
    url = base + path
    log.info("GET %s", url)
    try:
        r = session.get(url, timeout=30)
    except requests.RequestException as e:
        log.error("Request failed: %s", e)
        return None
    log.info("HTTP %d, %d bytes", r.status_code, len(r.content))
    if r.status_code != 200:
        log.warning("Non-200 from %s: %d", url, r.status_code)
        log.warning("Body (first 300 chars): %s", r.text[:300])
        return None
    try:
        data = r.json()
    except Exception as e:
        log.error("Failed to parse JSON: %s", e)
        log.error("Body (first 300 chars): %s", r.text[:300])
        return None
    log.info("Server response: %s", json.dumps(data, indent=2))
    return data


def cmd_check(args):
    api_base = API_BASE_STAGING if args.staging else API_BASE_PROD
    session = make_session(verify=None if args.no_pin else args.ca_bundle)

    info = check_versions(session, api_base, PATH_VERSION)
    if info is None:
        log.info("Falling back to %s", PATH_LATEST)
        info = check_versions(session, api_base, PATH_LATEST)
    if info is None:
        log.error("Both /version and /firmware/latest failed for JSON")
        return 1
    print()
    print("=== Server reports ===")
    if "latest_version" in info:
        print(f"  latest_version:  {info['latest_version']}")
    if "storage_version" in info:
        print(f"  storage_version: {info['storage_version']}")
    print(f"  device's embedded version: {EMBEDDED_FW_VER}")
    if info.get("latest_version") and info["latest_version"] != EMBEDDED_FW_VER:
        print(f"  -> Update available: {EMBEDDED_FW_VER} -> {info['latest_version']}")
    return 0


def stream_download(session, url, out_path, label="binary",
                    expect_magic=None, chunk_size=8192):
    log.info("Starting %s download from %s", label, url)
    t0 = time.time()
    sha = hashlib.sha256()
    bytes_total = None
    bytes_done = 0
    last_pct = -1
    first_byte = None

    try:
        with session.get(url, stream=True, timeout=120) as r:
            log.info("HTTP %d, Content-Type=%s, Content-Length=%s",
                     r.status_code,
                     r.headers.get("Content-Type"),
                     r.headers.get("Content-Length"))
            if r.status_code != 200:
                log.error("Server returned %d for %s", r.status_code, label)
                log.error("Body (first 300): %s", r.text[:300])
                return None
            cl = r.headers.get("Content-Length")
            try:
                bytes_total = int(cl) if cl else None
            except ValueError:
                bytes_total = None

            with open(out_path, "wb") as f:
                for chunk in r.iter_content(chunk_size=chunk_size):
                    if not chunk:
                        continue
                    if first_byte is None:
                        first_byte = chunk[0]
                    f.write(chunk)
                    sha.update(chunk)
                    bytes_done += len(chunk)
                    if bytes_total:
                        pct = (bytes_done * 100) // bytes_total
                        if pct >= last_pct + 5:
                            log.info("%s: %d%% (%d/%d bytes)",
                                     label, pct, bytes_done, bytes_total)
                            last_pct = pct
    except requests.RequestException as e:
        log.error("Download failed: %s", e)
        return None

    elapsed = time.time() - t0
    digest = sha.hexdigest()
    log.info("%s download complete: %d bytes in %.1fs (%.1f KB/s)",
             label, bytes_done, elapsed,
             bytes_done / 1024 / max(elapsed, 0.001))
    log.info("SHA256: %s", digest)
    log.info("Saved to: %s", out_path)

    if expect_magic is not None:
        if first_byte == expect_magic:
            log.info("Magic byte OK: 0x%02x", first_byte)
        else:
            log.warning("Unexpected first byte: 0x%02x (expected 0x%02x)",
                        first_byte if first_byte is not None else 0,
                        expect_magic)

    return {
        "path": out_path,
        "size": bytes_done,
        "sha256": digest,
        "expected_size": bytes_total,
        "duration_s": elapsed,
        "first_byte_hex": f"{first_byte:02x}" if first_byte is not None else None,
    }


def cmd_download_firmware(args):
    api_base = API_BASE_STAGING if args.staging else API_BASE_PROD
    session = make_session(verify=None if args.no_pin else args.ca_bundle)
    out = args.out or "stickerbox_firmware.bin"
    url = api_base + PATH_LATEST
    res = stream_download(session, url, out, label="firmware",
                          expect_magic=0xE9)
    if not res:
        return 1
    print()
    print("=== Firmware download ===")
    print(json.dumps(res, indent=2))
    return 0


def cmd_download_storage(args):
    api_base = API_BASE_STAGING if args.staging else API_BASE_PROD
    session = make_session(verify=None if args.no_pin else args.ca_bundle)
    out = args.out or "stickerbox_storage.bin"
    url = api_base + PATH_STORAGE
    res = stream_download(session, url, out, label="storage")
    if not res:
        return 1
    print()
    print("=== Storage download ===")
    print(json.dumps(res, indent=2))
    log.info("Note: this is a LittleFS image. Inspect with:")
    log.info("  pip install littlefs-python")
    return 0


def cmd_download_all(args):
    api_base = API_BASE_STAGING if args.staging else API_BASE_PROD
    session = make_session(verify=None if args.no_pin else args.ca_bundle)
    outdir = args.outdir or "stickerbox_dump"
    os.makedirs(outdir, exist_ok=True)

    log.info("=== Phase 1: probe endpoints ===")
    probe_results = {}
    for path in [PATH_VERSION, PATH_LATEST, PATH_STORAGE]:
        probe_results[path] = probe_endpoint(session, api_base, path)
    with open(os.path.join(outdir, "probe.json"), "w") as f:
        json.dump(probe_results, f, indent=2)

    log.info("=== Phase 2: version check ===")
    versions = check_versions(session, api_base, PATH_VERSION)
    if not versions:
        versions = check_versions(session, api_base, PATH_LATEST)
    if versions:
        with open(os.path.join(outdir, "versions.json"), "w") as f:
            json.dump(versions, f, indent=2)
        log.info("Saved versions.json")

    log.info("=== Phase 3: firmware download ===")
    fw_res = stream_download(
        session,
        api_base + PATH_LATEST,
        os.path.join(outdir, "firmware.bin"),
        label="firmware",
        expect_magic=0xE9,
    )

    log.info("=== Phase 4: storage download ===")
    st_res = stream_download(
        session,
        api_base + PATH_STORAGE,
        os.path.join(outdir, "storage.bin"),
        label="storage",
    )

    manifest = {
        "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "api_base": api_base,
        "versions": versions,
        "probe_results": probe_results,
        "firmware": fw_res,
        "storage": st_res,
    }
    with open(os.path.join(outdir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    log.info("Wrote manifest.json")
    log.info("All done. Output dir: %s", outdir)
    return 0 if (fw_res or st_res) else 1


def main():
    p = argparse.ArgumentParser(
        description="Stickerbox firmware checker/downloader (anonymous endpoints)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("--staging", action="store_true",
                   help="Use staging API instead of production")
    p.add_argument("--ca-bundle", default=DEFAULT_CA_BUNDLE,
                   help=f"CA bundle for cert pinning "
                        f"(default: {DEFAULT_CA_BUNDLE})")
    p.add_argument("--no-pin", action="store_true",
                   help="Disable explicit cert pinning (use OS trust store)")

    sub = p.add_subparsers(dest="command", required=True)

    p_probe = sub.add_parser("probe",
                             help="Safely probe each known endpoint with HEAD+ranged GET")
    p_probe.set_defaults(func=cmd_probe)

    p_check = sub.add_parser("check",
                             help="Get version info as JSON (tries /version then /firmware/latest)")
    p_check.set_defaults(func=cmd_check)

    p_dlfw = sub.add_parser("download-firmware",
                            help="Download from /firmware/latest as binary")
    p_dlfw.add_argument("--out", help="Output path (default: stickerbox_firmware.bin)")
    p_dlfw.set_defaults(func=cmd_download_firmware)

    p_dlst = sub.add_parser("download-storage",
                            help="Download /firmware/storage.bin (LittleFS image)")
    p_dlst.add_argument("--out", help="Output path (default: stickerbox_storage.bin)")
    p_dlst.set_defaults(func=cmd_download_storage)

    p_all = sub.add_parser("download-all",
                           help="Probe + check + download firmware + download storage")
    p_all.add_argument("--outdir", help="Output dir (default: stickerbox_dump)")
    p_all.set_defaults(func=cmd_download_all)

    args = p.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
