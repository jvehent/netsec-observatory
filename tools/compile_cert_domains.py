#!/usr/bin/env python3
"""Extract, normalize, and deduplicate scannable DNS hostnames from pki.db certificates.

Harvests hostnames from X.509 DNS SubjectAltName entries (including base zones of
`*.wildcard` SANs) and leaf `Subject CN` attributes, filters out RFC 6761 / internal /
non-hostname strings, and subtracts all domains already present in `state.db` `scan_jobs`
(plus any optional CSV/text seed files) to produce a net-new campaign target list.
"""

import argparse
import ipaddress
import os
import re
import sqlite3
import time

LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
RESERVED_TLDS = {
    "local", "localhost", "internal", "lan", "corp", "home", "arpa",
    "invalid", "test", "example", "onion", "localdomain", "intranet",
}


def normalize_host(raw: str):
    if not raw:
        return None, False
    s = raw.strip().lower().rstrip(".")
    was_wildcard = False
    if s.startswith("*."):
        s = s[2:]
        was_wildcard = True
    if not s or "*" in s or "." not in s or len(s) > 253:
        return None, False
    try:
        ipaddress.ip_address(s)
        return None, False
    except ValueError:
        pass
    labels = s.split(".")
    tld = labels[-1]
    if tld in RESERVED_TLDS or tld.isdigit():
        return None, False
    for lbl in labels:
        if not lbl or len(lbl) > 63 or not LABEL_RE.match(lbl):
            return None, False
    return s, was_wildcard


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data-dir", default="./data", help="NetSec Observatory data directory containing pki.db and state.db")
    ap.add_argument("--exclude-file", action="append", default=[], help="Optional CSV/txt seed list(s) to exclude in addition to state.db scan_jobs")
    ap.add_argument("--out", default="./data/cert-discovered-domains.txt", help="Output file for net-new unscanned hostnames")
    ap.add_argument("--out-all", default="", help="Optional output file for all unique valid certificate hostnames (including overlap)")
    args = ap.parse_args()

    t0 = time.time()
    already_scanned = set()

    for path in args.exclude_file:
        if not os.path.exists(path):
            continue
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(",")
                dom = parts[1].strip().lower().rstrip(".") if len(parts) > 1 and parts[0].strip().isdigit() else parts[0].strip().lower().rstrip(".")
                if dom:
                    already_scanned.add(dom)

    state_db = os.path.join(args.data_dir, "state.db")
    if os.path.exists(state_db):
        sconn = sqlite3.connect(f"file:{state_db}?mode=ro", uri=True)
        for (dom,) in sconn.execute("SELECT DISTINCT lower(target_domain) FROM scan_jobs"):
            if dom:
                already_scanned.add(dom.strip().rstrip("."))
        sconn.close()

    print(f"[{time.time()-t0:.1f}s] Loaded {len(already_scanned):,} already-scanned domains.", flush=True)

    pki_db = os.path.join(args.data_dir, "pki.db")
    pconn = sqlite3.connect(f"file:{pki_db}?mode=ro", uri=True)
    cur = pconn.cursor()

    all_hosts = set()
    from_explicit_san = 0
    from_wildcard_san = 0
    from_subject_cn_only = 0
    rejected_invalid = 0

    cur.execute("SELECT san_value FROM cert_sans WHERE san_type = 'dns'")
    for (val,) in cur:
        h, is_wc = normalize_host(val)
        if h is None:
            rejected_invalid += 1
            continue
        if h not in all_hosts:
            all_hosts.add(h)
            if is_wc:
                from_wildcard_san += 1
            else:
                from_explicit_san += 1

    cur.execute("SELECT subject_cn FROM certificates WHERE is_ca = 0 AND subject_cn != ''")
    for (cn,) in cur:
        h, _ = normalize_host(cn)
        if h is None:
            continue
        if h not in all_hosts:
            all_hosts.add(h)
            from_subject_cn_only += 1

    pconn.close()

    new_hosts = sorted(all_hosts - already_scanned)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        for h in new_hosts:
            fh.write(h + "\n")

    if args.out_all:
        os.makedirs(os.path.dirname(os.path.abspath(args.out_all)), exist_ok=True)
        with open(args.out_all, "w", encoding="utf-8") as fh:
            for h in sorted(all_hosts):
                fh.write(h + "\n")

    overlap = len(all_hosts) - len(new_hosts)
    print(f"[{time.time()-t0:.1f}s] Extraction summary:")
    print(f"  Total unique valid scannable hostnames in certs : {len(all_hosts):,}")
    print(f"    - From explicit DNS SANs                      : {from_explicit_san:,}")
    print(f"    - Additional zones from *.wildcard DNS SANs   : {from_wildcard_san:,}")
    print(f"    - Additional hostnames from Subject CN only   : {from_subject_cn_only:,}")
    print(f"    - Non-public / invalid SAN strings skipped    : {rejected_invalid:,}")
    print(f"  Overlap with already-scanned domains            : {overlap:,}")
    print(f"  Net-new unscanned domains/hostnames written     : {len(new_hosts):,} -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
