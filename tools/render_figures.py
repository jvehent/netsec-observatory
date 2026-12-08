#!/usr/bin/env python3
"""Render publication-grade 2x-supersampled PNG charts from corpus_analytics.py JSON output.

Requires Pillow (`python3-pil` / `pip install pillow`).
"""

import argparse
import json
import os
from PIL import Image, ImageDraw, ImageFont


def load_font(bold: bool, size: int):
    candidates = (
        [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
            "/usr/share/fonts/truetype/ubuntu/Ubuntu-B.ttf",
        ]
        if bold
        else [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
            "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
        ]
    )
    for p in candidates:
        if os.path.exists(p):
            return ImageFont.truetype(p, size=size)
    return ImageFont.load_default()


def tw(draw, txt, font):
    b = draw.textbbox((0, 0), txt, font=font)
    return b[2] - b[0], b[3] - b[1]


def render_all(metrics_path: str, out_dir: str) -> None:
    with open(metrics_path, "r", encoding="utf-8") as fh:
        M = json.load(fh)
    os.makedirs(out_dir, exist_ok=True)

    S = 2
    F_TITLE = load_font(True, 20 * S)
    F_SUB = load_font(False, 13 * S)
    F_SEC = load_font(True, 15 * S)
    F_LBL = load_font(False, 12 * S)
    F_LBL_B = load_font(True, 12 * S)
    F_SM = load_font(False, 10 * S)
    F_SM_B = load_font(True, 10 * S)

    BG = (255, 255, 255)
    INK = (32, 33, 36)
    MUTED = (95, 99, 104)
    GRID = (232, 234, 237)
    AXIS = (189, 193, 198)

    def save_ss(img, name):
        w, h = img.size
        final = img.resize((w // S, h // S), Image.Resampling.LANCZOS)
        path = os.path.join(out_dir, name)
        final.save(path, "PNG", optimize=True)
        print(f"Saved {path} {final.size}")

    total_tls = M.get("corpus_overview", {}).get("total_tls_domains", 0)

    # Figure 1: Tier curves
    tiers = M.get("tier_stratification", [])
    if len(tiers) >= 2:
        W, H = 1320 * S, 620 * S
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        d.text((40 * S, 24 * S), f"Figure 1 — Transport Cryptography vs. Security Policy Across {total_tls:,} Active TLS Endpoints", fill=INK, font=F_TITLE)
        d.text((40 * S, 54 * S), "Popularity tiers contrasted against certificate-discovered SAN subdomains", fill=MUTED, font=F_SUB)

        series = [
            ("TLS 1.3", "tls13_pct", (26, 115, 232)),
            ("FIPS 203 ML-KEM (PQC)", "pqc_pct", (19, 115, 51)),
            ("QUIC / HTTP/3", "quic_pct", (147, 52, 230)),
            ("Legacy TLS 1.0/1.1 Debt", "legacy_tls10_11_pct", (217, 48, 37)),
            ("HSTS Enabled", "hsts_pct", (234, 134, 0)),
            ("DNS ECH Advertised", "ech_pct", (0, 151, 167)),
            ("DNS CAA Governance", "caa_pct", (95, 99, 104)),
        ]
        lx, ly = 40 * S, 86 * S
        for label, _, col in series:
            d.rounded_rectangle([lx, ly + 3 * S, lx + 18 * S, ly + 13 * S], radius=3 * S, fill=col)
            d.text((lx + 24 * S, ly), label, fill=INK, font=F_LBL_B)
            w_txt, _ = tw(d, label, F_LBL_B)
            lx += 24 * S + w_txt + 22 * S

        px0, py0, px1, py1 = 80 * S, 130 * S, 1270 * S, 530 * S
        pw, ph = px1 - px0, py1 - py0
        n = len(tiers)
        step_x = pw / (n - 1)

        for pct in range(0, 101, 20):
            y = py1 - (pct / 100.0) * ph
            d.line([(px0, y), (px1, y)], fill=AXIS if pct == 0 else GRID, width=2)
            lbl = f"{pct}%"
            lw, lh = tw(d, lbl, F_LBL)
            d.text((px0 - lw - 12 * S, y - lh // 2), lbl, fill=MUTED, font=F_LBL)

        for i, row in enumerate(tiers):
            x = px0 + i * step_x
            short = row["tier"].split(". ", 1)[-1].replace("Tranco ", "")
            lw, _ = tw(d, short, F_SM_B)
            d.text((x - lw // 2, py1 + 12 * S), short, fill=INK, font=F_SM_B)

        for _, key, col in series:
            pts = [(px0 + i * step_x, py1 - (row[key] / 100.0) * ph, row[key]) for i, row in enumerate(tiers)]
            for i in range(len(pts) - 1):
                d.line([(pts[i][0], pts[i][1]), (pts[i + 1][0], pts[i + 1][1])], fill=col, width=3 * S)
            for x, y, _ in pts:
                r = 4 * S
                d.ellipse([x - r, y - r, x + r, y + r], fill=col, outline=BG, width=2 * S)
        save_ss(img, "fig1_adoption_across_tiers.png")

    # Figure 2: Roles & Platforms
    roles = sorted(M.get("functional_roles", []), key=lambda r: r["pqc_pct"], reverse=True)
    if roles:
        W, H = 1320 * S, 640 * S
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        d.text((40 * S, 22 * S), "Figure 2 — Post-Quantum Key Establishment (NIST FIPS 203 ML-KEM) by Endpoint Role & Server Stack", fill=INK, font=F_TITLE)
        d.text((40 * S, 52 * S), f"Percentage of active TLS endpoints negotiating ML-KEM across {total_tls:,} unique hosts (PP-26-4956)", fill=MUTED, font=F_SUB)
        d.text((40 * S, 88 * S), "A. By Functional Hostname Role", fill=INK, font=F_SEC)
        lx0, lx1, ly0 = 265 * S, 595 * S, 122 * S
        for idx, r in enumerate(roles[:10]):
            y = ly0 + idx * 46 * S
            lbl = r["role"].split(" (")[0]
            lw, _ = tw(d, lbl, F_LBL_B)
            d.text((lx0 - lw - 10 * S, y + 6 * S), lbl, fill=INK, font=F_LBL_B)
            d.rounded_rectangle([lx0, y + 5 * S, lx1, y + 29 * S], radius=4 * S, fill=(241, 243, 244))
            pct = r["pqc_pct"]
            bw = max(4 * S, int((pct / 100.0) * (lx1 - lx0)))
            col = (19, 115, 51) if pct >= 55 else ((234, 134, 0) if pct >= 35 else (217, 48, 37))
            d.rounded_rectangle([lx0, y + 5 * S, lx0 + bw, y + 29 * S], radius=4 * S, fill=col)
            d.text((lx0 + bw + 8 * S, y + 8 * S), f"{pct:.1f}%", fill=col, font=F_LBL_B)

        d.text((675 * S, 88 * S), "B. By Edge / Server Software Banner", fill=INK, font=F_SEC)
        plats = [p for p in M.get("server_platforms", []) if p["platform"] != "(empty / hidden)"][:18]
        rx0, rx1, ry0 = 875 * S, 1235 * S, 122 * S
        for idx, p in enumerate(plats):
            y = ry0 + idx * 27 * S
            lbl = f"{p['platform']} ({p['hosts']:,})"
            lw, _ = tw(d, lbl, F_SM_B)
            d.text((rx0 - lw - 10 * S, y + 4 * S), lbl, fill=INK, font=F_SM_B)
            d.rounded_rectangle([rx0, y + 3 * S, rx1, y + 19 * S], radius=3 * S, fill=(241, 243, 244))
            pct = p["pqc_pct"]
            bw = max(3 * S, int((pct / 100.0) * (rx1 - rx0)))
            col = (26, 115, 232) if pct >= 80 else ((19, 115, 51) if pct >= 50 else ((234, 134, 0) if pct >= 18 else (217, 48, 37)))
            d.rounded_rectangle([rx0, y + 3 * S, rx0 + bw, y + 19 * S], radius=3 * S, fill=col)
            d.text((rx0 + bw + 7 * S, y + 4 * S), f"{pct:.1f}%", fill=col, font=F_SM_B)
        save_ss(img, "fig2_pqc_by_role_and_platform.png")

    # Figure 3: CAs & Static CT
    cas = M.get("issuing_cas", [])[:10]
    logs = M.get("ct_logs_top", [])[:12]
    if cas and logs:
        W, H = 1320 * S, 580 * S
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        d.text((40 * S, 22 * S), "Figure 3 — WebPKI Concentration (RSA vs. ECDSA Leaf Certs) & Rise of RFC 9162 Static CT Logs", fill=INK, font=F_TITLE)
        d.text((40 * S, 88 * S), "A. Top 10 Issuing CAs (RSA vs. ECDSA)", fill=INK, font=F_SEC)
        max_ca = cas[0]["total_hosts"]
        lx0, lx1, ly0 = 225 * S, 565 * S, 130 * S
        for idx, ca in enumerate(cas):
            y = ly0 + idx * 41 * S
            name = ca["ca_org"][:24]
            lw, _ = tw(d, name, F_SM_B)
            d.text((lx0 - lw - 10 * S, y + 7 * S), name, fill=INK, font=F_SM_B)
            rsa_w = int((ca["rsa_hosts"] / max_ca) * (lx1 - lx0))
            ecd_w = int((ca["ecdsa_hosts"] / max_ca) * (lx1 - lx0))
            if rsa_w > 0:
                d.rectangle([lx0, y + 5 * S, lx0 + rsa_w, y + 27 * S], fill=(26, 115, 232))
            if ecd_w > 0:
                d.rectangle([lx0 + rsa_w, y + 5 * S, lx0 + rsa_w + ecd_w, y + 27 * S], fill=(0, 151, 167))
            d.text((lx0 + rsa_w + ecd_w + 8 * S, y + 7 * S), f"{ca['total_hosts']:,}", fill=INK, font=F_SM_B)

        d.text((675 * S, 88 * S), "B. Top 12 CT Logs (Green = RFC 9162 Static CT Tiled)", fill=INK, font=F_SEC)
        max_sct = logs[0]["valid_scts"]
        rx0, rx1, ry0 = 895 * S, 1205 * S, 130 * S
        for idx, lg in enumerate(logs):
            y = ry0 + idx * 34 * S
            desc = lg["description"].replace("Networks ", "")
            lw, _ = tw(d, desc, F_SM_B)
            d.text((rx0 - lw - 10 * S, y + 5 * S), desc, fill=INK, font=F_SM_B)
            bw = max(4 * S, int((lg["valid_scts"] / max_sct) * (rx1 - rx0)))
            col = (19, 115, 51) if lg["is_tiled"] == 1 else ((165, 170, 178) if lg["state"] == "readonly" else (95, 99, 104))
            d.rounded_rectangle([rx0, y + 4 * S, rx0 + bw, y + 23 * S], radius=3 * S, fill=col)
            d.text((rx0 + bw + 8 * S, y + 5 * S), f"{lg['valid_scts']:,}", fill=INK, font=F_SM_B)
        save_ss(img, "fig3_webpki_ca_and_static_ct.png")

    # Figure 4: SC-081
    buckets = M.get("sc081_buckets", [])
    if buckets:
        W, H = 1320 * S, 500 * S
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        d.text((40 * S, 22 * S), "Figure 4 — Subscriber Certificate Lifetimes & Exposure to the March 2027 SC-081 100-Day Cliff", fill=INK, font=F_TITLE)
        px0, py0, px1, py1 = 90 * S, 120 * S, 1260 * S, 420 * S
        pw, ph = px1 - px0, py1 - py0
        col_w = pw / len(buckets)
        t_tot = max(1, sum(b["tranco_hosts"] for b in buckets))
        s_tot = max(1, sum(b["cert_san_hosts"] for b in buckets))
        for pct in range(0, 81, 20):
            y = py1 - (pct / 85.0) * ph
            d.line([(px0, y), (px1, y)], fill=AXIS if pct == 0 else GRID, width=2)
            lbl = f"{pct}%"
            lw, lh = tw(d, lbl, F_LBL)
            d.text((px0 - lw - 10 * S, y - lh // 2), lbl, fill=MUTED, font=F_LBL)
        for idx, b in enumerate(buckets):
            gx = px0 + idx * col_w
            tp = 100.0 * b["tranco_hosts"] / t_tot
            sp = 100.0 * b["cert_san_hosts"] / s_tot
            bw = int(col_w * 0.30)
            bx1 = int(gx + col_w * 0.17)
            bx2 = bx1 + bw + 6 * S
            th = max(3 * S, int((tp / 85.0) * ph))
            sh = max(3 * S, int((sp / 85.0) * ph))
            d.rounded_rectangle([bx1, py1 - th, bx1 + bw, py1], radius=3 * S, fill=(26, 115, 232))
            d.rounded_rectangle([bx2, py1 - sh, bx2 + bw, py1], radius=3 * S, fill=(234, 134, 0))
            short = b["bucket"].split(". ", 1)[-1].split(" (")[0]
            lw, _ = tw(d, short, F_SM_B)
            d.text((gx + (col_w - lw) / 2, py1 + 12 * S), short, fill=INK, font=F_SM_B)
        save_ss(img, "fig4_sc081_validity_cliff.png")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--metrics", default="./reports/corpus_deep_metrics.json", help="Path to JSON output from corpus_analytics.py")
    ap.add_argument("--out-dir", default="./reports/figures", help="Output directory for PNG charts")
    args = ap.parse_args()
    render_all(args.metrics, args.out_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
