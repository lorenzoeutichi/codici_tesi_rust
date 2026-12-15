#!/usr/bin/env python3
"""
Test Multi-UE per UPF 5G (Opzione A: Policing per-UE in XDP + Shaping aggregato DiffServ in TC).
Valida la coesistenza parallela di utenti con contratti GBR/MBR asimmetrici caricati
tramite configs/sessions_multi_ue.json:
  - UE 1 (Video HD, 5QI=2): UL TEID 9999 / DL 10.60.0.1 (TEID 7001) -> GBR 10 Mbps, MBR 20 Mbps
  - UE 2 (Video SD, 5QI=2): UL TEID 10000 / DL 10.60.0.2 (TEID 7002) -> GBR 2 Mbps, MBR 5 Mbps
  - UE 3 (URLLC,   5QI=82): UL TEID 10001 -> GBR 5 Mbps, MBR 5 Mbps

Eseguire sull'host mentre upf_simply e' attiva con --config configs/sessions_multi_ue.json:
    sudo python3 scripts/test_multi_ue.py
"""
import argparse
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time

CP_ADDR = ("127.0.0.1", 8805)
GNB_NS = "ns-gnb"
DN_NS = "ns-dn"
GNB_IFACE = "veth-gnb"
DN_IFACE = "veth-dn"

UPF_N3_IP = "10.0.3.1"
GNB_N3_IP = "10.0.3.2"
DN_IP = "10.0.6.2"
GTP_PORT = 2152
INNER_DPORT = 5000
DL_DPORT = 6000

# Profilo default allineato a configs/sessions_multi_ue.json
UE1_IP = "10.60.0.1"
UE1_TEID_UL = 9999
UE1_TEID_DL = 7001
UE1_QFI = 5

UE2_IP = "10.60.0.2"
UE2_TEID_UL = 10000
UE2_TEID_DL = 7002
UE2_QFI = 6
UE2_QER_UL = 3

UE3_IP = "10.60.0.3"
UE3_TEID_UL = 10001
UE3_QFI = 10

# Byte TOS (DSCP << 2) - Variante A
TOS_EF = 0xB8     # 5QI 82 -> 1:11
TOS_AF41 = 0x88   # 5QI 2 Verde -> 1:21
TOS_AF43 = 0x98   # 5QI 2 Giallo -> 1:22
TOS_BE = 0x00     # Best-Effort -> 1:42


def ipv4_checksum(header: bytes) -> int:
    s = sum(struct.unpack("!10H", header))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ip_csum_ok(hdr: bytes) -> bool:
    s = sum(struct.unpack(f"!{len(hdr) // 2}H", hdr))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s == 0xFFFF


def cpu_pin(preferred: int) -> list[str]:
    n = os.cpu_count() or 1
    return ["taskset", "-c", str(preferred % n)]


def build_gtpu_payload(
    teid: int,
    qfi: int,
    ue_ip: str,
    sport: int,
    inner_ip_len: int = 1000,
    inner_tos: int = 0x00,
) -> bytes:
    """Costruisce pacchetto GTP-U (flags 0x34 + PDU Session Container 0x85) + IPv4/UDP interno."""
    payload_len = inner_ip_len - 28
    inner_payload = b"M" * payload_len
    inner_udp = struct.pack("!HHHH", sport, INNER_DPORT, 8 + payload_len, 0)

    ip_no_csum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, inner_tos, inner_ip_len, 0x2345, 0x0000, 64, 17, 0,
        socket.inet_aton(ue_ip), socket.inet_aton(DN_IP),
    )
    csum = ipv4_checksum(ip_no_csum)
    inner_ip = ip_no_csum[:10] + struct.pack("!H", csum) + ip_no_csum[12:] + inner_udp + inner_payload

    gtp_hdr = struct.pack(
        "!BBHIHBBBBBB",
        0x34,                # Version 1, PT=1, E=1
        0xFF,                # G-PDU
        8 + len(inner_ip),   # Length
        teid,                # TEID
        0x0000,              # Sequence Number
        0x00,                # N-PDU
        0x85,                # Next Ext Hdr: PDU Session Container
        0x01,                # Ext Hdr Length (1 * 4B)
        0x10,                # PDU Type = 1 (UL)
        qfi & 0x3F,          # QFI
        0x00,                # No more ext hdrs
    )
    return gtp_hdr + inner_ip


def count_by_tos(samples: list[tuple[float, int, int]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for _, _, tos in samples:
        k = f"0x{tos:02x}"
        counts[k] = counts.get(k, 0) + 1
    return counts


def compute_window_stats(
    samples: list[tuple[float, int, int]], tx_dur: float, warm: float, tail: float
) -> dict:
    """Calcola throughput e distribuzione TOS nella finestra a regime [t0 + warm, t0 + tx_dur - tail]."""
    if not samples or tx_dur <= 0:
        return {"mbps": 0.0, "pkts": 0, "af41": 0, "af43": 0, "ef": 0, "tos_counts": {}}
    t0 = samples[0][0]
    a, b = t0 + warm, t0 + tx_dur - tail
    if b <= a + 0.1:
        total_b = sum(x[1] for x in samples)
        tc = count_by_tos(samples)
        return {
            "mbps": (total_b * 8.0) / (tx_dur * 1_000_000.0),
            "pkts": len(samples),
            "af41": tc.get("0x88", 0),
            "af43": tc.get("0x98", 0),
            "ef": tc.get("0xb8", 0),
            "tos_counts": tc,
        }
    sel = [x for x in samples if a <= x[0] <= b]
    win_bytes = sum(x[1] for x in sel)
    tc = count_by_tos(sel)
    return {
        "mbps": (win_bytes * 8.0) / ((b - a) * 1_000_000.0),
        "pkts": len(sel),
        "af41": tc.get("0x88", 0),
        "af43": tc.get("0x98", 0),
        "ef": tc.get("0xb8", 0),
        "tos_counts": tc,
    }


# ------------------------------------------------------------------ workers

def worker_tx_ul(flows_spec: list[dict], duration: float):
    """Invia N flussi GTP-U interleaved sullo stesso socket UDP dentro ns-gnb."""
    flows = []
    for f in flows_spec:
        pkt = build_gtpu_payload(
            teid=f["teid"],
            qfi=f["qfi"],
            ue_ip=f["ue_ip"],
            sport=f["sport"],
            inner_ip_len=1000,
            inner_tos=f.get("tos", 0x00),
        )
        pps = (f["rate_mbps"] * 1_000_000.0) / (8.0 * 1000.0)
        flows.append((pkt, pps))

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dst = (UPF_N3_IP, GTP_PORT)

    t0 = time.perf_counter()
    end = t0 + duration
    sent = [0] * len(flows)
    while True:
        now = time.perf_counter()
        if now >= end:
            break
        elapsed = now - t0
        progressed = False
        for i, (pkt, pps) in enumerate(flows):
            due = int(elapsed * pps) + 1
            if sent[i] < due:
                sock.sendto(pkt, dst)
                sent[i] += 1
                progressed = True
        if not progressed:
            time.sleep(0.0002)


def worker_rx_ul(duration: float, tx_dur: float, warm: float, tail: float):
    """Cattura pacchetti decapsulati su veth-dn dentro ns-dn raggruppati per sport (UE)."""
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    sock.bind((DN_IFACE, 0))
    sock.settimeout(0.2)

    target_dst = socket.inet_aton(DN_IP)
    end = time.monotonic() + duration
    by_sport: dict[str, dict] = {}
    samples_by_sport: dict[str, list[tuple[float, int, int]]] = {}

    while time.monotonic() < end:
        try:
            frame = sock.recv(2048)
        except socket.timeout:
            continue
        now = time.monotonic()
        if len(frame) < 14 + 28:
            continue
        ip = frame[14:]
        if (ip[0] >> 4) != 4 or ip[9] != 17:
            continue
        ihl = (ip[0] & 0x0F) * 4
        if len(ip) < ihl + 8 or ip[16:20] != target_dst:
            continue
        sport, dport = struct.unpack("!HH", ip[ihl : ihl + 4])
        if dport != INNER_DPORT:
            continue

        ip_len = struct.unpack("!H", ip[2:4])[0]
        tos = ip[1] & 0xFC
        tkey = f"0x{tos:02x}"
        skey = str(sport)

        if skey not in by_sport:
            by_sport[skey] = {"pkts": 0, "bytes": 0, "bad_csum": 0, "tos_counts": {}}
            samples_by_sport[skey] = []

        samples_by_sport[skey].append((now, ip_len, tos))
        b = by_sport[skey]
        b["pkts"] += 1
        b["bytes"] += ip_len
        b["tos_counts"][tkey] = b["tos_counts"].get(tkey, 0) + 1
        if not ip_csum_ok(ip[:ihl]):
            b["bad_csum"] += 1

    for skey, b in by_sport.items():
        b["steady"] = compute_window_stats(samples_by_sport[skey], tx_dur, warm, tail)
    print(json.dumps({"by_sport": by_sport}))


def worker_tx_dl(flows_spec: list[dict], duration: float):
    """Invia N flussi IPv4/UDP Downlink interleaved dall'interno di ns-dn verso gli UE."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    payload = b"D" * (1000 - 28)
    flows = []
    for f in flows_spec:
        dst = (f["ue_ip"], DL_DPORT)
        pps = (f["rate_mbps"] * 1_000_000.0) / (8.0 * 1000.0)
        flows.append((dst, pps))

    t0 = time.perf_counter()
    end = t0 + duration
    sent = [0] * len(flows)
    while True:
        now = time.perf_counter()
        if now >= end:
            break
        elapsed = now - t0
        progressed = False
        for i, (dst, pps) in enumerate(flows):
            due = int(elapsed * pps) + 1
            if sent[i] < due:
                sock.sendto(payload, dst)
                sent[i] += 1
                progressed = True
        if not progressed:
            time.sleep(0.0002)


def worker_rx_dl(duration: float, tx_dur: float, warm: float, tail: float):
    """Cattura pacchetti GTP-U incapsulati su veth-gnb dentro ns-gnb raggruppati per TEID."""
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    sock.bind((GNB_IFACE, 0))
    sock.settimeout(0.2)

    end = time.monotonic() + duration
    by_teid: dict[str, dict] = {}
    samples_by_teid: dict[str, list[tuple[float, int, int]]] = {}

    while time.monotonic() < end:
        try:
            frame = sock.recv(2048)
        except socket.timeout:
            continue
        now = time.monotonic()
        if len(frame) < 14 + 20 + 8 + 16:
            continue
        ip = frame[14:]
        if (ip[0] >> 4) != 4 or ip[9] != 17:
            continue
        ihl = (ip[0] & 0x0F) * 4
        udp = ip[ihl:]
        if len(udp) < 8 + 16:
            continue
        dport = struct.unpack("!H", udp[2:4])[0]
        if dport != GTP_PORT:
            continue
        gtp = udp[8:]
        flags, mtype, _glen, teid = struct.unpack("!BBHI", gtp[:8])
        if mtype != 255:
            continue

        qfi = None
        off = 8
        if flags & 0x07:
            next_t = gtp[11]
            off = 12
            while next_t != 0 and off + 4 <= len(gtp):
                elen = gtp[off] * 4
                if elen == 0:
                    break
                if next_t == 0x85 and elen >= 4:
                    qfi = gtp[off + 2] & 0x3F
                next_t = gtp[off + elen - 1]
                off += elen

        inner = gtp[off:]
        inner_len = struct.unpack("!H", inner[2:4])[0] if len(inner) >= 4 else 0
        tos = ip[1] & 0xFC
        tkey = f"0x{tos:02x}"
        k_teid = str(teid)

        if k_teid not in by_teid:
            by_teid[k_teid] = {
                "pkts": 0, "inner_bytes": 0, "bad_outer_csum": 0, "qfis": {}, "tos_counts": {}
            }
            samples_by_teid[k_teid] = []

        samples_by_teid[k_teid].append((now, inner_len, tos))
        b = by_teid[k_teid]
        b["pkts"] += 1
        b["inner_bytes"] += inner_len
        b["tos_counts"][tkey] = b["tos_counts"].get(tkey, 0) + 1
        if not ip_csum_ok(ip[:ihl]):
            b["bad_outer_csum"] += 1
        qkey = str(qfi)
        b["qfis"][qkey] = b["qfis"].get(qkey, 0) + 1

    for k_teid, b in by_teid.items():
        b["steady"] = compute_window_stats(samples_by_teid[k_teid], tx_dur, warm, tail)
    print(json.dumps({"by_teid": by_teid}))


# ---------------------------------------------------------------- helpers host

def tc_classes(iface: str) -> dict[str, int]:
    try:
        txt = subprocess.run(
            ["tc", "-s", "class", "show", "dev", iface],
            capture_output=True, text=True, timeout=5,
        ).stdout
    except Exception:
        return {}
    sent = {}
    for blk in txt.split("class htb ")[1:]:
        cid = blk.split()[0]
        m = re.search(r"Sent (\d+) bytes (\d+) pkt", blk)
        if m:
            sent[cid] = int(m.group(2))
    return sent


def tc_qdisc_drops(iface: str) -> dict[str, int]:
    try:
        txt = subprocess.run(
            ["tc", "-s", "qdisc", "show", "dev", iface],
            capture_output=True, text=True, timeout=5,
        ).stdout
    except Exception:
        return {}
    drops = {}
    for blk in txt.split("qdisc ")[1:]:
        parts = blk.split()
        if len(parts) < 2:
            continue
        m = re.search(r"dropped (\d+)", blk)
        if m:
            drops[parts[1]] = int(m.group(1))
    return drops


def tc_delta(before: dict[str, int], after: dict[str, int]) -> dict[str, int]:
    return {c: after.get(c, 0) - before.get(c, 0) for c in after}


def send_cp(payload: dict) -> dict:
    raw = json.dumps(payload)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    sock.sendto(raw.encode(), CP_ADDR)
    data, _ = sock.recvfrom(4096)
    sock.close()
    resp = json.loads(data.decode())
    print(f"  -> CP TX: {raw}")
    print(f"  <- CP RX: {resp}")
    return resp


def run_parallel_ul(
    flows_spec: list[dict], duration: float = 4.0, tc_if: str = "veth-n6", warm: float = 1.0, tail: float = 0.3
) -> tuple[dict, dict]:
    before = tc_classes(tc_if)
    rx = subprocess.Popen(
        [
            "ip", "netns", "exec", DN_NS, sys.executable, __file__,
            "--worker-rx-ul", "--duration", str(duration + 0.6),
            "--tx-dur", str(duration), "--warm", str(warm), "--tail", str(tail),
        ],
        stdout=subprocess.PIPE, text=True,
    )
    time.sleep(0.15)
    subprocess.run(
        cpu_pin(2) + [
            "ip", "netns", "exec", GNB_NS, sys.executable, __file__,
            "--worker-tx-ul", "--flows", json.dumps(flows_spec), "--duration", str(duration),
        ],
        check=True,
    )
    out, _ = rx.communicate(timeout=duration + 5)
    after = tc_classes(tc_if)
    return json.loads(out.strip()), tc_delta(before, after)


def run_parallel_dl(
    flows_spec: list[dict], duration: float = 4.0, tc_if: str = "veth-n3", warm: float = 1.0, tail: float = 0.3
) -> tuple[dict, dict]:
    before = tc_classes(tc_if)
    rx = subprocess.Popen(
        [
            "ip", "netns", "exec", GNB_NS, sys.executable, __file__,
            "--worker-rx-dl", "--duration", str(duration + 0.6),
            "--tx-dur", str(duration), "--warm", str(warm), "--tail", str(tail),
        ],
        stdout=subprocess.PIPE, text=True,
    )
    time.sleep(0.15)
    subprocess.run(
        cpu_pin(2) + [
            "ip", "netns", "exec", DN_NS, sys.executable, __file__,
            "--worker-tx-dl", "--flows", json.dumps(flows_spec), "--duration", str(duration),
        ],
        check=True,
    )
    out, _ = rx.communicate(timeout=duration + 5)
    after = tc_classes(tc_if)
    return json.loads(out.strip()), tc_delta(before, after)


def close(val: float, exp: float, tol: float = 0.10, floor: float = 0.35) -> bool:
    return abs(val - exp) <= max(exp * tol, floor)


# --------------------------------------------------------------------- main

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--worker-tx-ul", action="store_true")
    p.add_argument("--worker-rx-ul", action="store_true")
    p.add_argument("--worker-tx-dl", action="store_true")
    p.add_argument("--worker-rx-dl", action="store_true")
    p.add_argument("--flows", default="[]")
    p.add_argument("--duration", type=float, default=4.0)
    p.add_argument("--tx-dur", type=float, default=0.0)
    p.add_argument("--warm", type=float, default=1.0)
    p.add_argument("--tail", type=float, default=0.3)

    # Parametri attesi dal profilo configs/sessions_multi_ue.json
    p.add_argument("--ue1-gbr", type=float, default=10.0)
    p.add_argument("--ue1-mbr", type=float, default=20.0)
    p.add_argument("--ue2-gbr", type=float, default=2.0)
    p.add_argument("--ue2-mbr", type=float, default=5.0)
    p.add_argument("--ue3-rate", type=float, default=5.0)
    p.add_argument("--tc-ul-if", default="veth-n6")
    p.add_argument("--tc-dl-if", default="veth-n3")
    args = p.parse_args()

    if args.worker_tx_ul:
        worker_tx_ul(json.loads(args.flows), args.duration)
        return
    if args.worker_rx_ul:
        worker_rx_ul(args.duration, args.tx_dur, args.warm, args.tail)
        return
    if args.worker_tx_dl:
        worker_tx_dl(json.loads(args.flows), args.duration)
        return
    if args.worker_rx_dl:
        worker_rx_dl(args.duration, args.tx_dur, args.warm, args.tail)
        return

    if os.geteuid() != 0:
        sys.exit("Errore: eseguire con sudo")

    ok_all = True
    empty_b = {
        "pkts": 0, "bad_csum": 0, "bad_outer_csum": 0, "qfis": {}, "tos_counts": {},
        "steady": {"mbps": 0.0, "pkts": 0, "af41": 0, "af43": 0, "ef": 0, "tos_counts": {}},
    }

    def check(label: str, cond: bool, detail: str = ""):
        nonlocal ok_all
        tag = "PASS" if cond else "FAIL"
        if not cond:
            ok_all = False
        print(f"[{tag}] {label} {detail}")

    try:
        # ------------------------------------------------------------------
        # TEST 1: UL parallelo asimmetrico (8 Mbps ciascuno)
        # UE 1 (10/20 Mbps) -> sotto GBR => 8 Mbps, 100% AF41 (0x88)
        # UE 2 (2/5 Mbps)   -> sopra MBR => 5 Mbps, ~40% AF41 (0x88) + ~60% AF43 (0x98)
        # ------------------------------------------------------------------
        print("\n=== TEST 1: Uplink parallelo asimmetrico (UE 1 [10/20] vs UE 2 [2/5] entrambi a 8 Mbps) ===")
        offer_asym = 8.0
        res1, dcls1 = run_parallel_ul(
            [
                {"teid": UE1_TEID_UL, "qfi": UE1_QFI, "ue_ip": UE1_IP, "sport": 4001, "rate_mbps": offer_asym},
                {"teid": UE2_TEID_UL, "qfi": UE2_QFI, "ue_ip": UE2_IP, "sport": 4002, "rate_mbps": offer_asym},
            ],
            duration=args.duration,
            tc_if=args.tc_ul_if,
        )
        u1 = res1["by_sport"].get("4001", empty_b)
        u2 = res1["by_sport"].get("4002", empty_b)
        s1, s2 = u1["steady"], u2["steady"]

        g1_share = s1["af41"] / s1["pkts"] if s1["pkts"] else 0.0
        g2_share = s2["af41"] / s2["pkts"] if s2["pkts"] else 0.0
        exp_g2 = args.ue2_gbr / args.ue2_mbr  # 2 / 5 = 0.40

        check(
            f"UE 1 (TEID {UE1_TEID_UL}, {args.ue1_gbr:.0f}/{args.ue1_mbr:.0f} Mbps): pasa a ~{offer_asym:.1f} Mbps, 100% Verde AF41",
            close(s1["mbps"], offer_asym)
            and g1_share >= 0.95
            and s1["af43"] == 0
            and u1["bad_csum"] == 0,
            f"(regime={s1['mbps']:.2f} Mbps, af41={s1['af41']}/{s1['pkts']}, af43={s1['af43']})",
        )
        check(
            f"UE 2 (TEID {UE2_TEID_UL}, {args.ue2_gbr:.0f}/{args.ue2_mbr:.0f} Mbps): tagliato a ~{args.ue2_mbr:.1f} Mbps, Verde ~{exp_g2:.2f} / Giallo ~{1-exp_g2:.2f}",
            close(s2["mbps"], args.ue2_mbr)
            and abs(g2_share - exp_g2) <= 0.12
            and s2["af43"] > 0
            and u2["bad_csum"] == 0,
            f"(regime={s2['mbps']:.2f} Mbps, verde={g2_share:.2f}, af41={s2['af41']}, af43={s2['af43']})",
        )
        check(
            "TC egress UL (veth-n6): entrambe le code 1:21 (AF41) e 1:22 (AF43) attive",
            dcls1.get("1:21", 0) > 0 and dcls1.get("1:22", 0) > 0 and dcls1.get("1:42", 0) == 0,
            f"(tc={dcls1})",
        )
        time.sleep(1.5)

        # ------------------------------------------------------------------
        # TEST 2: UL parallelo doppio overflow (UE 1 a 25 Mbps, UE 2 a 10 Mbps)
        # ------------------------------------------------------------------
        print("\n=== TEST 2: Uplink parallelo doppio overflow (UE 1 @ 25 Mbps, UE 2 @ 10 Mbps) ===")
        res2, dcls2 = run_parallel_ul(
            [
                {"teid": UE1_TEID_UL, "qfi": UE1_QFI, "ue_ip": UE1_IP, "sport": 4001, "rate_mbps": 1.25 * args.ue1_mbr},
                {"teid": UE2_TEID_UL, "qfi": UE2_QFI, "ue_ip": UE2_IP, "sport": 4002, "rate_mbps": 2.0 * args.ue2_mbr},
            ],
            duration=args.duration,
            tc_if=args.tc_ul_if,
        )
        u1_ov = res2["by_sport"].get("4001", empty_b)["steady"]
        u2_ov = res2["by_sport"].get("4002", empty_b)["steady"]

        g1_ov = u1_ov["af41"] / u1_ov["pkts"] if u1_ov["pkts"] else 0.0
        g2_ov = u2_ov["af41"] / u2_ov["pkts"] if u2_ov["pkts"] else 0.0
        exp_g1 = args.ue1_gbr / args.ue1_mbr  # 10 / 20 = 0.50

        check(
            f"UE 1 policed al proprio MBR ~{args.ue1_mbr:.0f} Mbps (Verde ~{exp_g1:.2f}, Giallo ~{1-exp_g1:.2f})",
            close(u1_ov["mbps"], args.ue1_mbr)
            and abs(g1_ov - exp_g1) <= 0.12
            and u1_ov["af43"] > 0,
            f"(regime={u1_ov['mbps']:.2f} Mbps, verde={g1_ov:.2f}, af41={u1_ov['af41']}, af43={u1_ov['af43']})",
        )
        check(
            f"UE 2 policed al proprio MBR ~{args.ue2_mbr:.0f} Mbps senza interferenze da UE 1",
            close(u2_ov["mbps"], args.ue2_mbr)
            and abs(g2_ov - exp_g2) <= 0.12
            and u2_ov["af43"] > 0,
            f"(regime={u2_ov['mbps']:.2f} Mbps, verde={g2_ov:.2f}, af41={u2_ov['af41']}, af43={u2_ov['af43']}, tc={dcls2})",
        )
        time.sleep(1.5)

        # ------------------------------------------------------------------
        # TEST 3: Downlink parallelo asimmetrico (UE 1 vs UE 2 entrambi a 8 Mbps)
        # ------------------------------------------------------------------
        print("\n=== TEST 3: Downlink parallelo asimmetrico (UE 1 [7001] vs UE 2 [7002] entrambi a 8 Mbps) ===")
        res_dl, dcls_dl = run_parallel_dl(
            [
                {"ue_ip": UE1_IP, "rate_mbps": offer_asym},
                {"ue_ip": UE2_IP, "rate_mbps": offer_asym},
            ],
            duration=args.duration,
            tc_if=args.tc_dl_if,
        )
        d1 = res_dl["by_teid"].get(str(UE1_TEID_DL), empty_b)
        d2 = res_dl["by_teid"].get(str(UE2_TEID_DL), empty_b)
        sd1, sd2 = d1["steady"], d2["steady"]

        gd1 = sd1["af41"] / sd1["pkts"] if sd1["pkts"] else 0.0
        gd2 = sd2["af41"] / sd2["pkts"] if sd2["pkts"] else 0.0

        check(
            f"DL UE 1 (TEID {UE1_TEID_DL}, QFI {UE1_QFI}): ~{offer_asym:.1f} Mbps, 100% outer AF41 (0x88)",
            close(sd1["mbps"], offer_asym)
            and gd1 >= 0.95
            and d1["bad_outer_csum"] == 0
            and d1["qfis"].get(str(UE1_QFI), 0) == d1["pkts"],
            f"(regime={sd1['mbps']:.2f} Mbps, af41={sd1['af41']}/{sd1['pkts']}, qfis={d1['qfis']})",
        )
        check(
            f"DL UE 2 (TEID {UE2_TEID_DL}, QFI {UE2_QFI}): tagliato a ~{args.ue2_mbr:.1f} Mbps, Verde ~{exp_g2:.2f}",
            close(sd2["mbps"], args.ue2_mbr)
            and abs(gd2 - exp_g2) <= 0.12
            and sd2["af43"] > 0
            and d2["bad_outer_csum"] == 0
            and d2["qfis"].get(str(UE2_QFI), 0) == d2["pkts"],
            f"(regime={sd2['mbps']:.2f} Mbps, verde={gd2:.2f}, af41={sd2['af41']}, af43={sd2['af43']}, tc={dcls_dl})",
        )
        time.sleep(1.5)

        # ------------------------------------------------------------------
        # TEST 4: Upgrade live (update_qer) del solo UE 2 (qer_id=3 -> 10/20 Mbps)
        # ------------------------------------------------------------------
        print("\n=== TEST 4: Cambio profilo a caldo solo su UE 2 (qer_id=3: 2/5 -> 10/20 Mbps) ===")
        r_up = send_cp({
            "cmd": "update_qer",
            "five_qi": 2,
            "qer_id": UE2_QER_UL,
            "qfi": UE2_QFI,
            "gbr_ul_mbps": int(args.ue1_gbr),
            "mbr_ul_mbps": int(args.ue1_mbr),
            "burst_bytes": 15000,
        })
        check("update_qer su qer_id=3 (UE 2) accettato", r_up.get("ok") is True)

        res4, _ = run_parallel_ul(
            [
                {"teid": UE1_TEID_UL, "qfi": UE1_QFI, "ue_ip": UE1_IP, "sport": 4001, "rate_mbps": offer_asym},
                {"teid": UE2_TEID_UL, "qfi": UE2_QFI, "ue_ip": UE2_IP, "sport": 4002, "rate_mbps": offer_asym},
            ],
            duration=args.duration,
            tc_if=args.tc_ul_if,
        )
        s1_up = res4["by_sport"].get("4001", empty_b)["steady"]
        s2_up = res4["by_sport"].get("4002", empty_b)["steady"]
        g2_up = s2_up["af41"] / s2_up["pkts"] if s2_up["pkts"] else 0.0

        check(
            f"Dopo upgrade UE 2: entrambi passano a ~{offer_asym:.1f} Mbps con 100% Verde AF41",
            close(s1_up["mbps"], offer_asym)
            and close(s2_up["mbps"], offer_asym)
            and g2_up >= 0.95
            and s2_up["af43"] == 0,
            f"(UE1={s1_up['mbps']:.2f} Mbps, UE2={s2_up['mbps']:.2f} Mbps, UE2_af41={s2_up['af41']}/{s2_up['pkts']})",
        )
        time.sleep(1.5)

        # ------------------------------------------------------------------
        # TEST 5: Coesistenza Multi-UE + Multi-Classe (UE 1 5QI=2 vs UE 3 5QI=82 URLLC)
        # ------------------------------------------------------------------
        print("\n=== TEST 5: Coesistenza UE 1 (5QI=2 Video 1:21) + UE 3 (5QI=82 URLLC 1:11, 5/5 Mbps) ===")
        qd_before = tc_qdisc_drops(args.tc_ul_if)
        res5, dcls5 = run_parallel_ul(
            [
                {"teid": UE1_TEID_UL, "qfi": UE1_QFI, "ue_ip": UE1_IP, "sport": 4001, "rate_mbps": offer_asym},
                {"teid": UE3_TEID_UL, "qfi": UE3_QFI, "ue_ip": UE3_IP, "sport": 4003, "rate_mbps": 1.6 * args.ue3_rate},
            ],
            duration=args.duration,
            tc_if=args.tc_ul_if,
        )
        qd_delta = tc_delta(qd_before, tc_qdisc_drops(args.tc_ul_if))

        u1_m = res5["by_sport"].get("4001", empty_b)["steady"]
        u3_m = res5["by_sport"].get("4003", empty_b)["steady"]
        ef3_share = u3_m["ef"] / u3_m["pkts"] if u3_m["pkts"] else 0.0

        check(
            f"UE 1 (5QI=2) intatto su 1:21 (~{offer_asym:.1f} Mbps, AF41)",
            close(u1_m["mbps"], offer_asym) and u1_m["af41"] == u1_m["pkts"] and dcls5.get("1:21", 0) > 0,
            f"(regime={u1_m['mbps']:.2f} Mbps, af41={u1_m['af41']}/{u1_m['pkts']})",
        )
        check(
            f"UE 3 (5QI=82 URLLC) policed in XDP a ~{args.ue3_rate:.1f} Mbps, 100% EF (0xB8) in 1:11, 0 drop pfifo 11:",
            close(u3_m["mbps"], args.ue3_rate)
            and ef3_share >= 0.99
            and dcls5.get("1:11", 0) > 0
            and qd_delta.get("11:", 0) == 0,
            f"(regime={u3_m['mbps']:.2f} Mbps, ef={u3_m['ef']}/{u3_m['pkts']}, tc={dcls5}, qd_drops={qd_delta})",
        )

    finally:
        # Ripristina il contratto originale di UE 2 (2/5 Mbps) per mantenere il profilo idempotente
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(0.5)
            restore = {
                "cmd": "update_qer",
                "five_qi": 2,
                "qer_id": UE2_QER_UL,
                "qfi": UE2_QFI,
                "gbr_ul_mbps": int(args.ue2_gbr),
                "mbr_ul_mbps": int(args.ue2_mbr),
                "burst_bytes": 15000,
            }
            sock.sendto(json.dumps(restore).encode(), CP_ADDR)
            sock.recvfrom(1024)
            sock.close()
        except Exception:
            pass

    print("\n" + ("=== TUTTI I TEST MULTI-UE SUPERATI ===" if ok_all else "=== ALCUNI TEST MULTI-UE FALLITI ==="))
    sys.exit(0 if ok_all else 1)


if __name__ == "__main__":
    main()