import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


ROOT = Path(__file__).resolve().parent.parent
EXE = ROOT / "croc-custom.exe"
CHARTS_DIR = ROOT / "charts"
BENCH_DIR = ROOT / "benchmarks"
N_TRIALS = 10
N_RTT_TRIALS = 5
N_DERP_TRIALS = 3


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


def parse_ms(pattern: str, text: str):
    m = re.search(pattern, text)
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2)
    if unit == "s":
        return val * 1000.0
    if unit in ("µs", "us", "Âµs"):
        return val / 1000.0
    return val


def summarize(trials, size_mb: float):
    ok_trials = [t for t in trials if t["hash_ok"]]
    walls = [t["wall_s"] for t in trials]
    setups = [t["pake_to_transport_ms"] for t in trials if t["pake_to_transport_ms"] is not None]
    q_opens = [t["quic_open_ms"] for t in trials if t["quic_open_ms"] is not None]
    tps = [size_mb / t["wall_s"] for t in ok_trials if t["wall_s"] > 0]
    res = {
        "n": len(trials),
        "success": len(ok_trials),
        "wall_median_s": round(float(np.median(walls)), 3),
        "wall_p95_s": round(float(np.percentile(walls, 95)), 3),
        "wall_min_s": round(float(np.min(walls)), 3),
        "wall_max_s": round(float(np.max(walls)), 3),
    }
    if setups:
        res["setup_median_ms"] = round(float(np.median(setups)), 2)
        res["setup_p95_ms"] = round(float(np.percentile(setups, 95)), 2)
    if q_opens:
        res["quic_open_median_ms"] = round(float(np.median(q_opens)), 2)
        res["quic_open_p95_ms"] = round(float(np.percentile(q_opens, 95)), 2)
    if tps:
        res["tp_median_MBps"] = round(float(np.median(tps)), 2)
        res["tp_p95_low_MBps"] = round(float(size_mb / np.percentile([t["wall_s"] for t in ok_trials], 95)), 2)
    return res


def wait_sender_ready(s_log: Path, timeout: float = 2.0):
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        if s_log.exists():
            txt = s_log.read_text(encoding="utf-8", errors="ignore")
            if "On the other computer" in txt or "Sending '" in txt or "local relay" in txt:
                return
        time.sleep(0.02)


def run_transfer(s_args, r_args, recv_dir: Path, expected_name: str, expected_hash: str, timeout: int = 35):
    if recv_dir.exists():
        shutil.rmtree(recv_dir, ignore_errors=True)
    recv_dir.mkdir(parents=True, exist_ok=True)
    s_log = recv_dir.parent / f"{recv_dir.name}_s.log"
    r_log = recv_dir.parent / f"{recv_dir.name}_r.log"
    with open(s_log, "w", encoding="utf-8") as sf, open(r_log, "w", encoding="utf-8") as rf:
        sp = subprocess.Popen([str(EXE)] + s_args, stdin=subprocess.DEVNULL, stdout=sf, stderr=subprocess.STDOUT)
        wait_sender_ready(s_log, timeout=1.5)
        # Measure from receiver launch so sender warm-up sleep is NOT counted as transfer time.
        t0 = time.perf_counter()
        rp = subprocess.Popen([str(EXE)] + r_args, stdin=subprocess.DEVNULL, stdout=rf, stderr=subprocess.STDOUT)
        while time.perf_counter() - t0 < timeout:
            if sp.poll() is not None and rp.poll() is not None:
                break
            time.sleep(0.015)
        wall = time.perf_counter() - t0
        s_rc, r_rc = sp.poll(), rp.poll()
        for p in (sp, rp):
            if p.poll() is None:
                p.kill()
            p.wait()
    slog = s_log.read_text(encoding="utf-8", errors="ignore")
    rlog = r_log.read_text(encoding="utf-8", errors="ignore")
    out_file = recv_dir / expected_name
    hash_ok = out_file.exists() and sha256(out_file) == expected_hash
    pake_r = parse_ms(r"peer-pake-complete elapsed=([0-9.]+)(ms|s|µs|us|Âµs)", rlog)
    tr_r = parse_ms(r"transport-ready elapsed=([0-9.]+)(ms|s|µs|us|Âµs)", rlog)
    setup_ms = round(max(tr_r - pake_r, 0.0), 2) if (pake_r is not None and tr_r is not None) else None
    q_open_ms = parse_ms(r"QUIC streams opened \(\d+ (?:streams|data \+ 1 control)\) in ([0-9.]+)(ms|s|µs|us|Âµs)", rlog)
    return {
        "rc": [s_rc, r_rc],
        "wall_s": round(wall, 3),
        "hash_ok": hash_ok,
        "pake_to_transport_ms": setup_ms,
        "quic_open_ms": round(q_open_ms, 2) if q_open_ms is not None else None,
        "zero_rtt": ("0-RTT=true" in slog or "0rtt=true" in rlog),
        "migrated": ("migrated=true" in rlog or "Connection Migration succeeded" in rlog),
    }


def start_relay(port_base: int, log_path: Path):
    ports = ",".join(str(port_base + k) for k in range(5))
    lf = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen(
        [str(EXE), "--ignore-stdin", "relay", "--ports", ports],
        stdin=subprocess.DEVNULL,
        stdout=lf,
        stderr=subprocess.STDOUT,
    )
    time.sleep(0.6)
    return proc, lf


def stop_relay(proc, lf):
    if proc is not None:
        proc.kill()
        proc.wait()
    if lf is not None:
        lf.close()


def main():
    CHARTS_DIR.mkdir(parents=True, exist_ok=True)
    BENCH_DIR.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="croc_n10_"))
    results = {"trials_per_config": N_TRIALS, "configs": {}, "rtt_0rtt_512k": [], "wan_2m": []}
    ts = int(time.time())

    try:
        f20 = tmp / "file20m.bin"
        f20.write_bytes(os.urandom(20 * 1024 * 1024))
        h20 = sha256(f20)

        f2 = tmp / "file2m.bin"
        f2.write_bytes(os.urandom(2 * 1024 * 1024))
        h2 = sha256(f2)

        f512k = tmp / "file512k.bin"
        f512k.write_bytes(os.urandom(512 * 1024))
        h512k = sha256(f512k)

        def run_relay_group(port_base: int, builder):
            rp, rlf = start_relay(port_base, tmp / f"relay_{port_base}.log")
            try:
                return builder(f"127.0.0.1:{port_base}")
            finally:
                stop_relay(rp, rlf)

        # 1. 20MB Relay (N=10)
        t_relay = run_relay_group(29510, lambda addr: [
            run_transfer(
                ["--ignore-stdin", "--yes", "--relay", addr, "--debug", "send", "--no-local", "--transport", "relay", "--code", f"n10-rel-{ts}-{i}", str(f20)],
                ["--ignore-stdin", "--yes", "--overwrite", "--relay", addr, "--out", str(tmp / "r_rel"), "--debug", f"n10-rel-{ts}-{i}"],
                tmp / "r_rel", "file20m.bin", h20,
            )
            for i in range(N_TRIALS)
        ])
        results["configs"]["relay_20m"] = summarize(t_relay, 20.0)
        print("relay_20m:", results["configs"]["relay_20m"])

        # 2. 20MB Auto (<128MB threshold -> croc upstream chooses relay) (N=10)
        t_auto = run_relay_group(29520, lambda addr: [
            run_transfer(
                ["--ignore-stdin", "--yes", "--relay", addr, "--debug", "send", "--no-local", "--transport", "auto", "--code", f"n10-auto-{ts}-{i}", str(f20)],
                ["--ignore-stdin", "--yes", "--overwrite", "--relay", addr, "--out", str(tmp / "r_auto"), "--debug", f"n10-auto-{ts}-{i}"],
                tmp / "r_auto", "file20m.bin", h20,
            )
            for i in range(N_TRIALS)
        ])
        results["configs"]["auto_20m"] = summarize(t_auto, 20.0)
        print("auto_20m:", results["configs"]["auto_20m"])

        # 3. 20MB QUIC 1-RTT (unique code per trial -> Overlapped STUN + 1-RTT) (N=10)
        t_q1 = run_relay_group(29530, lambda addr: [
            run_transfer(
                ["--ignore-stdin", "--yes", "--relay", addr, "--debug", "send", "--no-local", "--transport", "quic", "--code", f"n10-q1-{ts}-{i}", str(f20)],
                ["--ignore-stdin", "--yes", "--overwrite", "--relay", addr, "--out", str(tmp / "r_q1"), "--debug", f"n10-q1-{ts}-{i}"],
                tmp / "r_q1", "file20m.bin", h20,
            )
            for i in range(N_TRIALS)
        ])
        results["configs"]["quic_1rtt_20m"] = summarize(t_q1, 20.0)
        print("quic_1rtt_20m:", results["configs"]["quic_1rtt_20m"])

        # 4. 20MB QUIC 0-RTT (1 warmup + N=10 trials reusing same code)
        def run_q0(addr):
            z_code = f"n10-q0-{ts}"
            _ = run_transfer(
                ["--ignore-stdin", "--yes", "--relay", addr, "--debug", "send", "--no-local", "--transport", "quic", "--code", z_code, str(f20)],
                ["--ignore-stdin", "--yes", "--overwrite", "--relay", addr, "--out", str(tmp / "r_q0"), "--debug", z_code],
                tmp / "r_q0", "file20m.bin", h20,
            )
            return [
                run_transfer(
                    ["--ignore-stdin", "--yes", "--relay", addr, "--debug", "send", "--no-local", "--transport", "quic", "--code", z_code, str(f20)],
                    ["--ignore-stdin", "--yes", "--overwrite", "--relay", addr, "--out", str(tmp / "r_q0"), "--debug", z_code],
                    tmp / "r_q0", "file20m.bin", h20,
                )
                for _ in range(N_TRIALS)
            ]
        t_q0 = run_relay_group(29540, run_q0)
        s_q0 = summarize(t_q0, 20.0)
        s_q0["zero_rtt_hits"] = sum(1 for t in t_q0 if t["zero_rtt"])
        results["configs"]["quic_0rtt_20m"] = s_q0
        print("quic_0rtt_20m:", results["configs"]["quic_0rtt_20m"])

        # 5. Offline --local TCP vs --local QUIC (20MB, N=10)
        t_loc_tcp = [
            run_transfer(
                ["--ignore-stdin", "--yes", "--local", "--debug", "send", "--port", "29550", "--code", f"n10-ltcp-{ts}-{i}", str(f20)],
                ["--ignore-stdin", "--yes", "--overwrite", "--local", "--ip", "127.0.0.1:29550", "--out", str(tmp / "r_ltcp"), "--debug", f"n10-ltcp-{ts}-{i}"],
                tmp / "r_ltcp", "file20m.bin", h20,
            )
            for i in range(N_TRIALS)
        ]
        results["configs"]["local_tcp_20m"] = summarize(t_loc_tcp, 20.0)
        print("local_tcp_20m:", results["configs"]["local_tcp_20m"])

        t_loc_quic = [
            run_transfer(
                ["--ignore-stdin", "--yes", "--local", "--debug", "send", "--port", "29560", "--transport", "quic", "--code", f"n10-lquic-{ts}-{i}", str(f20)],
                ["--ignore-stdin", "--yes", "--overwrite", "--local", "--ip", "127.0.0.1:29560", "--out", str(tmp / "r_lquic"), "--debug", f"n10-lquic-{ts}-{i}"],
                tmp / "r_lquic", "file20m.bin", h20,
            )
            for i in range(N_TRIALS)
        ]
        results["configs"]["local_quic_20m"] = summarize(t_loc_quic, 20.0)
        print("local_quic_20m:", results["configs"]["local_quic_20m"])

        # 6. 20MB DERP (same-host behind local NAT, N=3 to document behavior cleanly)
        t_derp = run_relay_group(29570, lambda addr: [
            run_transfer(
                ["--ignore-stdin", "--yes", "--relay", addr, "--debug", "send", "--no-local", "--transport", "derp", "--code", f"n10-derp-{ts}-{i}", str(f20)],
                ["--ignore-stdin", "--yes", "--overwrite", "--relay", addr, "--out", str(tmp / "r_derp"), "--debug", f"n10-derp-{ts}-{i}"],
                tmp / "r_derp", "file20m.bin", h20, timeout=15,
            )
            for i in range(N_DERP_TRIALS)
        ])
        results["configs"]["derp_20m"] = summarize(t_derp, 20.0)
        print("derp_20m:", results["configs"]["derp_20m"])

        # 7. Dedicated 0-RTT vs 1-RTT Latency Sweep across WAN RTT (0, 50, 100, 200ms) on 512KB (--local -> isolates pure QUIC handshake from STUN)
        for rtt_ms in [0, 50, 100, 200]:
            delay_flag = f"{rtt_ms}ms" if rtt_ms > 0 else "0s"
            t_1rtt = []
            for i in range(N_RTT_TRIALS):
                code_1 = f"rtt1-{rtt_ms}-{ts}-{i}"
                t_1rtt.append(run_transfer(
                    ["--ignore-stdin", "--yes", "--local", "--debug", "send", "--port", "29575", "--transport", "quic", "--quic-sim-delay", delay_flag, "--code", code_1, str(f512k)],
                    ["--ignore-stdin", "--yes", "--overwrite", "--local", "--ip", "127.0.0.1:29575", "--out", str(tmp / f"r_rtt1_{rtt_ms}"), "--debug", code_1],
                    tmp / f"r_rtt1_{rtt_ms}", "file512k.bin", h512k,
                ))
            # Warmup once for 0-RTT ticket, then measure N_RTT_TRIALS
            code_0 = f"rtt0-{rtt_ms}-{ts}"
            _ = run_transfer(
                ["--ignore-stdin", "--yes", "--local", "--debug", "send", "--port", "29576", "--transport", "quic", "--quic-sim-delay", delay_flag, "--code", code_0, str(f512k)],
                ["--ignore-stdin", "--yes", "--overwrite", "--local", "--ip", "127.0.0.1:29576", "--out", str(tmp / f"r_rtt0_{rtt_ms}"), "--debug", code_0],
                tmp / f"r_rtt0_{rtt_ms}", "file512k.bin", h512k,
            )
            t_0rtt = [
                run_transfer(
                    ["--ignore-stdin", "--yes", "--local", "--debug", "send", "--port", "29576", "--transport", "quic", "--quic-sim-delay", delay_flag, "--code", code_0, str(f512k)],
                    ["--ignore-stdin", "--yes", "--overwrite", "--local", "--ip", "127.0.0.1:29576", "--out", str(tmp / f"r_rtt0_{rtt_ms}"), "--debug", code_0],
                    tmp / f"r_rtt0_{rtt_ms}", "file512k.bin", h512k,
                )
                for _ in range(N_RTT_TRIALS)
            ]
            s1 = summarize(t_1rtt, 0.5)
            s0 = summarize(t_0rtt, 0.5)
            entry = {
                "rtt_ms": rtt_ms,
                "one_rtt_open_ms": s1.get("quic_open_median_ms", 0.0),
                "zero_rtt_open_ms": s0.get("quic_open_median_ms", 0.0),
                "one_rtt_setup_ms": s1.get("setup_median_ms", 0.0),
                "zero_rtt_setup_ms": s0.get("setup_median_ms", 0.0),
                "one_rtt_wall_s": s1["wall_median_s"],
                "zero_rtt_wall_s": s0["wall_median_s"],
                "zero_rtt_hits": sum(1 for t in t_0rtt if t["zero_rtt"]),
                "n": N_RTT_TRIALS,
            }
            results["rtt_0rtt_512k"].append(entry)
            print("rtt_0rtt_512k:", entry)

        # 8. WAN Simulation Sweep (2MB file, N=10 each) with exact one-way loss
        wan_specs = [
            (29580, "wan_0ms_0pct", "0ms / 0% loss", 0.0, "0s", "0s"),
            (29590, "wan_20ms_1pct", "20ms / 1% loss", 0.01, "20ms", "0s"),
            (29600, "wan_20ms_2pct_mig", "20ms / 2% loss + Migrate", 0.02, "20ms", "150ms"),
        ]
        for p_base, key, label, loss, delay, mig in wan_specs:
            def run_wan_group(addr):
                out = []
                for i in range(N_TRIALS):
                    s_args = [
                        "--ignore-stdin", "--yes", "--relay", addr, "--debug", "send",
                        "--no-local", "--transport", "quic",
                        "--quic-sim-loss", str(loss), "--quic-sim-delay", delay,
                    ]
                    if mig != "0s":
                        s_args += ["--quic-migrate-after", mig]
                    s_args += ["--code", f"n10-{key}-{ts}-{i}", str(f2)]
                    out.append(
                        run_transfer(
                            s_args,
                            ["--ignore-stdin", "--yes", "--overwrite", "--relay", addr, "--out", str(tmp / f"r_{key}"), "--debug", f"n10-{key}-{ts}-{i}"],
                            tmp / f"r_{key}", "file2m.bin", h2, timeout=30,
                        )
                    )
                return out
            trials = run_relay_group(p_base, run_wan_group)
            summ = summarize(trials, 2.0)
            summ["label"] = label
            summ["migrated_hits"] = sum(1 for t in trials if t["migrated"])
            results["wan_2m"].append(summ)
            print("wan_2m:", summ)

        (BENCH_DIR / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")

        # --- Chart 1: True PAKE-to-Transport-Ready Latency (Median vs P95) ---
        c1_keys = ["relay_20m", "auto_20m", "local_tcp_20m", "local_quic_20m", "quic_1rtt_20m", "quic_0rtt_20m"]
        c1_labels = ["Relay\n(TCP)", "Auto (<128MB)\n(TCP)", "--local\nTCP", "--local\nQUIC", "QUIC 1-RTT\n(Overlapped STUN)", "QUIC 0-RTT\n(Overlapped STUN)"]
        c1_med = [results["configs"][k]["setup_median_ms"] for k in c1_keys]
        c1_p95 = [results["configs"][k]["setup_p95_ms"] for k in c1_keys]
        x = np.arange(len(c1_keys))
        w = 0.36
        plt.figure(figsize=(9.8, 4.8), dpi=160)
        b1 = plt.bar(x - w/2, c1_med, width=w, label="Median (ms)", color="#2ca02c")
        b2 = plt.bar(x + w/2, c1_p95, width=w, label="P95 (ms)", color="#1f77b4")
        plt.xticks(x, c1_labels, fontsize=8.8)
        plt.ylabel("Thoi gian tu peer-pake-complete -> transport-ready (ms)")
        plt.title("Thoi gian thiet lap kenh du lieu sau PAKE (N=10, File 20 MB - Overlapped Prebind)")
        plt.grid(axis="y", linestyle="--", alpha=0.4)
        plt.legend()
        for bar in list(b1) + list(b2):
            v = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2, v + max(c1_p95)*0.02, f"{v:.1f}", ha="center", va="bottom", fontsize=7.8)
        plt.ylim(top=max(c1_p95)*1.18)
        plt.tight_layout()
        plt.savefig(CHARTS_DIR / "chart1_setup_comparison.png")
        plt.close()

        # --- Chart 2: Same-Machine 20 MB End-to-End Throughput (Median) ---
        c2_keys = ["relay_20m", "auto_20m", "local_tcp_20m", "local_quic_20m", "quic_1rtt_20m", "quic_0rtt_20m"]
        c2_labels = ["Relay TCP", "Auto (<128M)", "--local TCP", "--local QUIC", "QUIC 1-RTT", "QUIC 0-RTT"]
        c2_med = [results["configs"][k]["tp_median_MBps"] for k in c2_keys]
        c2_wall_med = [results["configs"][k]["wall_median_s"] for k in c2_keys]
        c2_wall_p95 = [results["configs"][k]["wall_p95_s"] for k in c2_keys]
        colors_c2 = ["#4c78a8", "#6b9ac4", "#4c78a8", "#17becf", "#2ca02c", "#1b7f1b"]
        plt.figure(figsize=(9.5, 4.8), dpi=160)
        bars2 = plt.bar(c2_labels, c2_med, color=colors_c2, width=0.55)
        plt.ylabel("Thong luong dau-cuoi Median (MB/s) - File 20 MB")
        plt.title("So sanh thong luong 20 MB tren cung may Windows (N=10, GSO=false loopback)")
        plt.grid(axis="y", linestyle="--", alpha=0.4)
        for b, tp, wm, wp in zip(bars2, c2_med, c2_wall_med, c2_wall_p95):
            plt.text(b.get_x() + b.get_width()/2, tp + max(c2_med)*0.02, f"{tp:.1f} MB/s\n({wm:.2f}s / p95:{wp:.2f}s)", ha="center", va="bottom", fontsize=7.8, fontweight="bold")
        plt.ylim(top=max(c2_med)*1.22)
        plt.tight_layout()
        plt.savefig(CHARTS_DIR / "chart2_throughput_modes.png")
        plt.close()

        # --- Chart 3: Pure QUIC 1-RTT vs 0-RTT Handshake + Stream Open Latency across WAN RTTs ---
        r_labels = [f"{r['rtt_ms']} ms" for r in results["rtt_0rtt_512k"]]
        r_1rtt = [r["one_rtt_open_ms"] for r in results["rtt_0rtt_512k"]]
        r_0rtt = [r["zero_rtt_open_ms"] for r in results["rtt_0rtt_512k"]]
        xr = np.arange(len(r_labels))
        plt.figure(figsize=(8.8, 4.6), dpi=160)
        br1 = plt.bar(xr - w/2, r_1rtt, width=w, label="QUIC 1-RTT (Lan dau)", color="#1f77b4")
        br2 = plt.bar(xr + w/2, r_0rtt, width=w, label="QUIC 0-RTT (Resume cung --code)", color="#2ca02c")
        plt.xticks(xr, r_labels, fontsize=9.5)
        plt.xlabel("Do tre mang mo phong (Simulated WAN RTT)")
        plt.ylabel("Thoi gian QUIC Handshake + Mo 4 Stream (ms)")
        plt.title("Hieu qua giam do tre cua QUIC 0-RTT Resumption theo RTT mang (N=5, khong nhieu STUN)")
        plt.grid(axis="y", linestyle="--", alpha=0.4)
        plt.legend()
        for bar in list(br1) + list(br2):
            v = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2, v + max(r_1rtt)*0.02, f"{v:.1f}ms", ha="center", va="bottom", fontsize=8.2)
        plt.ylim(top=max(max(r_1rtt), 10)*1.22)
        plt.tight_layout()
        plt.savefig(CHARTS_DIR / "chart3_0rtt_vs_1rtt_rtt.png")
        plt.close()

        # --- Chart 4: WAN Simulation (2 MB, N=10, Median & P95 wall time) ---
        w_labels = [f"{w['label']}\n({w['success']}/{w['n']} OK)" for w in results["wan_2m"]]
        w_med = [w["wall_median_s"] for w in results["wan_2m"]]
        w_p95 = [w["wall_p95_s"] for w in results["wan_2m"]]
        xw = np.arange(len(w_labels))
        plt.figure(figsize=(8.6, 4.6), dpi=160)
        bw1 = plt.bar(xw - w/2, w_med, width=w, label="Median (s)", color="#2ca02c")
        bw2 = plt.bar(xw + w/2, w_p95, width=w, label="P95 (s)", color="#9467bd")
        plt.xticks(xw, w_labels, fontsize=9)
        plt.ylabel("Thoi gian hoan tat (s) - File 2 MB")
        plt.title("Kha nang chiu loi QUIC duoi RTT, mat goi va Hot Migration (N=10)")
        plt.grid(axis="y", linestyle="--", alpha=0.4)
        plt.legend()
        for bar in list(bw1) + list(bw2):
            v = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2, v + max(w_p95)*0.02, f"{v:.2f}s", ha="center", va="bottom", fontsize=8.5)
        plt.ylim(top=max(w_p95)*1.18)
        plt.tight_layout()
        plt.savefig(CHARTS_DIR / "chart3_wan_loss_migration.png")
        plt.close()

        print("Benchmark suite & charts complete!")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
