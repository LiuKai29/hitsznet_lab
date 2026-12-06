#!/usr/bin/env python3
"""Real-time protocol stack visualizer for hitsznet_lab.

Reads telemetry JSON snapshots exported by `monitor_export_json` (default:
`/tmp/net_monitor.json`) and displays real-time line charts, protocol
distribution, and TCP connection/error metrics using matplotlib.

Supports `--simulate` to preview live charts with synthetic data and `--check`
for headless verification.
"""

import argparse
import json
import os
import random
import sys
import time
from collections import deque


DEFAULT_JSON_PATH = "/tmp/net_monitor.json"


def load_stats(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def compute_summary(stats: dict) -> dict:
    proto_counts = {
        "ARP": stats.get("arp_rx", 0) + stats.get("arp_tx", 0),
        "IPv4": stats.get("ip_rx", 0) + stats.get("ip_tx", 0),
        "IPv6": stats.get("ipv6_rx", 0) + stats.get("ipv6_tx", 0),
        "ICMP": stats.get("icmp_rx", 0) + stats.get("icmp_tx", 0),
        "UDP": stats.get("udp_rx", 0) + stats.get("udp_tx", 0),
        "TCP": stats.get("tcp_rx", 0) + stats.get("tcp_tx", 0),
    }
    total_proto = sum(proto_counts.values())
    proto_shares = {
        k: (100.0 * v / total_proto if total_proto > 0 else 0.0)
        for k, v in proto_counts.items()
    }
    return {
        "eth_rx": stats.get("eth_rx", 0),
        "eth_tx": stats.get("eth_tx", 0),
        "errors": stats.get("ip_err", 0) + stats.get("udp_err", 0),
        "tcp_active": stats.get("tcp_active_conns", 0),
        "tcp_open": stats.get("tcp_conn_open", 0),
        "tcp_close": stats.get("tcp_conn_close", 0),
        "proto_counts": proto_counts,
        "proto_shares": proto_shares,
    }


def next_simulated_stats(prev: dict) -> dict:
    s = dict(prev)
    s["timestamp"] = int(time.time())
    d_ip_rx = random.randint(1, 6)
    d_ip_tx = random.randint(1, 5)
    d_tcp_rx = random.randint(0, 4)
    d_tcp_tx = random.randint(0, 4)
    d_udp = random.randint(0, 2)
    d_icmp = random.randint(0, 2)
    d_v6 = random.randint(0, 2)
    d_arp = random.randint(0, 1)

    s["arp_rx"] += d_arp
    s["arp_tx"] += d_arp
    s["ip_rx"] += d_ip_rx
    s["ip_tx"] += d_ip_tx
    s["ipv6_rx"] += d_v6
    s["ipv6_tx"] += d_v6
    s["icmp_rx"] += d_icmp
    s["icmp_tx"] += d_icmp
    s["udp_rx"] += d_udp
    s["udp_tx"] += d_udp
    s["tcp_rx"] += d_tcp_rx
    s["tcp_tx"] += d_tcp_tx
    s["eth_rx"] += d_ip_rx + d_arp + d_v6
    s["eth_tx"] += d_ip_tx + d_arp + d_v6
    if random.random() < 0.25:
        s["tcp_conn_open"] += 1
    if s["tcp_conn_open"] > s["tcp_conn_close"] and random.random() < 0.2:
        s["tcp_conn_close"] += 1
    s["tcp_active_conns"] = max(0, s["tcp_conn_open"] - s["tcp_conn_close"])
    return s


def run_gui(json_path: str, simulate: bool, interval_ms: int) -> None:
    import matplotlib.pyplot as plt
    from matplotlib.animation import FuncAnimation

    history_len = 60
    t_hist = deque(maxlen=history_len)
    rx_hist = deque(maxlen=history_len)
    tx_hist = deque(maxlen=history_len)

    sim_state = {
        "timestamp": int(time.time()),
        "eth_rx": 0, "eth_tx": 0, "arp_rx": 0, "arp_tx": 0,
        "ip_rx": 0, "ip_tx": 0, "ip_err": 0, "ipv6_rx": 0, "ipv6_tx": 0,
        "icmp_rx": 0, "icmp_tx": 0, "udp_rx": 0, "udp_tx": 0, "udp_err": 0,
        "tcp_rx": 0, "tcp_tx": 0, "tcp_conn_open": 0, "tcp_conn_close": 0,
        "tcp_active_conns": 0, "rx_bytes": 0, "tx_bytes": 0,
    }
    tick = [0]

    fig, axes = plt.subplots(1, 3, figsize=(14, 4.5))
    fig.suptitle("HITSZ Net Stack Real-Time Monitor", fontsize=13, fontweight="bold")

    def update(_frame):
        nonlocal sim_state
        tick[0] += 1
        if simulate:
            sim_state = next_simulated_stats(sim_state)
            stats = sim_state
        elif os.path.exists(json_path):
            try:
                stats = load_stats(json_path)
            except (OSError, json.JSONDecodeError):
                stats = sim_state
        else:
            stats = sim_state

        summary = compute_summary(stats)
        t_hist.append(tick[0])
        rx_hist.append(summary["eth_rx"])
        tx_hist.append(summary["eth_tx"])

        ax_line, ax_pie, ax_bar = axes
        ax_line.clear()
        ax_line.plot(t_hist, rx_hist, label="ETH RX", color="#2563eb", linewidth=2)
        ax_line.plot(t_hist, tx_hist, label="ETH TX", color="#16a34a", linewidth=2)
        ax_line.set_title("Packet Throughput (Cumulative)")
        ax_line.set_xlabel("Sample")
        ax_line.set_ylabel("Packets")
        ax_line.legend(loc="upper left")
        ax_line.grid(True, alpha=0.3)

        ax_pie.clear()
        labels = [k for k, v in summary["proto_counts"].items() if v > 0]
        values = [summary["proto_counts"][k] for k in labels]
        if values:
            ax_pie.pie(values, labels=labels, autopct="%1.1f%%", startangle=90)
        else:
            ax_pie.text(0.5, 0.5, "No traffic yet", ha="center", va="center")
        ax_pie.set_title("Protocol Distribution")

        ax_bar.clear()
        metrics = ["TCP Open", "TCP Close", "TCP Active", "Errors"]
        mvals = [
            summary["tcp_open"],
            summary["tcp_close"],
            summary["tcp_active"],
            summary["errors"],
        ]
        colors = ["#0ea5e9", "#64748b", "#22c55e", "#ef4444"]
        ax_bar.bar(metrics, mvals, color=colors)
        ax_bar.set_title("Connections & Errors")
        ax_bar.set_ylabel("Count")
        ax_bar.grid(True, axis="y", alpha=0.3)

        plt.tight_layout()

    _ani = FuncAnimation(fig, update, interval=interval_ms, cache_frame_data=False)
    plt.show()


def main() -> int:
    parser = argparse.ArgumentParser(description="Real-time protocol stack monitor GUI")
    parser.add_argument("--json", default=DEFAULT_JSON_PATH, help="Path to telemetry JSON")
    parser.add_argument("--simulate", action="store_true", help="Simulate live traffic")
    parser.add_argument("--interval", type=int, default=500, help="Refresh interval (ms)")
    parser.add_argument("--check", action="store_true", help="Run headless self-check")
    args = parser.parse_args()

    if args.check:
        sample = next_simulated_stats({
            "eth_rx": 10, "eth_tx": 8, "arp_rx": 1, "arp_tx": 1,
            "ip_rx": 5, "ip_tx": 4, "ip_err": 0, "ipv6_rx": 2, "ipv6_tx": 2,
            "icmp_rx": 1, "icmp_tx": 1, "udp_rx": 1, "udp_tx": 1, "udp_err": 0,
            "tcp_rx": 3, "tcp_tx": 2, "tcp_conn_open": 1, "tcp_conn_close": 0,
            "tcp_active_conns": 1,
        })
        summary = compute_summary(sample)
        assert summary["eth_rx"] >= 10
        assert sum(summary["proto_shares"].values()) > 99.0
        print("monitor_gui.py self-check passed!")
        return 0

    run_gui(args.json, args.simulate, args.interval)
    return 0


if __name__ == "__main__":
    sys.exit(main())
