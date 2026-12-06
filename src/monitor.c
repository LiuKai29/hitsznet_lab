#include "monitor.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static monitor_stats_t g_stats;
static time_t last_export_sec = 0;

void monitor_init(void) {
    memset(&g_stats, 0, sizeof(g_stats));
    last_export_sec = 0;
}

void monitor_record(monitor_event_t ev, size_t bytes) {
    switch (ev) {
        case MON_ETH_RX:
            g_stats.eth_rx++;
            g_stats.rx_bytes += bytes;
            break;
        case MON_ETH_TX:
            g_stats.eth_tx++;
            g_stats.tx_bytes += bytes;
            break;
        case MON_ARP_RX:
            g_stats.arp_rx++;
            break;
        case MON_ARP_TX:
            g_stats.arp_tx++;
            break;
        case MON_IP_RX:
            g_stats.ip_rx++;
            break;
        case MON_IP_TX:
            g_stats.ip_tx++;
            break;
        case MON_IP_ERR:
            g_stats.ip_err++;
            break;
        case MON_IPV6_RX:
            g_stats.ipv6_rx++;
            break;
        case MON_IPV6_TX:
            g_stats.ipv6_tx++;
            break;
        case MON_ICMP_RX:
            g_stats.icmp_rx++;
            break;
        case MON_ICMP_TX:
            g_stats.icmp_tx++;
            break;
        case MON_UDP_RX:
            g_stats.udp_rx++;
            break;
        case MON_UDP_TX:
            g_stats.udp_tx++;
            break;
        case MON_UDP_ERR:
            g_stats.udp_err++;
            break;
        case MON_TCP_RX:
            g_stats.tcp_rx++;
            break;
        case MON_TCP_TX:
            g_stats.tcp_tx++;
            break;
        case MON_TCP_CONN_OPEN:
            g_stats.tcp_conn_open++;
            break;
        case MON_TCP_CONN_CLOSE:
            g_stats.tcp_conn_close++;
            break;
    }
}

const monitor_stats_t *monitor_get_stats(void) {
    return &g_stats;
}

int monitor_export_json(const char *path) {
    if (!path)
        path = MONITOR_DEFAULT_JSON_PATH;
    char tmp_path[512];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
    FILE *fp = fopen(tmp_path, "w");
    if (!fp)
        return -1;

    uint64_t active_conns = g_stats.tcp_conn_open > g_stats.tcp_conn_close
                                ? (g_stats.tcp_conn_open - g_stats.tcp_conn_close)
                                : 0;

    fprintf(fp,
            "{\n"
            "  \"timestamp\": %ld,\n"
            "  \"eth_rx\": %llu,\n"
            "  \"eth_tx\": %llu,\n"
            "  \"arp_rx\": %llu,\n"
            "  \"arp_tx\": %llu,\n"
            "  \"ip_rx\": %llu,\n"
            "  \"ip_tx\": %llu,\n"
            "  \"ip_err\": %llu,\n"
            "  \"ipv6_rx\": %llu,\n"
            "  \"ipv6_tx\": %llu,\n"
            "  \"icmp_rx\": %llu,\n"
            "  \"icmp_tx\": %llu,\n"
            "  \"udp_rx\": %llu,\n"
            "  \"udp_tx\": %llu,\n"
            "  \"udp_err\": %llu,\n"
            "  \"tcp_rx\": %llu,\n"
            "  \"tcp_tx\": %llu,\n"
            "  \"tcp_conn_open\": %llu,\n"
            "  \"tcp_conn_close\": %llu,\n"
            "  \"tcp_active_conns\": %llu,\n"
            "  \"rx_bytes\": %llu,\n"
            "  \"tx_bytes\": %llu\n"
            "}\n",
            (long)time(NULL),
            (unsigned long long)g_stats.eth_rx,
            (unsigned long long)g_stats.eth_tx,
            (unsigned long long)g_stats.arp_rx,
            (unsigned long long)g_stats.arp_tx,
            (unsigned long long)g_stats.ip_rx,
            (unsigned long long)g_stats.ip_tx,
            (unsigned long long)g_stats.ip_err,
            (unsigned long long)g_stats.ipv6_rx,
            (unsigned long long)g_stats.ipv6_tx,
            (unsigned long long)g_stats.icmp_rx,
            (unsigned long long)g_stats.icmp_tx,
            (unsigned long long)g_stats.udp_rx,
            (unsigned long long)g_stats.udp_tx,
            (unsigned long long)g_stats.udp_err,
            (unsigned long long)g_stats.tcp_rx,
            (unsigned long long)g_stats.tcp_tx,
            (unsigned long long)g_stats.tcp_conn_open,
            (unsigned long long)g_stats.tcp_conn_close,
            (unsigned long long)active_conns,
            (unsigned long long)g_stats.rx_bytes,
            (unsigned long long)g_stats.tx_bytes);
    fclose(fp);
    return rename(tmp_path, path);
}

void monitor_poll(void) {
#ifndef TEST
    time_t now = time(NULL);
    if (now - last_export_sec >= 1) {
        last_export_sec = now;
        monitor_export_json(MONITOR_DEFAULT_JSON_PATH);
    }
#endif
}
