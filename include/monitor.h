#ifndef MONITOR_H
#define MONITOR_H

#include <stddef.h>
#include <stdint.h>

#define MONITOR_DEFAULT_JSON_PATH "/tmp/net_monitor.json"

typedef enum monitor_event {
    MON_ETH_RX = 0,
    MON_ETH_TX,
    MON_ARP_RX,
    MON_ARP_TX,
    MON_IP_RX,
    MON_IP_TX,
    MON_IP_ERR,
    MON_IPV6_RX,
    MON_IPV6_TX,
    MON_ICMP_RX,
    MON_ICMP_TX,
    MON_UDP_RX,
    MON_UDP_TX,
    MON_UDP_ERR,
    MON_TCP_RX,
    MON_TCP_TX,
    MON_TCP_CONN_OPEN,
    MON_TCP_CONN_CLOSE
} monitor_event_t;

typedef struct monitor_stats {
    uint64_t eth_rx;
    uint64_t eth_tx;
    uint64_t arp_rx;
    uint64_t arp_tx;
    uint64_t ip_rx;
    uint64_t ip_tx;
    uint64_t ip_err;
    uint64_t ipv6_rx;
    uint64_t ipv6_tx;
    uint64_t icmp_rx;
    uint64_t icmp_tx;
    uint64_t udp_rx;
    uint64_t udp_tx;
    uint64_t udp_err;
    uint64_t tcp_rx;
    uint64_t tcp_tx;
    uint64_t tcp_conn_open;
    uint64_t tcp_conn_close;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
} monitor_stats_t;

void monitor_init(void);
void monitor_record(monitor_event_t ev, size_t bytes);
const monitor_stats_t *monitor_get_stats(void);
int monitor_export_json(const char *path);
void monitor_poll(void);

#endif
