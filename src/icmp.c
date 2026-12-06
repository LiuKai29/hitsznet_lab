#include "icmp.h"

#include "ip.h"
#include "map.h"
#include "monitor.h"
#include "net.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#define ICMP_PING_PAYLOAD_LEN 32

typedef struct ping_key {
    uint16_t id;
    uint16_t seq;
} ping_key_t;

typedef struct ping_entry {
    uint8_t target_ip[NET_IP_LEN];
    struct timespec send_ts;
    time_t send_sec;
} ping_entry_t;

typedef struct ping_stats {
    size_t sent;
    size_t received;
    double min_rtt_ms;
    double max_rtt_ms;
    double sum_rtt_ms;
} ping_stats_t;

static map_t ping_table;
static ping_stats_t ping_stats;
static uint16_t ping_seq = 0;
static const uint16_t ping_id = 0x1234;
static int ping_inited = 0;

static void ping_ensure_init(void) {
    if (!ping_inited) {
        map_init(&ping_table, sizeof(ping_key_t), sizeof(ping_entry_t), 64, 0, NULL, NULL);
        memset(&ping_stats, 0, sizeof(ping_stats));
        ping_inited = 1;
    }
}

static double timespec_diff_ms(const struct timespec *end, const struct timespec *start) {
    double sec = (double)(end->tv_sec - start->tv_sec);
    double nsec = (double)(end->tv_nsec - start->tv_nsec);
    return sec * 1000.0 + nsec / 1e6;
}

/**
 * @brief 发送icmp响应
 *
 * @param req_buf 收到的icmp请求包
 * @param src_ip 源ip地址
 */
static void icmp_resp(buf_t *req_buf, uint8_t *src_ip) {
    if (buf_init(&txbuf, req_buf->len) != 0)
        return;
    memcpy(txbuf.data, req_buf->data, req_buf->len);

    icmp_hdr_t *hdr = (icmp_hdr_t *)txbuf.data;
    hdr->type = ICMP_TYPE_ECHO_REPLY;
    hdr->code = 0;
    hdr->checksum16 = 0;
    hdr->checksum16 = checksum16((uint16_t *)txbuf.data, txbuf.len);

    ip_out(&txbuf, src_ip, NET_PROTOCOL_ICMP);
}

/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_ip 源ip地址
 */
void icmp_in(buf_t *buf, uint8_t *src_ip) {
    if (buf->len < sizeof(icmp_hdr_t))
        return;

    monitor_record(MON_ICMP_RX, buf->len);
    icmp_hdr_t *hdr = (icmp_hdr_t *)buf->data;
    if (hdr->type == ICMP_TYPE_ECHO_REQUEST) {
        icmp_resp(buf, src_ip);
    } else if (hdr->type == ICMP_TYPE_ECHO_REPLY) {
        ping_ensure_init();
        ping_key_t key = {
            .id = swap16(hdr->id16),
            .seq = swap16(hdr->seq16),
        };
        ping_entry_t *entry = (ping_entry_t *)map_get(&ping_table, &key);
        if (!entry)
            return;

        time_t now_sec = time(NULL);
        if (now_sec - entry->send_sec >= ICMP_PING_TIMEOUT_SEC) {
            map_delete(&ping_table, &key);
            return;
        }

        struct timespec now_ts;
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        double rtt_ms = timespec_diff_ms(&now_ts, &entry->send_ts);
        if (rtt_ms < 0.0)
            rtt_ms = 0.0;

        ping_stats.received++;
        if (ping_stats.received == 1 || rtt_ms < ping_stats.min_rtt_ms)
            ping_stats.min_rtt_ms = rtt_ms;
        if (ping_stats.received == 1 || rtt_ms > ping_stats.max_rtt_ms)
            ping_stats.max_rtt_ms = rtt_ms;
        ping_stats.sum_rtt_ms += rtt_ms;

        printf("%zu bytes from %s: icmp_seq=%u ttl=%d time=%.2f ms\n",
               buf->len - sizeof(icmp_hdr_t), iptos(src_ip), key.seq, IP_DEFALUT_TTL, rtt_ms);
        map_delete(&ping_table, &key);
    }
}

/**
 * @brief 发送icmp不可达
 *
 * @param recv_buf 收到的ip数据包
 * @param src_ip 源ip地址
 * @param code icmp code，协议不可达或端口不可达
 */
void icmp_unreachable(buf_t *recv_buf, uint8_t *src_ip, icmp_code_t code) {
    if (recv_buf->len < sizeof(ip_hdr_t))
        return;

    ip_hdr_t *ip_hdr = (ip_hdr_t *)recv_buf->data;
    size_t ip_hdr_len = (size_t)ip_hdr->hdr_len * IP_HDR_LEN_PER_BYTE;
    size_t copy_len = ip_hdr_len + 8;
    if (copy_len > recv_buf->len)
        copy_len = recv_buf->len;

    if (buf_init(&txbuf, sizeof(icmp_hdr_t) + copy_len) != 0)
        return;

    icmp_hdr_t *hdr = (icmp_hdr_t *)txbuf.data;
    hdr->type = ICMP_TYPE_UNREACH;
    hdr->code = code;
    hdr->checksum16 = 0;
    hdr->id16 = 0;
    hdr->seq16 = 0;
    memcpy(txbuf.data + sizeof(icmp_hdr_t), recv_buf->data, copy_len);
    hdr->checksum16 = checksum16((uint16_t *)txbuf.data, txbuf.len);

    ip_out(&txbuf, src_ip, NET_PROTOCOL_ICMP);
}

/**
 * @brief 主动发起一次ICMP回显请求（PING）
 *
 * @param target_ip 目标IP地址
 */
void icmp_req(uint8_t *target_ip) {
    ping_ensure_init();
    if (buf_init(&txbuf, sizeof(icmp_hdr_t) + ICMP_PING_PAYLOAD_LEN) != 0)
        return;

    uint16_t seq = ++ping_seq;
    icmp_hdr_t *hdr = (icmp_hdr_t *)txbuf.data;
    hdr->type = ICMP_TYPE_ECHO_REQUEST;
    hdr->code = 0;
    hdr->checksum16 = 0;
    hdr->id16 = swap16(ping_id);
    hdr->seq16 = swap16(seq);

    uint8_t *payload = txbuf.data + sizeof(icmp_hdr_t);
    for (size_t i = 0; i < ICMP_PING_PAYLOAD_LEN; i++) {
        payload[i] = (uint8_t)('a' + (i % 26));
    }
    hdr->checksum16 = checksum16((uint16_t *)txbuf.data, txbuf.len);

    ping_key_t key = {
        .id = ping_id,
        .seq = seq,
    };
    ping_entry_t entry;
    memcpy(entry.target_ip, target_ip, NET_IP_LEN);
    clock_gettime(CLOCK_MONOTONIC, &entry.send_ts);
    entry.send_sec = time(NULL);

    map_set(&ping_table, &key, &entry);
    ping_stats.sent++;

    monitor_record(MON_ICMP_TX, txbuf.len);
    ip_out(&txbuf, target_ip, NET_PROTOCOL_ICMP);
}

static ping_key_t expired_ping_keys[64];
static size_t expired_ping_count = 0;
static time_t poll_now_sec = 0;

static void check_ping_timeout(void *key, void *value, time_t *timestamp) {
    (void)timestamp;
    ping_entry_t *entry = (ping_entry_t *)value;
    if (poll_now_sec - entry->send_sec >= ICMP_PING_TIMEOUT_SEC) {
        if (expired_ping_count < 64) {
            expired_ping_keys[expired_ping_count++] = *(ping_key_t *)key;
        }
    }
}

/**
 * @brief 检查并清理超时的ICMP请求
 *
 */
void icmp_ping_poll(void) {
    ping_ensure_init();
    expired_ping_count = 0;
    poll_now_sec = time(NULL);
    map_foreach(&ping_table, check_ping_timeout);
    for (size_t i = 0; i < expired_ping_count; i++) {
        printf("Request timeout for icmp_seq %u\n", expired_ping_keys[i].seq);
        map_delete(&ping_table, &expired_ping_keys[i]);
    }
}

/**
 * @brief 返回当前仍在等待回复的ICMP请求数
 *
 */
int icmp_ping_pending(void) {
    ping_ensure_init();
    return (int)map_size(&ping_table);
}

/**
 * @brief 打印PING统计信息
 *
 * @param target_ip 目标IP地址
 */
void icmp_ping_stats(const uint8_t *target_ip) {
    ping_ensure_init();
    size_t lost = ping_stats.sent > ping_stats.received ? (ping_stats.sent - ping_stats.received) : 0;
    double loss_pct = ping_stats.sent > 0 ? (100.0 * (double)lost / (double)ping_stats.sent) : 0.0;

    printf("\n--- %s ping statistics ---\n", iptos((uint8_t *)target_ip));
    printf("%zu packets transmitted, %zu packets received, %.1f%% packet loss\n",
           ping_stats.sent, ping_stats.received, loss_pct);
    if (ping_stats.received > 0) {
        double avg = ping_stats.sum_rtt_ms / (double)ping_stats.received;
        printf("round-trip min/avg/max = %.2f/%.2f/%.2f ms\n",
               ping_stats.min_rtt_ms, avg, ping_stats.max_rtt_ms);
    }
}

/**
 * @brief 重置PING状态和统计信息
 *
 */
void icmp_ping_reset(void) {
    ping_inited = 0;
    ping_seq = 0;
    ping_ensure_init();
}

/**
 * @brief 初始化icmp协议
 *
 */
void icmp_init() {
    ping_ensure_init();
    net_add_protocol(NET_PROTOCOL_ICMP, icmp_in);
}