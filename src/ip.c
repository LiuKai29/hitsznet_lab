#include "ip.h"

#include "arp.h"
#include "ethernet.h"
#include "icmp.h"
#include "map.h"
#include "monitor.h"
#include "net.h"

#include <string.h>
#include <time.h>

#define IP_REASM_MAX_SEGS 64
#define IP_REASM_MAX_PKTS 16
#define IP_REASM_MAX_DATA 65536

typedef struct ip_reasm_key {
    uint8_t src_ip[NET_IP_LEN];
    uint8_t dst_ip[NET_IP_LEN];
    uint16_t id16;
    uint8_t protocol;
} ip_reasm_key_t;

typedef struct ip_reasm_seg {
    uint32_t start;
    uint32_t end;
} ip_reasm_seg_t;

typedef struct ip_reasm_entry {
    ip_reasm_seg_t segs[IP_REASM_MAX_SEGS];
    size_t segs_count;
    uint32_t total_len;
    int has_last;
    time_t last_update;
    uint8_t data[IP_REASM_MAX_DATA];
} ip_reasm_entry_t;

static map_t ip_reasm_table;
static int ip_reasm_inited = 0;

static void ip_reasm_ensure_init(void) {
    if (!ip_reasm_inited) {
        map_init(&ip_reasm_table, sizeof(ip_reasm_key_t), sizeof(ip_reasm_entry_t),
                 IP_REASM_MAX_PKTS, IP_REASM_TIMEOUT_SEC, NULL, NULL);
        ip_reasm_inited = 1;
    }
}

static ip_reasm_key_t expired_reasm_keys[IP_REASM_MAX_PKTS];
static size_t expired_reasm_count = 0;
static time_t reasm_now = 0;

static void check_reasm_timeout(void *key, void *value, time_t *timestamp) {
    (void)timestamp;
    ip_reasm_entry_t *entry = (ip_reasm_entry_t *)value;
    if (reasm_now - entry->last_update >= IP_REASM_TIMEOUT_SEC) {
        if (expired_reasm_count < IP_REASM_MAX_PKTS) {
            expired_reasm_keys[expired_reasm_count++] = *(ip_reasm_key_t *)key;
        }
    }
}

static void ip_reasm_gc(void) {
    ip_reasm_ensure_init();
    expired_reasm_count = 0;
    reasm_now = time(NULL);
    map_foreach(&ip_reasm_table, check_reasm_timeout);
    for (size_t i = 0; i < expired_reasm_count; i++) {
        map_delete(&ip_reasm_table, &expired_reasm_keys[i]);
    }
}

static void ip_reasm_insert_seg(ip_reasm_entry_t *entry, uint32_t start, uint32_t end) {
    if (start >= end)
        return;

    size_t i = 0;
    while (i < entry->segs_count && entry->segs[i].end < start) {
        i++;
    }

    // Merge all overlapping or adjacent segments [start, end]
    while (i < entry->segs_count && entry->segs[i].start <= end) {
        if (entry->segs[i].start < start)
            start = entry->segs[i].start;
        if (entry->segs[i].end > end)
            end = entry->segs[i].end;
        // Remove seg[i] by shifting left
        for (size_t j = i + 1; j < entry->segs_count; j++) {
            entry->segs[j - 1] = entry->segs[j];
        }
        entry->segs_count--;
    }

    if (entry->segs_count >= IP_REASM_MAX_SEGS)
        return;

    for (size_t j = entry->segs_count; j > i; j--) {
        entry->segs[j] = entry->segs[j - 1];
    }
    entry->segs[i].start = start;
    entry->segs[i].end = end;
    entry->segs_count++;
}

/**
 * @brief 处理IP分片重组
 *
 * @param buf 去掉IP头部后的分片载荷
 * @param hdr 保存的IP首部
 * @return int 1表示重组完成且buf已更新为完整载荷，0表示尚需等待更多分片，-1表示出错
 */
static int ip_reasm_in(buf_t *buf, const ip_hdr_t *hdr) {
    ip_reasm_gc();

    uint16_t flags_frag = swap16(hdr->flags_fragment16);
    uint32_t offset = (uint32_t)(flags_frag & 0x1FFF) * IP_HDR_OFFSET_PER_BYTE;
    int mf = (flags_frag & IP_MORE_FRAGMENT) != 0;
    uint32_t frag_len = (uint32_t)buf->len;

    if (offset + frag_len > IP_REASM_MAX_DATA)
        return -1;

    ip_reasm_key_t key;
    memcpy(key.src_ip, hdr->src_ip, NET_IP_LEN);
    memcpy(key.dst_ip, hdr->dst_ip, NET_IP_LEN);
    key.id16 = hdr->id16;
    key.protocol = hdr->protocol;

    ip_reasm_entry_t *existing = (ip_reasm_entry_t *)map_get(&ip_reasm_table, &key);
    ip_reasm_entry_t local_entry;
    ip_reasm_entry_t *entry = existing;
    if (!entry) {
        memset(&local_entry, 0, sizeof(local_entry));
        entry = &local_entry;
    }

    memcpy(entry->data + offset, buf->data, frag_len);
    ip_reasm_insert_seg(entry, offset, offset + frag_len);
    if (!mf) {
        entry->has_last = 1;
        entry->total_len = offset + frag_len;
    }
    entry->last_update = time(NULL);

    if (entry->has_last && entry->segs_count == 1 &&
        entry->segs[0].start == 0 && entry->segs[0].end == entry->total_len) {
        uint32_t total = entry->total_len;
        if (buf_init(buf, total) != 0) {
            if (existing)
                map_delete(&ip_reasm_table, &key);
            return -1;
        }
        memcpy(buf->data, entry->data, total);
        if (existing)
            map_delete(&ip_reasm_table, &key);
        return 1;
    }

    if (!existing) {
        map_set(&ip_reasm_table, &key, entry);
    } else {
        // Refresh timestamp in map_table
        map_set(&ip_reasm_table, &key, existing);
    }
    return 0;
}

size_t ip_reasm_table_size(void) {
    ip_reasm_gc();
    return map_size(&ip_reasm_table);
}

/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_mac 源mac地址
 */
void ip_in(buf_t *buf, uint8_t *src_mac) {
    (void)src_mac;
    if (buf->len < sizeof(ip_hdr_t))
        return;

    ip_hdr_t *hdr = (ip_hdr_t *)buf->data;
    size_t hdr_len = (size_t)hdr->hdr_len * IP_HDR_LEN_PER_BYTE;
    uint16_t total_len = swap16(hdr->total_len16);
    if (hdr->version != IP_VERSION_4 || hdr_len < sizeof(ip_hdr_t) ||
        total_len < hdr_len || total_len > buf->len) {
        monitor_record(MON_IP_ERR, 0);
        return;
    }

    uint16_t saved_checksum = hdr->hdr_checksum16;
    hdr->hdr_checksum16 = 0;
    uint16_t calc_checksum = checksum16((uint16_t *)buf->data, hdr_len);
    if (calc_checksum != saved_checksum) {
        monitor_record(MON_IP_ERR, 0);
        return;
    }
    hdr->hdr_checksum16 = saved_checksum;
    monitor_record(MON_IP_RX, total_len);

    if (memcmp(hdr->dst_ip, net_if_ip, NET_IP_LEN) != 0)
        return;

    if (buf->len > total_len && buf_remove_padding(buf, buf->len - total_len) != 0)
        return;

    ip_hdr_t saved_hdr;
    uint8_t saved_opts[60 - sizeof(ip_hdr_t)];
    memcpy(&saved_hdr, hdr, sizeof(ip_hdr_t));
    if (hdr_len > sizeof(ip_hdr_t))
        memcpy(saved_opts, buf->data + sizeof(ip_hdr_t), hdr_len - sizeof(ip_hdr_t));

    if (buf_remove_header(buf, hdr_len) != 0)
        return;

    uint16_t flags_frag = swap16(saved_hdr.flags_fragment16);
    if ((flags_frag & IP_MORE_FRAGMENT) || (flags_frag & 0x1FFF) != 0) {
        int r = ip_reasm_in(buf, &saved_hdr);
        if (r <= 0)
            return;
    }

    if (net_in(buf, saved_hdr.protocol, saved_hdr.src_ip) != 0) {
        if (buf_add_header(buf, hdr_len) != 0)
            return;
        memcpy(buf->data, &saved_hdr, sizeof(ip_hdr_t));
        if (hdr_len > sizeof(ip_hdr_t))
            memcpy(buf->data + sizeof(ip_hdr_t), saved_opts, hdr_len - sizeof(ip_hdr_t));
        icmp_unreachable(buf, saved_hdr.src_ip, ICMP_CODE_PROTOCOL_UNREACH);
    }
}
/**
 * @brief 处理一个要发送的ip分片
 *
 * @param buf 要发送的分片
 * @param ip 目标ip地址
 * @param protocol 上层协议
 * @param id 数据包id
 * @param offset 分片offset，必须被8整除
 * @param mf 分片mf标志，是否有下一个分片
 */
void ip_fragment_out(buf_t *buf, uint8_t *ip, net_protocol_t protocol, int id, uint16_t offset, int mf) {
    if (buf_add_header(buf, sizeof(ip_hdr_t)) != 0)
        return;

    ip_hdr_t *hdr = (ip_hdr_t *)buf->data;
    hdr->version = IP_VERSION_4;
    hdr->hdr_len = sizeof(ip_hdr_t) / IP_HDR_LEN_PER_BYTE;
    hdr->tos = 0;
    hdr->total_len16 = swap16((uint16_t)buf->len);
    hdr->id16 = swap16((uint16_t)id);
    uint16_t flags_frag = (offset / IP_HDR_OFFSET_PER_BYTE) & 0x1FFF;
    if (mf)
        flags_frag |= IP_MORE_FRAGMENT;
    hdr->flags_fragment16 = swap16(flags_frag);
    hdr->ttl = IP_DEFALUT_TTL;
    hdr->protocol = (uint8_t)protocol;
    hdr->hdr_checksum16 = 0;
    memcpy(hdr->src_ip, net_if_ip, NET_IP_LEN);
    memcpy(hdr->dst_ip, ip, NET_IP_LEN);
    hdr->hdr_checksum16 = checksum16((uint16_t *)hdr, sizeof(ip_hdr_t));

    monitor_record(MON_IP_TX, buf->len);
    arp_out(buf, ip);
}

/**
 * @brief 处理一个要发送的ip数据包
 *
 * @param buf 要处理的包
 * @param ip 目标ip地址
 * @param protocol 上层协议
 */
void ip_out(buf_t *buf, uint8_t *ip, net_protocol_t protocol) {
    static uint16_t ip_id = 0;
    size_t max_payload = ETHERNET_MAX_TRANSPORT_UNIT - sizeof(ip_hdr_t);
    int id = ip_id++;

    if (buf->len <= max_payload) {
        ip_fragment_out(buf, ip, protocol, id, 0, 0);
        return;
    }

    size_t frag_size = (max_payload / IP_HDR_OFFSET_PER_BYTE) * IP_HDR_OFFSET_PER_BYTE;
    size_t offset = 0;
    while (buf->len - offset > max_payload) {
        buf_t ip_buf;
        if (buf_init(&ip_buf, frag_size) != 0)
            return;
        memcpy(ip_buf.data, buf->data + offset, frag_size);
        ip_fragment_out(&ip_buf, ip, protocol, id, (uint16_t)offset, 1);
        offset += frag_size;
    }

    size_t last_len = buf->len - offset;
    buf_t ip_buf;
    if (buf_init(&ip_buf, last_len) != 0)
        return;
    memcpy(ip_buf.data, buf->data + offset, last_len);
    ip_fragment_out(&ip_buf, ip, protocol, id, (uint16_t)offset, 0);
}

/**
 * @brief 初始化ip协议
 *
 */
void ip_init() {
    ip_reasm_ensure_init();
    net_add_protocol(NET_PROTOCOL_IP, ip_in);
}