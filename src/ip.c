#include "ip.h"

#include "arp.h"
#include "ethernet.h"
#include "icmp.h"
#include "net.h"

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
        total_len < hdr_len || total_len > buf->len)
        return;

    uint16_t saved_checksum = hdr->hdr_checksum16;
    hdr->hdr_checksum16 = 0;
    uint16_t calc_checksum = checksum16((uint16_t *)buf->data, hdr_len);
    if (calc_checksum != saved_checksum)
        return;
    hdr->hdr_checksum16 = saved_checksum;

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
    net_add_protocol(NET_PROTOCOL_IP, ip_in);
}