#include "ipv6.h"

#include "ethernet.h"
#include "ip.h"
#include "map.h"
#include "monitor.h"
#include "net.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

static map_t ndp_table;
static map_t ndp_buf;

static void ndp_buf_constuctor(void *dst, const void *src, size_t len) {
    (void)len;
    buf_copy((buf_t *)dst, (buf_t *)src, 0);
}

void ipv4_to_ipv6_mapped(const uint8_t *ip4, uint8_t *ip6) {
    memset(ip6, 0, 10);
    ip6[10] = 0xff;
    ip6[11] = 0xff;
    memcpy(ip6 + 12, ip4, NET_IP_LEN);
}

int is_ipv4_mapped_ipv6(const uint8_t *ip6) {
    for (int i = 0; i < 10; i++) {
        if (ip6[i] != 0)
            return 0;
    }
    return ip6[10] == 0xff && ip6[11] == 0xff;
}

int ipv6_mapped_to_ipv4(const uint8_t *ip6, uint8_t *ip4) {
    if (!is_ipv4_mapped_ipv6(ip6))
        return -1;
    memcpy(ip4, ip6 + 12, NET_IP_LEN);
    return 0;
}

char *ipv6tos(const uint8_t *ip6) {
    static char str[INET6_ADDRSTRLEN];
    if (is_ipv4_mapped_ipv6(ip6)) {
        snprintf(str, sizeof(str), "::ffff:%u.%u.%u.%u", ip6[12], ip6[13], ip6[14], ip6[15]);
        return str;
    }
    if (inet_ntop(AF_INET6, ip6, str, sizeof(str)) == NULL) {
        snprintf(str, sizeof(str), "::");
    }
    return str;
}

int stoipv6(const char *str, uint8_t *ip6) {
    if (!str || !ip6)
        return -1;
    if (inet_pton(AF_INET6, str, ip6) == 1)
        return 0;
    return -1;
}

uint16_t ipv6_checksum(uint8_t next_hdr, buf_t *buf, const uint8_t *src_ip6, const uint8_t *dst_ip6) {
    uint32_t sum = 0;
    const uint16_t *p = (const uint16_t *)src_ip6;
    for (size_t i = 0; i < NET_IPV6_LEN / 2; i++) {
        sum += p[i];
    }
    p = (const uint16_t *)dst_ip6;
    for (size_t i = 0; i < NET_IPV6_LEN / 2; i++) {
        sum += p[i];
    }

    uint32_t len_be = swap32((uint32_t)buf->len);
    const uint16_t *lp = (const uint16_t *)&len_be;
    sum += lp[0] + lp[1];

    uint8_t proto_field[4] = {0, 0, 0, next_hdr};
    const uint16_t *pp = (const uint16_t *)proto_field;
    sum += pp[0] + pp[1];

    const uint16_t *data = (const uint16_t *)buf->data;
    size_t remaining = buf->len;
    while (remaining > 1) {
        sum += *data++;
        remaining -= 2;
    }
    if (remaining == 1) {
        uint16_t tail = 0;
        *(uint8_t *)&tail = *(const uint8_t *)data;
        sum += tail;
    }

    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

static int ipv6_is_local_dst(const uint8_t *dst_ip6) {
    if (memcmp(dst_ip6, net_if_ipv6, NET_IPV6_LEN) == 0)
        return 1;

    uint8_t mapped_local[NET_IPV6_LEN];
    ipv4_to_ipv6_mapped(net_if_ip, mapped_local);
    if (memcmp(dst_ip6, mapped_local, NET_IPV6_LEN) == 0)
        return 1;

    // All-nodes multicast ff02::1
    static const uint8_t all_nodes[NET_IPV6_LEN] = {
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
    if (memcmp(dst_ip6, all_nodes, NET_IPV6_LEN) == 0)
        return 1;

    // Solicited-node multicast ff02::1:ffXX:XXXX matching net_if_ipv6
    if (dst_ip6[0] == 0xff && dst_ip6[1] == 0x02 &&
        dst_ip6[11] == 0x01 && dst_ip6[12] == 0xff &&
        memcmp(dst_ip6 + 13, net_if_ipv6 + 13, 3) == 0)
        return 1;

    return 0;
}

static void ndp_send_ns(const uint8_t *target_ip6) {
    if (buf_init(&txbuf, sizeof(ndp_msg_t)) != 0)
        return;

    ndp_msg_t *ns = (ndp_msg_t *)txbuf.data;
    memset(ns, 0, sizeof(ndp_msg_t));
    ns->type = ICMPV6_NS;
    ns->code = 0;
    ns->checksum16 = 0;
    ns->flags32 = 0;
    memcpy(ns->target_ip, target_ip6, NET_IPV6_LEN);
    ns->opt_type = NDP_OPT_SRC_LINK_ADDR;
    ns->opt_len = 1;
    memcpy(ns->link_addr, net_if_mac, NET_MAC_LEN);

    uint8_t sol_mcast[NET_IPV6_LEN] = {
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xff,
        target_ip6[13], target_ip6[14], target_ip6[15]};
    ns->checksum16 = ipv6_checksum(NET_PROTOCOL_ICMPV6, &txbuf, net_if_ipv6, sol_mcast);

    if (buf_add_header(&txbuf, sizeof(ipv6_hdr_t)) != 0)
        return;
    ipv6_hdr_t *ip6 = (ipv6_hdr_t *)txbuf.data;
    ip6->ver_tc_fl32 = swap32((uint32_t)IP_VERSION_6 << 28);
    ip6->payload_len16 = swap16((uint16_t)(txbuf.len - sizeof(ipv6_hdr_t)));
    ip6->next_hdr = NET_PROTOCOL_ICMPV6;
    ip6->hop_limit = 255;
    memcpy(ip6->src_ip, net_if_ipv6, NET_IPV6_LEN);
    memcpy(ip6->dst_ip, sol_mcast, NET_IPV6_LEN);

    uint8_t mcast_mac[NET_MAC_LEN] = {
        0x33, 0x33, sol_mcast[12], sol_mcast[13], sol_mcast[14], sol_mcast[15]};
    ethernet_out(&txbuf, mcast_mac, NET_PROTOCOL_IPV6);
}

static void ndp_send_na(const uint8_t *dst_ip6, const uint8_t *dst_mac, const uint8_t *target_ip6) {
    uint8_t dst_ip_copy[NET_IPV6_LEN];
    uint8_t dst_mac_copy[NET_MAC_LEN];
    uint8_t tgt_ip_copy[NET_IPV6_LEN];
    memcpy(dst_ip_copy, dst_ip6, NET_IPV6_LEN);
    memcpy(dst_mac_copy, dst_mac, NET_MAC_LEN);
    memcpy(tgt_ip_copy, target_ip6, NET_IPV6_LEN);

    if (buf_init(&txbuf, sizeof(ndp_msg_t)) != 0)
        return;

    ndp_msg_t *na = (ndp_msg_t *)txbuf.data;
    memset(na, 0, sizeof(ndp_msg_t));
    na->type = ICMPV6_NA;
    na->code = 0;
    na->flags32 = swap32(0x60000000u);  // Solicited + Override
    memcpy(na->target_ip, tgt_ip_copy, NET_IPV6_LEN);
    na->opt_type = NDP_OPT_TGT_LINK_ADDR;
    na->opt_len = 1;
    memcpy(na->link_addr, net_if_mac, NET_MAC_LEN);
    na->checksum16 = ipv6_checksum(NET_PROTOCOL_ICMPV6, &txbuf, net_if_ipv6, dst_ip_copy);

    if (buf_add_header(&txbuf, sizeof(ipv6_hdr_t)) != 0)
        return;
    ipv6_hdr_t *ip6 = (ipv6_hdr_t *)txbuf.data;
    ip6->ver_tc_fl32 = swap32((uint32_t)IP_VERSION_6 << 28);
    ip6->payload_len16 = swap16((uint16_t)(txbuf.len - sizeof(ipv6_hdr_t)));
    ip6->next_hdr = NET_PROTOCOL_ICMPV6;
    ip6->hop_limit = 255;
    memcpy(ip6->src_ip, net_if_ipv6, NET_IPV6_LEN);
    memcpy(ip6->dst_ip, dst_ip_copy, NET_IPV6_LEN);

    ethernet_out(&txbuf, dst_mac_copy, NET_PROTOCOL_IPV6);
}

static void icmpv6_in(buf_t *buf, const uint8_t *src_ip6, const uint8_t *dst_ip6, const uint8_t *src_mac) {
    (void)dst_ip6;
    if (buf->len < sizeof(icmpv6_hdr_t))
        return;

    uint8_t type = buf->data[0];
    if (type == ICMPV6_ECHO_REQUEST) {
        uint8_t src_copy[NET_IPV6_LEN];
        memcpy(src_copy, src_ip6, NET_IPV6_LEN);
        map_set(&ndp_table, src_copy, (void *)src_mac);

        if (buf_init(&txbuf, buf->len) != 0)
            return;
        memcpy(txbuf.data, buf->data, buf->len);
        icmpv6_hdr_t *reply = (icmpv6_hdr_t *)txbuf.data;
        reply->type = ICMPV6_ECHO_REPLY;
        reply->code = 0;
        reply->checksum16 = 0;
        reply->checksum16 = ipv6_checksum(NET_PROTOCOL_ICMPV6, &txbuf, net_if_ipv6, src_copy);
        ipv6_out(&txbuf, src_copy, NET_PROTOCOL_ICMPV6);
    } else if (type == ICMPV6_NS && buf->len >= sizeof(ndp_msg_t)) {
        ndp_msg_t ns;
        memcpy(&ns, buf->data, sizeof(ns));
        if (memcmp(ns.target_ip, net_if_ipv6, NET_IPV6_LEN) == 0) {
            if (ns.opt_type == NDP_OPT_SRC_LINK_ADDR) {
                map_set(&ndp_table, src_ip6, ns.link_addr);
            }
            ndp_send_na(src_ip6, src_mac, ns.target_ip);
        }
    } else if (type == ICMPV6_NA && buf->len >= sizeof(ndp_msg_t)) {
        ndp_msg_t na;
        memcpy(&na, buf->data, sizeof(na));
        if (na.opt_type == NDP_OPT_TGT_LINK_ADDR) {
            map_set(&ndp_table, na.target_ip, na.link_addr);
            buf_t *queued = (buf_t *)map_get(&ndp_buf, na.target_ip);
            if (queued) {
                buf_t send_buf;
                buf_copy(&send_buf, queued, 0);
                map_delete(&ndp_buf, na.target_ip);
                ethernet_out(&send_buf, na.link_addr, NET_PROTOCOL_IPV6);
            }
        }
    }
}

void ipv6_in(buf_t *buf, uint8_t *src_mac) {
    if (buf->len < sizeof(ipv6_hdr_t))
        return;

    ipv6_hdr_t hdr;
    memcpy(&hdr, buf->data, sizeof(hdr));
    uint32_t vtf = swap32(hdr.ver_tc_fl32);
    uint8_t version = (uint8_t)(vtf >> 28);
    uint16_t payload_len = swap16(hdr.payload_len16);

    if (version != IP_VERSION_6 || sizeof(ipv6_hdr_t) + payload_len > buf->len)
        return;

    monitor_record(MON_IPV6_RX, sizeof(ipv6_hdr_t) + payload_len);

    if (!ipv6_is_local_dst(hdr.dst_ip))
        return;

    if (buf->len > sizeof(ipv6_hdr_t) + payload_len) {
        if (buf_remove_padding(buf, buf->len - (sizeof(ipv6_hdr_t) + payload_len)) != 0)
            return;
    }

    if (buf_remove_header(buf, sizeof(ipv6_hdr_t)) != 0)
        return;

    if (hdr.next_hdr == NET_PROTOCOL_ICMPV6) {
        icmpv6_in(buf, hdr.src_ip, hdr.dst_ip, src_mac);
        return;
    }

    uint8_t mapped_src4[NET_IP_LEN];
    if (is_ipv4_mapped_ipv6(hdr.src_ip) && ipv6_mapped_to_ipv4(hdr.src_ip, mapped_src4) == 0) {
        net_in(buf, hdr.next_hdr, mapped_src4);
    } else {
        net_in(buf, hdr.next_hdr, hdr.src_ip);
    }
}

void ipv6_out(buf_t *buf, const uint8_t *dst_ip6, uint8_t next_hdr) {
    if (buf_add_header(buf, sizeof(ipv6_hdr_t)) != 0)
        return;

    ipv6_hdr_t *hdr = (ipv6_hdr_t *)buf->data;
    hdr->ver_tc_fl32 = swap32((uint32_t)IP_VERSION_6 << 28);
    hdr->payload_len16 = swap16((uint16_t)(buf->len - sizeof(ipv6_hdr_t)));
    hdr->next_hdr = next_hdr;
    hdr->hop_limit = IPV6_DEFAULT_HOP_LIMIT;
    memcpy(hdr->src_ip, net_if_ipv6, NET_IPV6_LEN);
    memcpy(hdr->dst_ip, dst_ip6, NET_IPV6_LEN);
    monitor_record(MON_IPV6_TX, buf->len);

    uint8_t *mac = (uint8_t *)map_get(&ndp_table, dst_ip6);
    if (mac) {
        ethernet_out(buf, mac, NET_PROTOCOL_IPV6);
    } else {
        if (!map_get(&ndp_buf, dst_ip6)) {
            map_set(&ndp_buf, dst_ip6, buf);
            ndp_send_ns(dst_ip6);
        }
    }
}

void dual_stack_out(buf_t *buf, const uint8_t *dst_ip6, uint8_t protocol) {
    uint8_t ip4[NET_IP_LEN];
    if (ipv6_mapped_to_ipv4(dst_ip6, ip4) == 0) {
        ip_out(buf, ip4, (net_protocol_t)protocol);
    } else {
        ipv6_out(buf, dst_ip6, protocol);
    }
}

void ipv6_init(void) {
    map_init(&ndp_table, NET_IPV6_LEN, NET_MAC_LEN, 0, ARP_TIMEOUT_SEC, NULL, NULL);
    map_init(&ndp_buf, NET_IPV6_LEN, sizeof(buf_t), 0, ARP_MIN_INTERVAL, NULL, ndp_buf_constuctor);
    net_add_protocol(NET_PROTOCOL_IPV6, ipv6_in);
}
