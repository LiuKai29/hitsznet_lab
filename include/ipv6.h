#ifndef IPV6_H
#define IPV6_H

#include "net.h"

#define IP_VERSION_6 6
#define IPV6_DEFAULT_HOP_LIMIT 64

#define ICMPV6_ECHO_REQUEST 128
#define ICMPV6_ECHO_REPLY 129
#define ICMPV6_NS 135
#define ICMPV6_NA 136

#define NDP_OPT_SRC_LINK_ADDR 1
#define NDP_OPT_TGT_LINK_ADDR 2

#pragma pack(1)
typedef struct ipv6_hdr {
    uint32_t ver_tc_fl32;                // 版本(4) + 流量类别(8) + 流标签(20)
    uint16_t payload_len16;              // 载荷长度
    uint8_t next_hdr;                    // 下一个首部
    uint8_t hop_limit;                   // 跳数限制
    uint8_t src_ip[NET_IPV6_LEN];        // 源IPv6地址
    uint8_t dst_ip[NET_IPV6_LEN];        // 目的IPv6地址
} ipv6_hdr_t;

typedef struct icmpv6_hdr {
    uint8_t type;
    uint8_t code;
    uint16_t checksum16;
    uint16_t id16;
    uint16_t seq16;
} icmpv6_hdr_t;

typedef struct ndp_msg {
    uint8_t type;
    uint8_t code;
    uint16_t checksum16;
    uint32_t flags32;
    uint8_t target_ip[NET_IPV6_LEN];
    uint8_t opt_type;
    uint8_t opt_len;
    uint8_t link_addr[NET_MAC_LEN];
} ndp_msg_t;
#pragma pack()

void ipv6_init(void);
void ipv6_in(buf_t *buf, uint8_t *src_mac);
void ipv6_out(buf_t *buf, const uint8_t *dst_ip6, uint8_t next_hdr);
void dual_stack_out(buf_t *buf, const uint8_t *dst_ip6, uint8_t protocol);

// 地址转换与映射
void ipv4_to_ipv6_mapped(const uint8_t *ip4, uint8_t *ip6);
int is_ipv4_mapped_ipv6(const uint8_t *ip6);
int ipv6_mapped_to_ipv4(const uint8_t *ip6, uint8_t *ip4);
char *ipv6tos(const uint8_t *ip6);
int stoipv6(const char *str, uint8_t *ip6);
uint16_t ipv6_checksum(uint8_t next_hdr, buf_t *buf, const uint8_t *src_ip6, const uint8_t *dst_ip6);

#endif
