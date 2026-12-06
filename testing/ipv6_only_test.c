#include "driver.h"
#include "ethernet.h"
#include "ipv6.h"
#include "net.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int tx_ipv6_echo_reply_seen = 0;
static int tx_non_ipv6_seen = 0;

static const uint8_t peer_mac[NET_MAC_LEN] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02};
static const uint8_t peer_ip6[NET_IPV6_LEN] = {
    0xfc, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};

int driver_open() { return 0; }
int driver_recv(buf_t *buf) { (void)buf; return 0; }
void driver_close() {}

int driver_send(buf_t *buf) {
    assert(buf->len >= sizeof(ether_hdr_t));
    ether_hdr_t *eth = (ether_hdr_t *)buf->data;
    uint16_t proto = swap16(eth->protocol16);
    if (proto == NET_PROTOCOL_IPV6) {
        ipv6_hdr_t *ip6 = (ipv6_hdr_t *)(buf->data + sizeof(ether_hdr_t));
        if (ip6->next_hdr == NET_PROTOCOL_ICMPV6 &&
            buf->data[sizeof(ether_hdr_t) + sizeof(ipv6_hdr_t)] == ICMPV6_ECHO_REPLY) {
            tx_ipv6_echo_reply_seen++;
        }
    } else {
        tx_non_ipv6_seen++;
    }
    return 0;
}

int main(void) {
    assert(net_init() == 0);

    // IPv4 and ARP must not be registered in IPV6_ONLY mode
    buf_t dummy;
    assert(buf_init(&dummy, 20) == 0);
    uint8_t dummy_mac[NET_MAC_LEN] = {0};
    assert(net_in(&dummy, NET_PROTOCOL_IP, dummy_mac) == -1);
    assert(net_in(&dummy, NET_PROTOCOL_ARP, dummy_mac) == -1);

    // IPv6 ICMPv6 Echo Request should succeed
    buf_t ping_buf;
    size_t icmp6_len = sizeof(icmpv6_hdr_t) + 4;
    assert(buf_init(&ping_buf, sizeof(ether_hdr_t) + sizeof(ipv6_hdr_t) + icmp6_len) == 0);
    ether_hdr_t *eth = (ether_hdr_t *)ping_buf.data;
    memcpy(eth->dst, net_if_mac, NET_MAC_LEN);
    memcpy(eth->src, peer_mac, NET_MAC_LEN);
    eth->protocol16 = swap16(NET_PROTOCOL_IPV6);

    ipv6_hdr_t *ip6 = (ipv6_hdr_t *)(ping_buf.data + sizeof(ether_hdr_t));
    ip6->ver_tc_fl32 = swap32((uint32_t)IP_VERSION_6 << 28);
    ip6->payload_len16 = swap16((uint16_t)icmp6_len);
    ip6->next_hdr = NET_PROTOCOL_ICMPV6;
    ip6->hop_limit = 64;
    memcpy(ip6->src_ip, peer_ip6, NET_IPV6_LEN);
    memcpy(ip6->dst_ip, net_if_ipv6, NET_IPV6_LEN);

    icmpv6_hdr_t *ic6 = (icmpv6_hdr_t *)(ping_buf.data + sizeof(ether_hdr_t) + sizeof(ipv6_hdr_t));
    ic6->type = ICMPV6_ECHO_REQUEST;
    ic6->code = 0;
    ic6->id16 = swap16(1);
    ic6->seq16 = swap16(1);
    memcpy((uint8_t *)ic6 + sizeof(icmpv6_hdr_t), "v6ok", 4);

    ethernet_in(&ping_buf);
    assert(tx_ipv6_echo_reply_seen == 1);
    assert(tx_non_ipv6_seen == 0);

    printf("ipv6_only_test passed!\n");
    return 0;
}
