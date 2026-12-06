#include "arp.h"
#include "driver.h"
#include "ethernet.h"
#include "icmp.h"
#include "ip.h"
#include "ipv6.h"
#include "net.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint8_t last_tx_frame[2048];
static size_t last_tx_len = 0;
static uint16_t last_tx_ethertype = 0;
static int tx_ipv6_echo_reply_seen = 0;
static int tx_ndp_na_seen = 0;
static int tx_ipv4_seen = 0;
static int tx_ipv6_seen = 0;

static const uint8_t peer_mac[NET_MAC_LEN] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01};
static const uint8_t peer_ip6[NET_IPV6_LEN] = {
    0xfc, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};

int driver_open() { return 0; }
int driver_recv(buf_t *buf) { (void)buf; return 0; }
void driver_close() {}

int driver_send(buf_t *buf) {
    assert(buf->len >= sizeof(ether_hdr_t));
    assert(buf->len <= sizeof(last_tx_frame));
    memcpy(last_tx_frame, buf->data, buf->len);
    last_tx_len = buf->len;

    ether_hdr_t *eth = (ether_hdr_t *)buf->data;
    last_tx_ethertype = swap16(eth->protocol16);
    if (last_tx_ethertype == NET_PROTOCOL_IP) {
        tx_ipv4_seen++;
    } else if (last_tx_ethertype == NET_PROTOCOL_IPV6) {
        tx_ipv6_seen++;
        ipv6_hdr_t *ip6 = (ipv6_hdr_t *)(buf->data + sizeof(ether_hdr_t));
        if (ip6->next_hdr == NET_PROTOCOL_ICMPV6) {
            uint8_t type = buf->data[sizeof(ether_hdr_t) + sizeof(ipv6_hdr_t)];
            if (type == ICMPV6_ECHO_REPLY)
                tx_ipv6_echo_reply_seen++;
            else if (type == ICMPV6_NA)
                tx_ndp_na_seen++;
        }
    }
    return 0;
}

int main(void) {
    assert(net_init() == 0);

    // 1. Address conversion & IPv4-mapped IPv6 tests
    uint8_t ip4[NET_IP_LEN] = {192, 168, 163, 103};
    uint8_t mapped[NET_IPV6_LEN];
    ipv4_to_ipv6_mapped(ip4, mapped);
    assert(is_ipv4_mapped_ipv6(mapped) == 1);
    assert(is_ipv4_mapped_ipv6(peer_ip6) == 0);
    assert(strcmp(ipv6tos(mapped), "::ffff:192.168.163.103") == 0);

    uint8_t extracted[NET_IP_LEN];
    assert(ipv6_mapped_to_ipv4(mapped, extracted) == 0);
    assert(memcmp(extracted, ip4, NET_IP_LEN) == 0);

    uint8_t parsed[NET_IPV6_LEN];
    assert(stoipv6("::ffff:192.168.163.103", parsed) == 0);
    assert(memcmp(parsed, mapped, NET_IPV6_LEN) == 0);
    assert(stoipv6("fc00::1", parsed) == 0);
    assert(memcmp(parsed, peer_ip6, NET_IPV6_LEN) == 0);

    // 2. Receive NDP Neighbor Solicitation -> expect Neighbor Advertisement
    buf_t ns_buf;
    assert(buf_init(&ns_buf, sizeof(ether_hdr_t) + sizeof(ipv6_hdr_t) + sizeof(ndp_msg_t)) == 0);
    ether_hdr_t *eth = (ether_hdr_t *)ns_buf.data;
    memcpy(eth->dst, net_if_mac, NET_MAC_LEN);
    memcpy(eth->src, peer_mac, NET_MAC_LEN);
    eth->protocol16 = swap16(NET_PROTOCOL_IPV6);

    ipv6_hdr_t *ip6 = (ipv6_hdr_t *)(ns_buf.data + sizeof(ether_hdr_t));
    ip6->ver_tc_fl32 = swap32((uint32_t)IP_VERSION_6 << 28);
    ip6->payload_len16 = swap16(sizeof(ndp_msg_t));
    ip6->next_hdr = NET_PROTOCOL_ICMPV6;
    ip6->hop_limit = 255;
    memcpy(ip6->src_ip, peer_ip6, NET_IPV6_LEN);
    memcpy(ip6->dst_ip, net_if_ipv6, NET_IPV6_LEN);

    ndp_msg_t *ns = (ndp_msg_t *)(ns_buf.data + sizeof(ether_hdr_t) + sizeof(ipv6_hdr_t));
    memset(ns, 0, sizeof(ndp_msg_t));
    ns->type = ICMPV6_NS;
    memcpy(ns->target_ip, net_if_ipv6, NET_IPV6_LEN);
    ns->opt_type = NDP_OPT_SRC_LINK_ADDR;
    ns->opt_len = 1;
    memcpy(ns->link_addr, peer_mac, NET_MAC_LEN);

    ethernet_in(&ns_buf);
    assert(tx_ndp_na_seen == 1);

    // 3. Receive ICMPv6 Echo Request -> expect ICMPv6 Echo Reply
    buf_t ping_buf;
    size_t icmp6_len = sizeof(icmpv6_hdr_t) + 8;
    assert(buf_init(&ping_buf, sizeof(ether_hdr_t) + sizeof(ipv6_hdr_t) + icmp6_len) == 0);
    eth = (ether_hdr_t *)ping_buf.data;
    memcpy(eth->dst, net_if_mac, NET_MAC_LEN);
    memcpy(eth->src, peer_mac, NET_MAC_LEN);
    eth->protocol16 = swap16(NET_PROTOCOL_IPV6);

    ip6 = (ipv6_hdr_t *)(ping_buf.data + sizeof(ether_hdr_t));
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
    memcpy((uint8_t *)ic6 + sizeof(icmpv6_hdr_t), "hellov6!", 8);

    ethernet_in(&ping_buf);
    assert(tx_ipv6_echo_reply_seen == 1);

    // 4. Dual-stack send: IPv4-mapped goes via IPv4, native IPv6 goes via IPv6
    buf_t ds_buf;
    assert(buf_init(&ds_buf, 10) == 0);
    memcpy(ds_buf.data, "dualstack", 9);
    ds_buf.data[9] = '\0';
    int prev_v4 = tx_ipv4_seen;
    int prev_v6 = tx_ipv6_seen;
    dual_stack_out(&ds_buf, peer_ip6, NET_PROTOCOL_UDP);
    assert(tx_ipv6_seen == prev_v6 + 1);

    uint8_t mapped_peer[NET_IPV6_LEN];
    uint8_t peer_ip4[NET_IP_LEN] = {192, 168, 163, 1};
    ipv4_to_ipv6_mapped(peer_ip4, mapped_peer);
    // Pre-populate ARP via dual_stack_out -> ARP request is sent (EtherType ARP)
    assert(buf_init(&ds_buf, 10) == 0);
    dual_stack_out(&ds_buf, mapped_peer, NET_PROTOCOL_UDP);
    assert(last_tx_ethertype == NET_PROTOCOL_ARP || tx_ipv4_seen > prev_v4);

    printf("ipv6_test passed!\n");
    return 0;
}
