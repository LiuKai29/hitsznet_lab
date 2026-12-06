#include "arp.h"
#include "driver.h"
#include "ethernet.h"
#include "icmp.h"
#include "ip.h"
#include "net.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint8_t delivered_payloads[4][4096];
static size_t delivered_lens[4];
static uint8_t delivered_src_ips[4][NET_IP_LEN];
static int delivered_count = 0;

static void mock_udp_in(buf_t *buf, uint8_t *src_ip) {
    assert(delivered_count < 4);
    assert(buf->len <= sizeof(delivered_payloads[0]));
    memcpy(delivered_payloads[delivered_count], buf->data, buf->len);
    delivered_lens[delivered_count] = buf->len;
    memcpy(delivered_src_ips[delivered_count], src_ip, NET_IP_LEN);
    delivered_count++;
}

int driver_open() { return 0; }
int driver_recv(buf_t *buf) { (void)buf; return 0; }
int driver_send(buf_t *buf) { (void)buf; return 0; }
void driver_close() {}

static void feed_ip_fragment(const uint8_t *src_ip, uint16_t id, uint16_t offset_bytes, int mf,
                             const uint8_t *payload, size_t len) {
    buf_t buf;
    assert(buf_init(&buf, sizeof(ip_hdr_t) + len) == 0);
    ip_hdr_t *hdr = (ip_hdr_t *)buf.data;
    hdr->version = IP_VERSION_4;
    hdr->hdr_len = sizeof(ip_hdr_t) / IP_HDR_LEN_PER_BYTE;
    hdr->tos = 0;
    hdr->total_len16 = swap16((uint16_t)(sizeof(ip_hdr_t) + len));
    hdr->id16 = swap16(id);
    uint16_t flags_frag = (offset_bytes / IP_HDR_OFFSET_PER_BYTE) & 0x1FFF;
    if (mf)
        flags_frag |= IP_MORE_FRAGMENT;
    hdr->flags_fragment16 = swap16(flags_frag);
    hdr->ttl = IP_DEFALUT_TTL;
    hdr->protocol = NET_PROTOCOL_UDP;
    hdr->hdr_checksum16 = 0;
    memcpy(hdr->src_ip, src_ip, NET_IP_LEN);
    memcpy(hdr->dst_ip, net_if_ip, NET_IP_LEN);
    hdr->hdr_checksum16 = checksum16((uint16_t *)hdr, sizeof(ip_hdr_t));
    memcpy(buf.data + sizeof(ip_hdr_t), payload, len);

    uint8_t dummy_mac[NET_MAC_LEN] = {0};
    ip_in(&buf, dummy_mac);
}

int main(void) {
    assert(net_init() == 0);
    net_add_protocol(NET_PROTOCOL_UDP, mock_udp_in);

    uint8_t src_a[NET_IP_LEN] = {10, 0, 0, 1};
    uint8_t src_b[NET_IP_LEN] = {10, 0, 0, 2};

    // Test 1: Interleaved out-of-order A1 -> B2 -> B1 -> A2
    uint8_t pkt_a[40];
    uint8_t pkt_b[45];
    for (size_t i = 0; i < sizeof(pkt_a); i++) pkt_a[i] = (uint8_t)('A' + (i % 26));
    for (size_t i = 0; i < sizeof(pkt_b); i++) pkt_b[i] = (uint8_t)('a' + (i % 26));

    feed_ip_fragment(src_a, 100, 0, 1, pkt_a, 24);         // A1
    assert(delivered_count == 0);
    assert(ip_reasm_table_size() == 1);

    feed_ip_fragment(src_b, 200, 16, 0, pkt_b + 16, 29);   // B2 (unequal length)
    assert(delivered_count == 0);
    assert(ip_reasm_table_size() == 2);

    feed_ip_fragment(src_b, 200, 0, 1, pkt_b, 16);         // B1
    assert(delivered_count == 1);
    assert(delivered_lens[0] == sizeof(pkt_b));
    assert(memcmp(delivered_payloads[0], pkt_b, sizeof(pkt_b)) == 0);
    assert(ip_reasm_table_size() == 1);

    feed_ip_fragment(src_a, 100, 24, 0, pkt_a + 24, 16);   // A2
    assert(delivered_count == 2);
    assert(delivered_lens[1] == sizeof(pkt_a));
    assert(memcmp(delivered_payloads[1], pkt_a, sizeof(pkt_a)) == 0);
    assert(ip_reasm_table_size() == 0);

    // Test 2: 3 unequal-length fragments arriving 3 -> 1 -> 2
    uint8_t pkt_c[81];
    for (size_t i = 0; i < sizeof(pkt_c); i++) pkt_c[i] = (uint8_t)(i & 0xff);
    feed_ip_fragment(src_a, 300, 64, 0, pkt_c + 64, 17);   // frag 3 (len 17)
    feed_ip_fragment(src_a, 300, 0, 1, pkt_c, 24);         // frag 1 (len 24)
    assert(delivered_count == 2);
    feed_ip_fragment(src_a, 300, 24, 1, pkt_c + 24, 40);   // frag 2 (len 40)
    assert(delivered_count == 3);
    assert(delivered_lens[2] == sizeof(pkt_c));
    assert(memcmp(delivered_payloads[2], pkt_c, sizeof(pkt_c)) == 0);
    assert(ip_reasm_table_size() == 0);

    printf("ip_reasm_test passed!\n");
    return 0;
}
