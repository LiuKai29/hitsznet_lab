#include "arp.h"
#include "driver.h"
#include "ethernet.h"
#include "icmp.h"
#include "ip.h"
#include "net.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint8_t rx_queue[8][2048];
static size_t rx_lens[8];
static int rx_head = 0;
static int rx_tail = 0;
static int tx_icmp_req_count = 0;
static int drop_seq3 = 1;

static const uint8_t peer_mac[NET_MAC_LEN] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
static const uint8_t peer_ip[NET_IP_LEN] = {192, 168, 163, 1};

static void enqueue_rx(const uint8_t *data, size_t len) {
    assert((rx_tail + 1) % 8 != rx_head);
    memcpy(rx_queue[rx_tail], data, len);
    rx_lens[rx_tail] = len;
    rx_tail = (rx_tail + 1) % 8;
}

int driver_open() {
    return 0;
}

int driver_recv(buf_t *buf) {
    if (rx_head == rx_tail)
        return 0;
    size_t len = rx_lens[rx_head];
    if (buf_init(buf, len) != 0)
        return -1;
    memcpy(buf->data, rx_queue[rx_head], len);
    rx_head = (rx_head + 1) % 8;
    return 1;
}

int driver_send(buf_t *buf) {
    if (buf->len < sizeof(ether_hdr_t))
        return 0;
    ether_hdr_t *eth = (ether_hdr_t *)buf->data;
    uint16_t proto = swap16(eth->protocol16);
    if (proto == NET_PROTOCOL_ARP) {
        arp_pkt_t *arp = (arp_pkt_t *)(buf->data + sizeof(ether_hdr_t));
        if (swap16(arp->opcode16) == ARP_REQUEST) {
            uint8_t frame[sizeof(ether_hdr_t) + sizeof(arp_pkt_t)];
            ether_hdr_t *reth = (ether_hdr_t *)frame;
            memcpy(reth->dst, eth->src, NET_MAC_LEN);
            memcpy(reth->src, peer_mac, NET_MAC_LEN);
            reth->protocol16 = swap16(NET_PROTOCOL_ARP);

            arp_pkt_t *rarp = (arp_pkt_t *)(frame + sizeof(ether_hdr_t));
            *rarp = *arp;
            rarp->opcode16 = swap16(ARP_REPLY);
            memcpy(rarp->sender_mac, peer_mac, NET_MAC_LEN);
            memcpy(rarp->sender_ip, peer_ip, NET_IP_LEN);
            memcpy(rarp->target_mac, eth->src, NET_MAC_LEN);
            memcpy(rarp->target_ip, arp->sender_ip, NET_IP_LEN);
            enqueue_rx(frame, sizeof(frame));
        }
    } else if (proto == NET_PROTOCOL_IP) {
        ip_hdr_t *ip = (ip_hdr_t *)(buf->data + sizeof(ether_hdr_t));
        if (ip->protocol == NET_PROTOCOL_ICMP) {
            size_t ip_hl = (size_t)ip->hdr_len * IP_HDR_LEN_PER_BYTE;
            icmp_hdr_t *icmp = (icmp_hdr_t *)((uint8_t *)ip + ip_hl);
            if (icmp->type == ICMP_TYPE_ECHO_REQUEST) {
                tx_icmp_req_count++;
                uint16_t seq = swap16(icmp->seq16);
                if (drop_seq3 && seq == 3) {
                    return 0;
                }
                uint8_t frame[2048];
                assert(buf->len <= sizeof(frame));
                memcpy(frame, buf->data, buf->len);

                ether_hdr_t *reth = (ether_hdr_t *)frame;
                memcpy(reth->dst, eth->src, NET_MAC_LEN);
                memcpy(reth->src, peer_mac, NET_MAC_LEN);

                ip_hdr_t *rip = (ip_hdr_t *)(frame + sizeof(ether_hdr_t));
                memcpy(rip->dst_ip, ip->src_ip, NET_IP_LEN);
                memcpy(rip->src_ip, ip->dst_ip, NET_IP_LEN);
                rip->hdr_checksum16 = 0;
                rip->hdr_checksum16 = checksum16((uint16_t *)rip, ip_hl);

                icmp_hdr_t *ricmp = (icmp_hdr_t *)((uint8_t *)rip + ip_hl);
                ricmp->type = ICMP_TYPE_ECHO_REPLY;
                ricmp->checksum16 = 0;
                size_t icmp_len = swap16(rip->total_len16) - ip_hl;
                ricmp->checksum16 = checksum16((uint16_t *)ricmp, icmp_len);

                enqueue_rx(frame, sizeof(ether_hdr_t) + swap16(rip->total_len16));
            }
        }
    }
    return 0;
}

void driver_close() {
}

int main(void) {
    assert(net_init() == 0);
    icmp_ping_reset();

    uint8_t target[NET_IP_LEN] = {192, 168, 163, 1};
    for (int i = 0; i < 4; i++) {
        icmp_req(target);
        net_poll();
        net_poll();
    }

    assert(tx_icmp_req_count >= 3);
    // seq 3 was dropped, so 1 pending request remains until timeout
    assert(icmp_ping_pending() == 1);
    icmp_ping_stats(target);
    printf("ping_test passed!\n");
    return 0;
}
