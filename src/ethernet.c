#include "ethernet.h"

#include "arp.h"
#include "driver.h"
#include "ip.h"
#include "monitor.h"
#include "utils.h"
/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 */
void ethernet_in(buf_t *buf) {
    if (buf->len < sizeof(ether_hdr_t))
        return;

    ether_hdr_t *hdr = (ether_hdr_t *)buf->data;
    // 仅接收发给本机或广播地址的数据帧。
    if (memcmp(hdr->dst, net_if_mac, NET_MAC_LEN) != 0 &&
        memcmp(hdr->dst, ether_broadcast_mac, NET_MAC_LEN) != 0)
        return;

    uint16_t protocol = swap16(hdr->protocol16);
    uint8_t src[NET_MAC_LEN];
    memcpy(src, hdr->src, NET_MAC_LEN);
    if (buf_remove_header(buf, sizeof(ether_hdr_t)) != 0)
        return;
    monitor_record(MON_ETH_RX, buf->len + sizeof(ether_hdr_t));
    net_in(buf, protocol, src);
}
/**
 * @brief 处理一个要发送的数据包
 *
 * @param buf 要处理的数据包
 * @param mac 目标MAC地址
 * @param protocol 上层协议
 */
void ethernet_out(buf_t *buf, const uint8_t *mac, net_protocol_t protocol) {
    // 最小负载为 46 字节，填充字节必须显式清零。
    if (buf->len < ETHERNET_MIN_TRANSPORT_UNIT &&
        buf_add_padding(buf, ETHERNET_MIN_TRANSPORT_UNIT - buf->len) != 0)
        return;
    if (buf_add_header(buf, sizeof(ether_hdr_t)) != 0)
        return;

    ether_hdr_t *hdr = (ether_hdr_t *)buf->data;
    memcpy(hdr->dst, mac, NET_MAC_LEN);
    memcpy(hdr->src, net_if_mac, NET_MAC_LEN);
    hdr->protocol16 = swap16(protocol);
    monitor_record(MON_ETH_TX, buf->len);
    driver_send(buf);
}
/**
 * @brief 初始化以太网协议
 *
 */
void ethernet_init() {
    buf_init(&rxbuf, ETHERNET_MAX_TRANSPORT_UNIT + sizeof(ether_hdr_t));
}

/**
 * @brief 一次以太网轮询
 *
 */
void ethernet_poll() {
    if (driver_recv(&rxbuf) > 0)
        ethernet_in(&rxbuf);
}
