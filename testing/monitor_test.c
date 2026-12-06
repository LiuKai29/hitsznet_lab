#include "driver.h"
#include "icmp.h"
#include "ip.h"
#include "ipv6.h"
#include "monitor.h"
#include "net.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int driver_open() { return 0; }
int driver_recv(buf_t *buf) { (void)buf; return 0; }
int driver_send(buf_t *buf) { (void)buf; return 0; }
void driver_close() {}

int main(void) {
    assert(net_init() == 0);

    // Send a few packets and verify telemetry counters update
    uint8_t dst_ip[NET_IP_LEN] = {192, 168, 163, 1};
    icmp_req(dst_ip);
    icmp_req(dst_ip);

    uint8_t dst_ip6[NET_IPV6_LEN] = {0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    buf_t b6;
    assert(buf_init(&b6, 16) == 0);
    ipv6_out(&b6, dst_ip6, NET_PROTOCOL_UDP);

    const monitor_stats_t *st = monitor_get_stats();
    assert(st->icmp_tx == 2);
    assert(st->ip_tx == 2);
    assert(st->ipv6_tx == 1);
    assert(st->eth_tx >= 1);

    char json_path[] = "/tmp/hitsz_monitor_test.json";
    assert(monitor_export_json(json_path) == 0);

    FILE *fp = fopen(json_path, "r");
    assert(fp != NULL);
    char content[2048];
    size_t n = fread(content, 1, sizeof(content) - 1, fp);
    fclose(fp);
    content[n] = '\0';
    assert(strstr(content, "\"icmp_tx\": 2") != NULL);
    assert(strstr(content, "\"ipv6_tx\": 1") != NULL);
    unlink(json_path);

    printf("monitor_test passed!\n");
    return 0;
}
