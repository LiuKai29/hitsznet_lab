#include "driver.h"
#include "icmp.h"
#include "net.h"

#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define PING_COUNT 4

static int parse_ip(const char *str, uint8_t *ip) {
    unsigned int a, b, c, d;
    if (sscanf(str, "%u.%u.%u.%u", &a, &b, &c, &d) != 4)
        return -1;
    if (a > 255 || b > 255 || c > 255 || d > 255)
        return -1;
    ip[0] = (uint8_t)a;
    ip[1] = (uint8_t)b;
    ip[2] = (uint8_t)c;
    ip[3] = (uint8_t)d;
    return 0;
}

int main(int argc, char const *argv[]) {
    uint8_t target_ip[NET_IP_LEN] = {192, 168, 163, 1};
    if (argc >= 2 && parse_ip(argv[1], target_ip) != 0) {
        fprintf(stderr, "Usage: %s [target_ip]\n", argv[0]);
        return -1;
    }

    if (net_init() == -1) {
        printf("net init failed.\n");
        return -1;
    }

    printf("PING %s: %d data bytes\n", iptos(target_ip), 32);

    int sent = 0;
    time_t last_send = 0;

    while (1) {
        time_t now = time(NULL);
        if (sent < PING_COUNT && (last_send == 0 || now - last_send >= 1)) {
            icmp_req(target_ip);
            last_send = now;
            sent++;
        }

        net_poll();
        icmp_ping_poll();

        if (sent >= PING_COUNT && icmp_ping_pending() == 0) {
            break;
        }
    }

    icmp_ping_stats(target_ip);
    return 0;
}
