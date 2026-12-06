#include "driver.h"
#include "ftp.h"
#include "net.h"

#include <stdio.h>

int main(int argc, char const *argv[]) {
    const char *root = (argc >= 2) ? argv[1] : ".";
    if (net_init() == -1) {
        printf("net init failed.\n");
        return -1;
    }

    if (ftp_server_init(root) != 0) {
        printf("ftp_server_init failed.\n");
        return -1;
    }

    printf("FTP server listening on %s:%d (root=%s)\n", iptos(net_if_ip), FTP_CTRL_PORT, root);
    while (1) {
        net_poll();
    }
    return 0;
}
