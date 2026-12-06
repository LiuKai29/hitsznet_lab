#include "driver.h"
#include "ftp.h"
#include "net.h"
#include "tcp.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char ctrl_out[4096];
static size_t ctrl_out_len = 0;
static char data_out[4096];
static size_t data_out_len = 0;

int driver_open() { return 0; }
int driver_recv(buf_t *buf) { (void)buf; return 0; }
int driver_send(buf_t *buf) { (void)buf; return 0; }
void driver_close() {}

// Intercept tcp_send from ftp.c? Wait: tcp.c is linked, or we can wrap/let tcp_send run if ARP/conn exist,
// OR we can override tcp_send in ftp_test.c! Wait: if src/tcp.c is NOT linked, we only need tcp_open, tcp_close, tcp_send, tcp_init!
// Even better: link src/tcp.c? No, in C static/unit test without pcap, overriding tcp_open/tcp_close/tcp_send in ftp_test.c
// lets us capture exact control and data payloads cleanly! Let's do that!
static tcp_handler_t registered_handlers[65536];

void tcp_init() {}
int tcp_open(uint16_t port, tcp_handler_t handler) {
    registered_handlers[port] = handler;
    return 0;
}
void tcp_close(uint16_t port) {
    registered_handlers[port] = NULL;
}
void tcp_send(tcp_conn_t *tcp_conn, uint8_t *data, uint16_t len, uint16_t src_port, uint8_t *dst_ip, uint16_t dst_port) {
    (void)tcp_conn;
    (void)dst_ip;
    (void)dst_port;
    if (src_port == FTP_CTRL_PORT) {
        assert(ctrl_out_len + len < sizeof(ctrl_out));
        memcpy(ctrl_out + ctrl_out_len, data, len);
        ctrl_out_len += len;
        ctrl_out[ctrl_out_len] = '\0';
    } else {
        assert(data_out_len + len < sizeof(data_out));
        memcpy(data_out + data_out_len, data, len);
        data_out_len += len;
        data_out[data_out_len] = '\0';
    }
}

static void send_ctrl(tcp_conn_t *conn, uint8_t *ip, uint16_t port, const char *cmd) {
    ctrl_out_len = 0;
    ctrl_out[0] = '\0';
    assert(registered_handlers[FTP_CTRL_PORT] != NULL);
    registered_handlers[FTP_CTRL_PORT](conn, (uint8_t *)cmd, strlen(cmd), ip, port);
}

int main(void) {
    char tmp_dir[] = "/tmp/hitsz_ftp_test_XXXXXX";
    assert(mkdtemp(tmp_dir) != NULL);

    assert(net_init() == 0);
    assert(ftp_server_init(tmp_dir) == 0);

    uint8_t client_ip[NET_IP_LEN] = {192, 168, 163, 200};
    tcp_conn_t ctrl_conn = {.state = TCP_STATE_ESTABLISHED, .port = FTP_CTRL_PORT};
    tcp_conn_t data_conn = {.state = TCP_STATE_ESTABLISHED, .port = FTP_DATA_PORT_BASE};

    send_ctrl(&ctrl_conn, client_ip, 50000, "USER anonymous\r\n");
    assert(strstr(ctrl_out, "331 ") != NULL);

    send_ctrl(&ctrl_conn, client_ip, 50000, "PASS guest\r\n");
    assert(strstr(ctrl_out, "230 ") != NULL);

    send_ctrl(&ctrl_conn, client_ip, 50000, "PWD\r\n");
    assert(strstr(ctrl_out, "257 ") != NULL);

    send_ctrl(&ctrl_conn, client_ip, 50000, "PASV\r\n");
    assert(strstr(ctrl_out, "227 ") != NULL);
    assert(registered_handlers[FTP_DATA_PORT_BASE] != NULL);

    // STOR upload.txt
    send_ctrl(&ctrl_conn, client_ip, 50000, "STOR upload.txt\r\n");
    assert(strstr(ctrl_out, "150 ") != NULL);
    ctrl_out_len = 0;
    const char *file_content = "hello ftp upload!\n";
    registered_handlers[FTP_DATA_PORT_BASE](&data_conn, (uint8_t *)file_content, strlen(file_content), client_ip, 50001);
    assert(strstr(ctrl_out, "226 ") != NULL);

    // LIST
    data_out_len = 0;
    send_ctrl(&ctrl_conn, client_ip, 50000, "LIST\r\n");
    assert(strstr(ctrl_out, "150 ") != NULL);
    assert(strstr(ctrl_out, "226 ") != NULL);
    assert(strstr(data_out, "upload.txt") != NULL);

    // RETR upload.txt
    data_out_len = 0;
    send_ctrl(&ctrl_conn, client_ip, 50000, "RETR upload.txt\r\n");
    assert(strstr(ctrl_out, "150 ") != NULL);
    assert(strstr(ctrl_out, "226 ") != NULL);
    assert(strcmp(data_out, file_content) == 0);

    // Security & error checks
    send_ctrl(&ctrl_conn, client_ip, 50000, "RETR ../etc/passwd\r\n");
    assert(strstr(ctrl_out, "550 ") != NULL);

    send_ctrl(&ctrl_conn, client_ip, 50000, "RETR nonexistent.txt\r\n");
    assert(strstr(ctrl_out, "550 ") != NULL);

    send_ctrl(&ctrl_conn, client_ip, 50000, "QUIT\r\n");
    assert(strstr(ctrl_out, "221 ") != NULL);

    char cleanup_file[512];
    snprintf(cleanup_file, sizeof(cleanup_file), "%s/upload.txt", tmp_dir);
    unlink(cleanup_file);
    rmdir(tmp_dir);

    printf("ftp_test passed!\n");
    return 0;
}
