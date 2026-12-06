#ifndef FTP_H
#define FTP_H

#include "net.h"
#include "tcp.h"

#define FTP_CTRL_PORT 21
#define FTP_DATA_PORT_BASE 21000
#define FTP_MAX_PATH 512
#define FTP_MAX_UPLOAD_SIZE (10 * 1024 * 1024)

int ftp_server_init(const char *root_dir);
void ftp_server_close(void);

// Exposed for unit testing control/data handlers directly
void ftp_ctrl_handler(tcp_conn_t *tcp_conn, uint8_t *data, size_t len, uint8_t *src_ip, uint16_t src_port);
void ftp_data_handler(tcp_conn_t *tcp_conn, uint8_t *data, size_t len, uint8_t *src_ip, uint16_t src_port);

#endif
