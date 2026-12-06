#include "ftp.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

typedef enum ftp_op {
    FTP_OP_NONE = 0,
    FTP_OP_LIST,
    FTP_OP_RETR,
    FTP_OP_STOR
} ftp_op_t;

typedef struct ftp_session {
    int active;
    uint8_t remote_ip[NET_IP_LEN];
    uint16_t ctrl_remote_port;
    tcp_conn_t *ctrl_conn;
    int logged_in;  // 0=none, 1=user ok, 2=authed
    char username[64];

    uint16_t pasv_port;
    tcp_conn_t *data_conn;
    uint8_t data_remote_ip[NET_IP_LEN];
    uint16_t data_remote_port;

    ftp_op_t pending_op;
    char pending_path[FTP_MAX_PATH];
} ftp_session_t;

#define FTP_MAX_SESSIONS 8

static ftp_session_t sessions[FTP_MAX_SESSIONS];
static char ftp_root[FTP_MAX_PATH] = "/tmp";

static void ftp_send_ctrl(ftp_session_t *s, const char *msg) {
    if (!s || !s->ctrl_conn)
        return;
    tcp_send(s->ctrl_conn, (uint8_t *)msg, (uint16_t)strlen(msg),
             FTP_CTRL_PORT, s->remote_ip, s->ctrl_remote_port);
}

static ftp_session_t *ftp_get_or_create_session(const uint8_t *ip, uint16_t port, tcp_conn_t *conn) {
    int free_idx = -1;
    for (int i = 0; i < FTP_MAX_SESSIONS; i++) {
        if (sessions[i].active &&
            memcmp(sessions[i].remote_ip, ip, NET_IP_LEN) == 0 &&
            sessions[i].ctrl_remote_port == port) {
            sessions[i].ctrl_conn = conn;
            return &sessions[i];
        }
        if (!sessions[i].active && free_idx == -1) {
            free_idx = i;
        }
    }
    if (free_idx == -1)
        return NULL;

    ftp_session_t *s = &sessions[free_idx];
    memset(s, 0, sizeof(*s));
    s->active = 1;
    memcpy(s->remote_ip, ip, NET_IP_LEN);
    s->ctrl_remote_port = port;
    s->ctrl_conn = conn;
    s->pasv_port = (uint16_t)(FTP_DATA_PORT_BASE + free_idx);
    return s;
}

static ftp_session_t *ftp_find_session_by_data_port(uint16_t port) {
    for (int i = 0; i < FTP_MAX_SESSIONS; i++) {
        if (sessions[i].active && sessions[i].pasv_port == port) {
            return &sessions[i];
        }
    }
    return NULL;
}

static int ftp_resolve_safe_path(const char *arg, char *out_path, size_t out_sz) {
    if (!arg || arg[0] == '\0')
        return -1;
    if (strstr(arg, "..") != NULL || arg[0] == '/')
        return -1;
    for (const char *p = arg; *p; p++) {
        if (*p == '/' || *p == '\\')
            return -1;
    }
    int n = snprintf(out_path, out_sz, "%s/%s", ftp_root, arg);
    if (n < 0 || (size_t)n >= out_sz)
        return -1;
    return 0;
}

static int ftp_has_disk_space(const char *dir, size_t needed) {
    struct statvfs vfs;
    if (statvfs(dir, &vfs) != 0)
        return 0;
    unsigned long long avail = (unsigned long long)vfs.f_bavail * (unsigned long long)vfs.f_frsize;
    return avail >= (unsigned long long)needed;
}

static void ftp_exec_list(ftp_session_t *s) {
    DIR *dir = opendir(ftp_root);
    if (!dir) {
        ftp_send_ctrl(s, "550 Failed to open directory.\r\n");
        return;
    }
    char list_buf[4096];
    size_t pos = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;
        char full[FTP_MAX_PATH];
        snprintf(full, sizeof(full), "%s/%s", ftp_root, ent->d_name);
        struct stat st;
        if (stat(full, &st) == 0) {
            const char *type = S_ISDIR(st.st_mode) ? "d" : "-";
            int n = snprintf(list_buf + pos, sizeof(list_buf) - pos,
                             "%srw-r--r-- 1 ftp ftp %10lld Jan 01 00:00 %s\r\n",
                             type, (long long)st.st_size, ent->d_name);
            if (n > 0 && pos + (size_t)n < sizeof(list_buf)) {
                pos += (size_t)n;
            }
        }
    }
    closedir(dir);

    if (pos > 0) {
        tcp_send(s->data_conn, (uint8_t *)list_buf, (uint16_t)pos,
                 s->pasv_port, s->data_remote_ip, s->data_remote_port);
    }
    s->pending_op = FTP_OP_NONE;
    ftp_send_ctrl(s, "226 Directory send OK.\r\n");
}

static void ftp_exec_retr(ftp_session_t *s) {
    FILE *fp = fopen(s->pending_path, "rb");
    if (!fp) {
        s->pending_op = FTP_OP_NONE;
        ftp_send_ctrl(s, "550 Failed to open file.\r\n");
        return;
    }
    uint8_t chunk[1024];
    size_t nr;
    while ((nr = fread(chunk, 1, sizeof(chunk), fp)) > 0) {
        tcp_send(s->data_conn, chunk, (uint16_t)nr,
                 s->pasv_port, s->data_remote_ip, s->data_remote_port);
    }
    fclose(fp);
    s->pending_op = FTP_OP_NONE;
    ftp_send_ctrl(s, "226 Transfer complete.\r\n");
}

static void ftp_exec_stor(ftp_session_t *s, const uint8_t *data, size_t len) {
    if (len > FTP_MAX_UPLOAD_SIZE || !ftp_has_disk_space(ftp_root, len)) {
        s->pending_op = FTP_OP_NONE;
        ftp_send_ctrl(s, "552 Exceeded storage allocation.\r\n");
        return;
    }
    if (access(ftp_root, W_OK) != 0) {
        s->pending_op = FTP_OP_NONE;
        ftp_send_ctrl(s, "550 Permission denied.\r\n");
        return;
    }
    FILE *fp = fopen(s->pending_path, "wb");
    if (!fp) {
        s->pending_op = FTP_OP_NONE;
        ftp_send_ctrl(s, "550 Cannot create file.\r\n");
        return;
    }
    size_t nw = fwrite(data, 1, len, fp);
    fclose(fp);
    s->pending_op = FTP_OP_NONE;
    if (nw != len) {
        ftp_send_ctrl(s, "451 Local error in processing.\r\n");
        return;
    }
    ftp_send_ctrl(s, "226 Transfer complete.\r\n");
}

void ftp_data_handler(tcp_conn_t *tcp_conn, uint8_t *data, size_t len, uint8_t *src_ip, uint16_t src_port) {
    if (!tcp_conn)
        return;
    ftp_session_t *s = ftp_find_session_by_data_port((uint16_t)tcp_conn->port);
    if (!s)
        return;

    s->data_conn = tcp_conn;
    memcpy(s->data_remote_ip, src_ip, NET_IP_LEN);
    s->data_remote_port = src_port;

    if (s->pending_op == FTP_OP_LIST) {
        ftp_exec_list(s);
    } else if (s->pending_op == FTP_OP_RETR) {
        ftp_exec_retr(s);
    } else if (s->pending_op == FTP_OP_STOR) {
        ftp_exec_stor(s, data, len);
    }
}

void ftp_ctrl_handler(tcp_conn_t *tcp_conn, uint8_t *data, size_t len, uint8_t *src_ip, uint16_t src_port) {
    ftp_session_t *s = ftp_get_or_create_session(src_ip, src_port, tcp_conn);
    if (!s)
        return;

    char line[512];
    size_t copy_len = len < sizeof(line) - 1 ? len : sizeof(line) - 1;
    memcpy(line, data, copy_len);
    line[copy_len] = '\0';

    // Strip trailing \r\n
    while (copy_len > 0 && (line[copy_len - 1] == '\r' || line[copy_len - 1] == '\n')) {
        line[--copy_len] = '\0';
    }

    char cmd[16] = {0};
    char arg[FTP_MAX_PATH] = {0};
    char *sp = strchr(line, ' ');
    if (sp) {
        size_t cmd_len = (size_t)(sp - line);
        if (cmd_len >= sizeof(cmd))
            cmd_len = sizeof(cmd) - 1;
        memcpy(cmd, line, cmd_len);
        snprintf(arg, sizeof(arg), "%s", sp + 1);
    } else {
        snprintf(cmd, sizeof(cmd), "%s", line);
    }
    for (size_t i = 0; cmd[i]; i++) {
        cmd[i] = (char)toupper((unsigned char)cmd[i]);
    }

    if (strcmp(cmd, "USER") == 0) {
        snprintf(s->username, sizeof(s->username), "%s", arg);
        s->logged_in = 1;
        ftp_send_ctrl(s, "331 User name okay, need password.\r\n");
    } else if (strcmp(cmd, "PASS") == 0) {
        if (s->logged_in >= 1) {
            s->logged_in = 2;
            ftp_send_ctrl(s, "230 User logged in, proceed.\r\n");
        } else {
            ftp_send_ctrl(s, "503 Login with USER first.\r\n");
        }
    } else if (strcmp(cmd, "SYST") == 0) {
        ftp_send_ctrl(s, "215 UNIX Type: L8\r\n");
    } else if (strcmp(cmd, "PWD") == 0) {
        ftp_send_ctrl(s, "257 \"/\" is current directory.\r\n");
    } else if (strcmp(cmd, "TYPE") == 0) {
        ftp_send_ctrl(s, "200 Type set.\r\n");
    } else if (strcmp(cmd, "QUIT") == 0) {
        ftp_send_ctrl(s, "221 Goodbye.\r\n");
        tcp_close(s->pasv_port);
        s->active = 0;
    } else if (s->logged_in < 2) {
        ftp_send_ctrl(s, "530 Please login with USER and PASS.\r\n");
    } else if (strcmp(cmd, "PASV") == 0) {
        tcp_open(s->pasv_port, ftp_data_handler);
        char resp[128];
        snprintf(resp, sizeof(resp),
                 "227 Entering Passive Mode (%u,%u,%u,%u,%u,%u).\r\n",
                 net_if_ip[0], net_if_ip[1], net_if_ip[2], net_if_ip[3],
                 (s->pasv_port >> 8) & 0xff, s->pasv_port & 0xff);
        ftp_send_ctrl(s, resp);
    } else if (strcmp(cmd, "LIST") == 0) {
        s->pending_op = FTP_OP_LIST;
        ftp_send_ctrl(s, "150 Here comes the directory listing.\r\n");
        if (s->data_conn) {
            ftp_exec_list(s);
        }
    } else if (strcmp(cmd, "RETR") == 0) {
        char path[FTP_MAX_PATH];
        if (ftp_resolve_safe_path(arg, path, sizeof(path)) != 0) {
            ftp_send_ctrl(s, "550 Permission denied.\r\n");
            return;
        }
        struct stat st;
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || access(path, R_OK) != 0) {
            ftp_send_ctrl(s, "550 File not found or unreadable.\r\n");
            return;
        }
        s->pending_op = FTP_OP_RETR;
        snprintf(s->pending_path, sizeof(s->pending_path), "%s", path);
        ftp_send_ctrl(s, "150 Opening data connection for file transfer.\r\n");
        if (s->data_conn) {
            ftp_exec_retr(s);
        }
    } else if (strcmp(cmd, "STOR") == 0) {
        char path[FTP_MAX_PATH];
        if (ftp_resolve_safe_path(arg, path, sizeof(path)) != 0) {
            ftp_send_ctrl(s, "550 Permission denied.\r\n");
            return;
        }
        if (access(ftp_root, W_OK) != 0) {
            ftp_send_ctrl(s, "550 Permission denied.\r\n");
            return;
        }
        s->pending_op = FTP_OP_STOR;
        snprintf(s->pending_path, sizeof(s->pending_path), "%s", path);
        ftp_send_ctrl(s, "150 Ok to send data.\r\n");
    } else {
        ftp_send_ctrl(s, "502 Command not implemented.\r\n");
    }
}

int ftp_server_init(const char *root_dir) {
    memset(sessions, 0, sizeof(sessions));
    if (root_dir && root_dir[0] != '\0') {
        snprintf(ftp_root, sizeof(ftp_root), "%s", root_dir);
    }
    return tcp_open(FTP_CTRL_PORT, ftp_ctrl_handler);
}

void ftp_server_close(void) {
    for (int i = 0; i < FTP_MAX_SESSIONS; i++) {
        if (sessions[i].active) {
            tcp_close(sessions[i].pasv_port);
            sessions[i].active = 0;
        }
    }
    tcp_close(FTP_CTRL_PORT);
}
