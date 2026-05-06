#ifndef DTLS_SCTP_COMMON_H
#define DTLS_SCTP_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#include <openssl/ssl.h>

#define DEMO_CONTROL_MAGIC 0x44545343u

enum demo_control_type {
    DEMO_CTRL_START = 1,
    DEMO_CTRL_READY = 2,
    DEMO_CTRL_STOP = 3,
    DEMO_CTRL_RESULT = 4,
};

struct demo_control_msg {
    uint32_t magic;
    uint32_t type;
    uint32_t value_a;
    uint32_t value_b;
    uint64_t value_c;
    uint64_t value_d;
};

struct handshake_stats {
    uint64_t connections;
    uint64_t total_ns;
    uint64_t min_ns;
    uint64_t max_ns;
    uint64_t avg_ns;
    uint64_t p50_ns;
    uint64_t p95_ns;
    double cps;
};

struct throughput_stats {
    uint64_t messages;
    uint64_t bytes;
    uint64_t elapsed_ns;
    double mbps;
    double mpps;
};

void init_openssl(void);
void cleanup_openssl(void);
void print_ssl_errors(const char *what);
uint64_t now_monotonic_ns(void);
int set_socket_timeout_ms(int fd, int timeout_ms);
int configure_sctp_socket(int fd);
int create_server_socket(const char *host, const char *port, int backlog);
int accept_client_socket(int listen_fd, char *peer_buf, size_t peer_buf_len);
int connect_client_socket(const char *host, const char *port);
SSL_CTX *create_ctx(bool is_server, const char *cert_file, const char *key_file,
    const char *ca_file, bool insecure, const char *cipher_list);
SSL *attach_ssl_to_fd(SSL_CTX *ctx, int fd, bool is_server);
int run_ssl_handshake(SSL *ssl, bool is_server);
void close_quietly(int fd);
bool parse_u32(const char *text, uint32_t *value);
bool parse_u64(const char *text, uint64_t *value);
void fill_buffer(unsigned char *buf, size_t len, uint64_t seed);
int control_msg_is_valid(const unsigned char *buf, size_t len, struct demo_control_msg *msg);
void format_throughput_stats(const struct throughput_stats *stats, char *buf, size_t buf_len);
void compute_handshake_stats(uint64_t *samples, size_t count, struct handshake_stats *stats);

#endif
