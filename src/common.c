#define _GNU_SOURCE

#include "common.h"

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <linux/sctp.h>
#include <netdb.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

static int compare_u64(const void *lhs, const void *rhs)
{
    const uint64_t a = *(const uint64_t *)lhs;
    const uint64_t b = *(const uint64_t *)rhs;

    if (a < b) {
        return -1;
    }
    if (a > b) {
        return 1;
    }
    return 0;
}

void init_openssl(void)
{
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_ssl_algorithms();
}

void cleanup_openssl(void)
{
    EVP_cleanup();
}

void print_ssl_errors(const char *what)
{
    fprintf(stderr, "%s\n", what);
    ERR_print_errors_fp(stderr);
}

uint64_t now_monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return ((uint64_t)ts.tv_sec * 1000000000ull) + (uint64_t)ts.tv_nsec;
}

int set_socket_timeout_ms(int fd, int timeout_ms)
{
    struct timeval tv;

    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) {
        return -1;
    }
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) {
        return -1;
    }
    return 0;
}

int configure_sctp_socket(int fd)
{
    int one = 1;
    struct sctp_initmsg initmsg;
    struct sctp_event_subscribe events;
    struct sctp_authchunk auth;

    if (setsockopt(fd, IPPROTO_SCTP, SCTP_NODELAY, &one, sizeof(one)) != 0) {
        return -1;
    }

    memset(&initmsg, 0, sizeof(initmsg));
    initmsg.sinit_num_ostreams = 16;
    initmsg.sinit_max_instreams = 16;
    initmsg.sinit_max_attempts = 4;
    if (setsockopt(fd, IPPROTO_SCTP, SCTP_INITMSG, &initmsg, sizeof(initmsg)) != 0) {
        return -1;
    }

    memset(&events, 0, sizeof(events));
    events.sctp_data_io_event = 1;
    events.sctp_association_event = 1;
    events.sctp_shutdown_event = 1;
    events.sctp_authentication_event = 1;
    if (setsockopt(fd, IPPROTO_SCTP, SCTP_EVENTS, &events, sizeof(events)) != 0) {
        return -1;
    }

    /*
     * OpenSSL DTLS/SCTP requires SCTP-AUTH to be enabled for DATA and
     * FORWARD-TSN before listen()/connect()/accept().
     */
    memset(&auth, 0, sizeof(auth));
    auth.sauth_chunk = 0x00;
    if (setsockopt(fd, IPPROTO_SCTP, SCTP_AUTH_CHUNK, &auth, sizeof(auth)) != 0) {
        return -1;
    }
    auth.sauth_chunk = 0xc0;
    if (setsockopt(fd, IPPROTO_SCTP, SCTP_AUTH_CHUNK, &auth, sizeof(auth)) != 0) {
        return -1;
    }

    return 0;
}

static int create_socket_for_addr(const struct addrinfo *ai)
{
    int fd;
    int one = 1;

    fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) {
        return -1;
    }

    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0) {
        close(fd);
        return -1;
    }

    if (configure_sctp_socket(fd) != 0) {
        close(fd);
        return -1;
    }

    return fd;
}

int create_server_socket(const char *host, const char *port, int backlog)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    struct addrinfo *ai;
    int fd = -1;
    int rc;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_SCTP;
    hints.ai_flags = AI_PASSIVE;

    rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0) {
        fprintf(stderr, "getaddrinfo(server): %s\n", gai_strerror(rc));
        return -1;
    }

    for (ai = res; ai != NULL; ai = ai->ai_next) {
        fd = create_socket_for_addr(ai);
        if (fd < 0) {
            continue;
        }
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, backlog) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }

    freeaddrinfo(res);
    return fd;
}

int accept_client_socket(int listen_fd, char *peer_buf, size_t peer_buf_len)
{
    struct sockaddr_storage peer_addr;
    socklen_t peer_len = sizeof(peer_addr);
    int fd;

    fd = accept(listen_fd, (struct sockaddr *)&peer_addr, &peer_len);
    if (fd < 0) {
        return -1;
    }

    if (configure_sctp_socket(fd) != 0) {
        close(fd);
        return -1;
    }

    if (peer_buf != NULL && peer_buf_len > 0) {
        int rc = getnameinfo((struct sockaddr *)&peer_addr, peer_len, peer_buf,
            (socklen_t)peer_buf_len, NULL, 0, NI_NUMERICHOST);
        if (rc != 0) {
            snprintf(peer_buf, peer_buf_len, "unknown");
        }
    }

    return fd;
}

int connect_client_socket(const char *host, const char *port)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    struct addrinfo *ai;
    int fd = -1;
    int rc;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_SCTP;

    rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0) {
        fprintf(stderr, "getaddrinfo(client): %s\n", gai_strerror(rc));
        return -1;
    }

    for (ai = res; ai != NULL; ai = ai->ai_next) {
        fd = create_socket_for_addr(ai);
        if (fd < 0) {
            continue;
        }
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }

    freeaddrinfo(res);
    return fd;
}

SSL_CTX *create_ctx(bool is_server, const char *cert_file, const char *key_file,
    const char *ca_file, bool insecure, const char *cipher_list)
{
    SSL_CTX *ctx;

    ctx = SSL_CTX_new(is_server ? DTLS_server_method() : DTLS_client_method());
    if (ctx == NULL) {
        return NULL;
    }

    SSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx, DTLS1_2_VERSION);
    SSL_CTX_set_read_ahead(ctx, 1);

    if (cipher_list != NULL && SSL_CTX_set_cipher_list(ctx, cipher_list) != 1) {
        print_ssl_errors("SSL_CTX_set_cipher_list failed");
        SSL_CTX_free(ctx);
        return NULL;
    }

    if (is_server) {
        if (cert_file == NULL || key_file == NULL) {
            fprintf(stderr, "server mode requires --cert and --key\n");
            SSL_CTX_free(ctx);
            return NULL;
        }
        if (SSL_CTX_use_certificate_file(ctx, cert_file, SSL_FILETYPE_PEM) != 1) {
            print_ssl_errors("SSL_CTX_use_certificate_file failed");
            SSL_CTX_free(ctx);
            return NULL;
        }
        if (SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) != 1) {
            print_ssl_errors("SSL_CTX_use_PrivateKey_file failed");
            SSL_CTX_free(ctx);
            return NULL;
        }
        if (SSL_CTX_check_private_key(ctx) != 1) {
            print_ssl_errors("SSL_CTX_check_private_key failed");
            SSL_CTX_free(ctx);
            return NULL;
        }
    }

    if (ca_file != NULL) {
        if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1) {
            print_ssl_errors("SSL_CTX_load_verify_locations failed");
            SSL_CTX_free(ctx);
            return NULL;
        }
    }

    if (is_server) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    } else if (insecure) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    }

    return ctx;
}

SSL *attach_ssl_to_fd(SSL_CTX *ctx, int fd, bool is_server)
{
    SSL *ssl;
    BIO *bio;
    struct sockaddr_storage peer_addr;
    socklen_t peer_len = sizeof(peer_addr);

    bio = BIO_new_dgram_sctp(fd, BIO_NOCLOSE);
    if (bio == NULL) {
        return NULL;
    }

    if (getpeername(fd, (struct sockaddr *)&peer_addr, &peer_len) == 0) {
        BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_CONNECTED, 0, &peer_addr);
    }

    ssl = SSL_new(ctx);
    if (ssl == NULL) {
        BIO_free(bio);
        return NULL;
    }

    SSL_set_bio(ssl, bio, bio);
    if (is_server) {
        SSL_set_accept_state(ssl);
    } else {
        SSL_set_connect_state(ssl);
    }
    return ssl;
}

int run_ssl_handshake(SSL *ssl, bool is_server)
{
    BIO *bio = SSL_get_rbio(ssl);
    int rc;

    if (bio != NULL) {
        BIO_ctrl(bio, BIO_CTRL_DGRAM_SCTP_SET_IN_HANDSHAKE, 1, NULL);
    }

    rc = is_server ? SSL_accept(ssl) : SSL_connect(ssl);

    if (bio != NULL) {
        BIO_ctrl(bio, BIO_CTRL_DGRAM_SCTP_SET_IN_HANDSHAKE, 0, NULL);
    }

    if (rc != 1) {
        return -1;
    }
    return 0;
}

void close_quietly(int fd)
{
    if (fd >= 0) {
        close(fd);
    }
}

bool parse_u32(const char *text, uint32_t *value)
{
    unsigned long parsed;
    char *end = NULL;

    errno = 0;
    parsed = strtoul(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || parsed > UINT32_MAX) {
        return false;
    }
    *value = (uint32_t)parsed;
    return true;
}

bool parse_u64(const char *text, uint64_t *value)
{
    unsigned long long parsed;
    char *end = NULL;

    errno = 0;
    parsed = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0') {
        return false;
    }
    *value = (uint64_t)parsed;
    return true;
}

void fill_buffer(unsigned char *buf, size_t len, uint64_t seed)
{
    size_t i;
    for (i = 0; i < len; ++i) {
        buf[i] = (unsigned char)((seed + i) & 0xffu);
    }
}

int control_msg_is_valid(const unsigned char *buf, size_t len, struct demo_control_msg *msg)
{
    if (len != sizeof(*msg)) {
        return 0;
    }
    memcpy(msg, buf, sizeof(*msg));
    if (msg->magic != DEMO_CONTROL_MAGIC) {
        return 0;
    }
    return 1;
}

void format_throughput_stats(const struct throughput_stats *stats, char *buf, size_t buf_len)
{
    snprintf(buf, buf_len,
        "messages=%" PRIu64 " bytes=%" PRIu64 " elapsed_ns=%" PRIu64 " mpps=%.3f mbps=%.3f",
        stats->messages, stats->bytes, stats->elapsed_ns, stats->mpps, stats->mbps);
}

void compute_handshake_stats(uint64_t *samples, size_t count, struct handshake_stats *stats)
{
    uint64_t total = 0;
    uint64_t min = UINT64_MAX;
    uint64_t max = 0;
    uint64_t *sorted;
    size_t i;

    memset(stats, 0, sizeof(*stats));
    if (count == 0) {
        return;
    }

    sorted = malloc(count * sizeof(*sorted));
    if (sorted == NULL) {
        return;
    }

    memcpy(sorted, samples, count * sizeof(*sorted));
    qsort(sorted, count, sizeof(*sorted), compare_u64);

    for (i = 0; i < count; ++i) {
        total += samples[i];
        if (samples[i] < min) {
            min = samples[i];
        }
        if (samples[i] > max) {
            max = samples[i];
        }
    }

    stats->connections = (uint64_t)count;
    stats->total_ns = total;
    stats->min_ns = min;
    stats->max_ns = max;
    stats->avg_ns = total / (uint64_t)count;
    stats->p50_ns = sorted[count / 2];
    stats->p95_ns = sorted[(count * 95) / 100];
    stats->cps = total > 0 ? ((double)count * 1000000000.0) / (double)total : 0.0;

    free(sorted);
}
