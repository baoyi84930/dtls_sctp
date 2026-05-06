#include "common.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct client_options {
    const char *command;
    const char *host;
    const char *port;
    const char *ca;
    const char *cipher;
    uint32_t connections;
    uint32_t packet_size;
    uint32_t duration_s;
    int handshake_timeout_ms;
    int io_timeout_ms;
    int insecure;
};

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage:\n"
        "  %s handshake --host <addr> --port <port> [options]\n"
        "  %s throughput --host <addr> --port <port> [options]\n"
        "Options:\n"
        "  --ca <file>                    optional CA file\n"
        "  --cipher <openssl-cipher>      optional TLSv1.2 cipher list\n"
        "  --connections <n>             handshake mode, default 1000\n"
        "  --packet-size <bytes>         throughput mode, default 1200\n"
        "  --duration <seconds>          throughput mode, default 10\n"
        "  --handshake-timeout-ms <ms>   default 5000\n"
        "  --io-timeout-ms <ms>          default 30000\n"
        "  --insecure                    disable server certificate verification\n",
        prog, prog);
}

static int parse_args(int argc, char **argv, struct client_options *opts)
{
    int i;

    memset(opts, 0, sizeof(*opts));
    opts->connections = 1000;
    opts->packet_size = 1200;
    opts->duration_s = 10;
    opts->handshake_timeout_ms = 5000;
    opts->io_timeout_ms = 30000;

    if (argc < 2) {
        usage(argv[0]);
        return -1;
    }
    opts->command = argv[1];

    for (i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) {
            opts->host = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            opts->port = argv[++i];
        } else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) {
            opts->ca = argv[++i];
        } else if (strcmp(argv[i], "--cipher") == 0 && i + 1 < argc) {
            opts->cipher = argv[++i];
        } else if (strcmp(argv[i], "--connections") == 0 && i + 1 < argc) {
            opts->connections = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--packet-size") == 0 && i + 1 < argc) {
            opts->packet_size = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            opts->duration_s = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--handshake-timeout-ms") == 0 && i + 1 < argc) {
            opts->handshake_timeout_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--io-timeout-ms") == 0 && i + 1 < argc) {
            opts->io_timeout_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--insecure") == 0) {
            opts->insecure = 1;
        } else {
            usage(argv[0]);
            return -1;
        }
    }

    if (opts->host == NULL || opts->port == NULL) {
        usage(argv[0]);
        return -1;
    }

    if (strcmp(opts->command, "handshake") != 0 && strcmp(opts->command, "throughput") != 0) {
        usage(argv[0]);
        return -1;
    }

    return 0;
}

static int send_control_msg(SSL *ssl, const struct demo_control_msg *msg)
{
    int rc = SSL_write(ssl, msg, (int)sizeof(*msg));
    if (rc != (int)sizeof(*msg)) {
        return -1;
    }
    return 0;
}

static int recv_control_msg(SSL *ssl, struct demo_control_msg *msg)
{
    unsigned char buf[sizeof(*msg)];
    int rc = SSL_read(ssl, buf, (int)sizeof(buf));
    if (rc <= 0) {
        return -1;
    }
    if (!control_msg_is_valid(buf, (size_t)rc, msg)) {
        return -1;
    }
    return 0;
}

static int run_one_handshake(SSL_CTX *ctx, const struct client_options *opts, uint64_t *latency_ns)
{
    SSL *ssl = NULL;
    int fd = -1;
    uint64_t start_ns;
    uint64_t end_ns;

    fd = connect_client_socket(opts->host, opts->port);
    if (fd < 0) {
        perror("connect_client_socket");
        return -1;
    }

    if (set_socket_timeout_ms(fd, opts->handshake_timeout_ms) != 0) {
        perror("set_socket_timeout_ms");
        close_quietly(fd);
        return -1;
    }

    ssl = attach_ssl_to_fd(ctx, fd, false);
    if (ssl == NULL) {
        print_ssl_errors("attach_ssl_to_fd(client) failed");
        close_quietly(fd);
        return -1;
    }

    start_ns = now_monotonic_ns();
    if (run_ssl_handshake(ssl, false) != 0) {
        print_ssl_errors("SSL_connect failed");
        SSL_free(ssl);
        close_quietly(fd);
        return -1;
    }
    end_ns = now_monotonic_ns();
    *latency_ns = end_ns - start_ns;

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close_quietly(fd);
    return 0;
}

static int do_handshake_benchmark(const struct client_options *opts)
{
    SSL_CTX *ctx = NULL;
    uint64_t *samples = NULL;
    struct handshake_stats stats;
    uint32_t i;

    ctx = create_ctx(false, NULL, NULL, opts->ca, opts->insecure != 0, opts->cipher);
    if (ctx == NULL) {
        print_ssl_errors("create_ctx(client) failed");
        return -1;
    }

    samples = calloc(opts->connections, sizeof(*samples));
    if (samples == NULL) {
        SSL_CTX_free(ctx);
        return -1;
    }

    for (i = 0; i < opts->connections; ++i) {
        if (run_one_handshake(ctx, opts, &samples[i]) != 0) {
            free(samples);
            SSL_CTX_free(ctx);
            return -1;
        }
    }

    compute_handshake_stats(samples, opts->connections, &stats);
    fprintf(stdout,
        "RESULT mode=handshake connections=%" PRIu64 " total_ns=%" PRIu64 " min_ns=%" PRIu64
        " avg_ns=%" PRIu64 " p50_ns=%" PRIu64 " p95_ns=%" PRIu64 " max_ns=%" PRIu64
        " cps=%.3f\n",
        stats.connections, stats.total_ns, stats.min_ns, stats.avg_ns, stats.p50_ns,
        stats.p95_ns, stats.max_ns, stats.cps);

    free(samples);
    SSL_CTX_free(ctx);
    return 0;
}

static int do_throughput_benchmark(const struct client_options *opts)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    unsigned char *payload = NULL;
    struct demo_control_msg msg;
    struct demo_control_msg msg2;
    uint64_t start_ns;
    uint64_t deadline_ns;
    uint64_t end_ns;
    uint64_t sent_bytes = 0;
    uint64_t sent_messages = 0;
    uint64_t server_elapsed_ns;
    uint64_t server_messages;
    uint64_t server_bytes;
    int fd = -1;

    if (opts->packet_size == 0 || opts->packet_size > 65536) {
        fprintf(stderr, "packet size must be between 1 and 65536\n");
        return -1;
    }

    payload = malloc(opts->packet_size);
    if (payload == NULL) {
        return -1;
    }
    fill_buffer(payload, opts->packet_size, 0x42);

    ctx = create_ctx(false, NULL, NULL, opts->ca, opts->insecure != 0, opts->cipher);
    if (ctx == NULL) {
        print_ssl_errors("create_ctx(client) failed");
        free(payload);
        return -1;
    }

    fd = connect_client_socket(opts->host, opts->port);
    if (fd < 0) {
        perror("connect_client_socket");
        free(payload);
        SSL_CTX_free(ctx);
        return -1;
    }

    if (set_socket_timeout_ms(fd, opts->io_timeout_ms) != 0) {
        perror("set_socket_timeout_ms");
        close_quietly(fd);
        free(payload);
        SSL_CTX_free(ctx);
        return -1;
    }

    ssl = attach_ssl_to_fd(ctx, fd, false);
    if (ssl == NULL) {
        print_ssl_errors("attach_ssl_to_fd(client) failed");
        close_quietly(fd);
        free(payload);
        SSL_CTX_free(ctx);
        return -1;
    }

    if (run_ssl_handshake(ssl, false) != 0) {
        print_ssl_errors("SSL_connect failed");
        SSL_free(ssl);
        close_quietly(fd);
        free(payload);
        SSL_CTX_free(ctx);
        return -1;
    }

    memset(&msg, 0, sizeof(msg));
    msg.magic = DEMO_CONTROL_MAGIC;
    msg.type = DEMO_CTRL_START;
    msg.value_a = opts->packet_size;
    msg.value_b = opts->duration_s;
    if (send_control_msg(ssl, &msg) != 0) {
        fprintf(stderr, "failed to send start control message\n");
        SSL_free(ssl);
        close_quietly(fd);
        free(payload);
        SSL_CTX_free(ctx);
        return -1;
    }

    if (recv_control_msg(ssl, &msg) != 0 || msg.type != DEMO_CTRL_READY) {
        fprintf(stderr, "failed to receive ready control message\n");
        SSL_free(ssl);
        close_quietly(fd);
        free(payload);
        SSL_CTX_free(ctx);
        return -1;
    }

    start_ns = now_monotonic_ns();
    deadline_ns = start_ns + ((uint64_t)opts->duration_s * 1000000000ull);

    while (now_monotonic_ns() < deadline_ns) {
        int rc = SSL_write(ssl, payload, (int)opts->packet_size);
        if (rc <= 0) {
            print_ssl_errors("SSL_write failed");
            SSL_free(ssl);
            close_quietly(fd);
            free(payload);
            SSL_CTX_free(ctx);
            return -1;
        }
        sent_messages++;
        sent_bytes += (uint64_t)rc;
    }
    end_ns = now_monotonic_ns();

    memset(&msg, 0, sizeof(msg));
    msg.magic = DEMO_CONTROL_MAGIC;
    msg.type = DEMO_CTRL_STOP;
    if (send_control_msg(ssl, &msg) != 0) {
        fprintf(stderr, "failed to send stop control message\n");
        SSL_free(ssl);
        close_quietly(fd);
        free(payload);
        SSL_CTX_free(ctx);
        return -1;
    }

    if (recv_control_msg(ssl, &msg) != 0 || msg.type != DEMO_CTRL_RESULT) {
        fprintf(stderr, "failed to receive throughput result header\n");
        SSL_free(ssl);
        close_quietly(fd);
        free(payload);
        SSL_CTX_free(ctx);
        return -1;
    }
    if (recv_control_msg(ssl, &msg2) != 0 || msg2.type != DEMO_CTRL_RESULT) {
        fprintf(stderr, "failed to receive throughput result trailer\n");
        SSL_free(ssl);
        close_quietly(fd);
        free(payload);
        SSL_CTX_free(ctx);
        return -1;
    }

    server_messages = msg.value_c;
    server_bytes = msg.value_d;
    server_elapsed_ns = msg2.value_c;

    fprintf(stdout,
        "RESULT mode=throughput packet_size=%u duration_s=%u client_messages=%" PRIu64
        " client_bytes=%" PRIu64 " client_elapsed_ns=%" PRIu64
        " client_mpps=%.3f client_mbps=%.3f server_messages=%" PRIu64
        " server_bytes=%" PRIu64 " server_elapsed_ns=%" PRIu64
        " server_mpps=%.3f server_mbps=%.3f\n",
        opts->packet_size, opts->duration_s, sent_messages, sent_bytes, end_ns - start_ns,
        (end_ns > start_ns) ? ((double)sent_messages * 1000000000.0) / (double)(end_ns - start_ns) : 0.0,
        (end_ns > start_ns) ? ((double)sent_bytes * 8.0 * 1000.0) / (double)(end_ns - start_ns) : 0.0,
        server_messages, server_bytes, server_elapsed_ns,
        server_elapsed_ns > 0 ? ((double)server_messages * 1000000000.0) / (double)server_elapsed_ns : 0.0,
        server_elapsed_ns > 0 ? ((double)server_bytes * 8.0 * 1000.0) / (double)server_elapsed_ns : 0.0);

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close_quietly(fd);
    free(payload);
    SSL_CTX_free(ctx);
    return 0;
}

int main(int argc, char **argv)
{
    struct client_options opts;
    int rc;

    if (parse_args(argc, argv, &opts) != 0) {
        return 1;
    }

    init_openssl();
    if (strcmp(opts.command, "handshake") == 0) {
        rc = do_handshake_benchmark(&opts);
    } else {
        rc = do_throughput_benchmark(&opts);
    }
    cleanup_openssl();
    return rc == 0 ? 0 : 1;
}
