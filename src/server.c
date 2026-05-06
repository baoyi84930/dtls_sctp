#include "common.h"

#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

struct server_options {
    const char *host;
    const char *port;
    const char *cert;
    const char *key;
    const char *ca;
    const char *cipher;
    int handshake_timeout_ms;
    int control_timeout_ms;
    int io_timeout_ms;
    int verbose;
};

static void on_signal(int signo)
{
    (void)signo;
    g_stop = 1;
}

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s --port <port> --cert <cert.pem> --key <key.pem> [options]\n"
        "Options:\n"
        "  --host <addr>                  listen address, default 0.0.0.0\n"
        "  --ca <file>                    optional CA file\n"
        "  --cipher <openssl-cipher>      optional TLSv1.2 cipher list\n"
        "  --handshake-timeout-ms <ms>    default 5000\n"
        "  --control-timeout-ms <ms>      default 1000\n"
        "  --io-timeout-ms <ms>           default 30000\n"
        "  --verbose                      print per-connection details\n",
        prog);
}

static int parse_args(int argc, char **argv, struct server_options *opts)
{
    int i;

    memset(opts, 0, sizeof(*opts));
    opts->host = "0.0.0.0";
    opts->handshake_timeout_ms = 5000;
    opts->control_timeout_ms = 1000;
    opts->io_timeout_ms = 30000;

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) {
            opts->host = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            opts->port = argv[++i];
        } else if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc) {
            opts->cert = argv[++i];
        } else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            opts->key = argv[++i];
        } else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) {
            opts->ca = argv[++i];
        } else if (strcmp(argv[i], "--cipher") == 0 && i + 1 < argc) {
            opts->cipher = argv[++i];
        } else if (strcmp(argv[i], "--handshake-timeout-ms") == 0 && i + 1 < argc) {
            opts->handshake_timeout_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--control-timeout-ms") == 0 && i + 1 < argc) {
            opts->control_timeout_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--io-timeout-ms") == 0 && i + 1 < argc) {
            opts->io_timeout_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--verbose") == 0) {
            opts->verbose = 1;
        } else {
            usage(argv[0]);
            return -1;
        }
    }

    if (opts->port == NULL || opts->cert == NULL || opts->key == NULL) {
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

static int handle_throughput_session(SSL *ssl, int fd, const struct demo_control_msg *start_msg,
    struct throughput_stats *stats)
{
    unsigned char buf[65536];
    struct demo_control_msg msg;
    struct demo_control_msg ready_msg;
    struct demo_control_msg result_msg;
    uint64_t start_ns = 0;
    uint64_t end_ns = 0;

    memset(stats, 0, sizeof(*stats));
    memset(&ready_msg, 0, sizeof(ready_msg));
    ready_msg.magic = DEMO_CONTROL_MAGIC;
    ready_msg.type = DEMO_CTRL_READY;

    if (send_control_msg(ssl, &ready_msg) != 0) {
        return -1;
    }

    if (set_socket_timeout_ms(fd, 30000) != 0) {
        perror("set_socket_timeout_ms");
        return -1;
    }

    for (;;) {
        int rc = SSL_read(ssl, buf, (int)sizeof(buf));
        if (rc <= 0) {
            return -1;
        }

        if (control_msg_is_valid(buf, (size_t)rc, &msg) && msg.type == DEMO_CTRL_STOP) {
            end_ns = now_monotonic_ns();
            break;
        }

        if (start_ns == 0) {
            start_ns = now_monotonic_ns();
        }

        stats->messages++;
        stats->bytes += (uint64_t)rc;
    }

    if (start_ns == 0) {
        start_ns = end_ns;
    }

    stats->elapsed_ns = end_ns > start_ns ? end_ns - start_ns : 0;
    if (stats->elapsed_ns > 0) {
        stats->mpps = ((double)stats->messages * 1000000000.0) / (double)stats->elapsed_ns;
        stats->mbps = ((double)stats->bytes * 8.0 * 1000.0) / (double)stats->elapsed_ns;
    }

    memset(&result_msg, 0, sizeof(result_msg));
    result_msg.magic = DEMO_CONTROL_MAGIC;
    result_msg.type = DEMO_CTRL_RESULT;
    result_msg.value_a = start_msg->value_a;
    result_msg.value_b = start_msg->value_b;
    result_msg.value_c = stats->messages;
    result_msg.value_d = stats->bytes;

    if (send_control_msg(ssl, &result_msg) != 0) {
        return -1;
    }

    memset(&result_msg, 0, sizeof(result_msg));
    result_msg.magic = DEMO_CONTROL_MAGIC;
    result_msg.type = DEMO_CTRL_RESULT;
    result_msg.value_c = stats->elapsed_ns;

    if (send_control_msg(ssl, &result_msg) != 0) {
        return -1;
    }

    return 0;
}

static void handle_connection(SSL_CTX *ctx, int client_fd, const char *peer,
    const struct server_options *opts)
{
    SSL *ssl = NULL;
    struct demo_control_msg msg;
    struct throughput_stats stats;
    unsigned char first_record[65536];
    int rc;

    if (set_socket_timeout_ms(client_fd, opts->handshake_timeout_ms) != 0) {
        perror("set_socket_timeout_ms");
        close_quietly(client_fd);
        return;
    }

    ssl = attach_ssl_to_fd(ctx, client_fd, true);
    if (ssl == NULL) {
        print_ssl_errors("attach_ssl_to_fd(server) failed");
        close_quietly(client_fd);
        return;
    }

    if (run_ssl_handshake(ssl, true) != 0) {
        if (opts->verbose) {
            fprintf(stderr, "handshake failed from %s\n", peer);
        }
        SSL_free(ssl);
        close_quietly(client_fd);
        return;
    }

    if (set_socket_timeout_ms(client_fd, opts->control_timeout_ms) != 0) {
        perror("set_socket_timeout_ms");
        SSL_free(ssl);
        close_quietly(client_fd);
        return;
    }

    rc = SSL_read(ssl, first_record, (int)sizeof(first_record));
    if (rc <= 0) {
        if (opts->verbose) {
            fprintf(stdout, "SERVER handshake-only peer=%s\n", peer);
            fflush(stdout);
        }
        SSL_free(ssl);
        close_quietly(client_fd);
        return;
    }

    if (!control_msg_is_valid(first_record, (size_t)rc, &msg) || msg.type != DEMO_CTRL_START) {
        fprintf(stderr, "unexpected first record from %s\n", peer);
        SSL_free(ssl);
        close_quietly(client_fd);
        return;
    }

    rc = handle_throughput_session(ssl, client_fd, &msg, &stats);
    if (rc == 0) {
        char stat_line[256];
        format_throughput_stats(&stats, stat_line, sizeof(stat_line));
        fprintf(stdout, "SERVER throughput peer=%s packet_size=%u duration_s=%u %s\n",
            peer, msg.value_a, msg.value_b, stat_line);
        fflush(stdout);
    } else {
        fprintf(stderr, "throughput session failed from %s\n", peer);
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close_quietly(client_fd);
}

int main(int argc, char **argv)
{
    struct server_options opts;
    SSL_CTX *ctx = NULL;
    int listen_fd = -1;

    if (parse_args(argc, argv, &opts) != 0) {
        return 1;
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    init_openssl();

    ctx = create_ctx(true, opts.cert, opts.key, opts.ca, false, opts.cipher);
    if (ctx == NULL) {
        print_ssl_errors("create_ctx(server) failed");
        cleanup_openssl();
        return 1;
    }

    listen_fd = create_server_socket(opts.host, opts.port, 128);
    if (listen_fd < 0) {
        perror("create_server_socket");
        SSL_CTX_free(ctx);
        cleanup_openssl();
        return 1;
    }

    fprintf(stdout, "SERVER listening host=%s port=%s\n", opts.host, opts.port);
    fflush(stdout);

    while (!g_stop) {
        char peer[128];
        int client_fd = accept_client_socket(listen_fd, peer, sizeof(peer));
        if (client_fd < 0) {
            continue;
        }
        handle_connection(ctx, client_fd, peer, &opts);
    }

    close_quietly(listen_fd);
    SSL_CTX_free(ctx);
    cleanup_openssl();
    return 0;
}
