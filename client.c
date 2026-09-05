/*
 * client.c - Enhanced Echo Client
 *
 * Connects to the server over TCP wrapped in TLS. Works transparently over
 * IPv4 or IPv6 depending on the address/hostname given (getaddrinfo picks
 * whichever family resolves / is reachable).
 *
 * A background thread also joins the IPv4 multicast group the server
 * relays messages to, so this client can see messages sent by *other*
 * clients as well as its own -- demonstrating the multicast feature with
 * multiple simultaneous clients.
 *
 * Added features:
 *   - Mutual TLS: this client presents its own certificate (client.crt /
 *     client.key, signed by our demo CA) during the handshake, and also
 *     verifies the server's certificate against the same CA (ca.crt)
 *     instead of blindly trusting it.
 *   - Multi-client chat: incoming "[chat ...]" broadcasts (relayed by the
 *     server from any other connected client) are printed as they arrive,
 *     on top of the private per-message echo reply.
 *
 * Usage: ./client <server-host> [port]
 *   e.g. ./client 127.0.0.1
 *        ./client ::1
 *        ./client myhost.example.com
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>

#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>

#include <openssl/ssl.h>
#include <openssl/err.h>

#define DEFAULT_PORT    "4433"
#define MCAST_GROUP     "239.255.0.1"
#define MCAST_PORT      5000
#define BUF_SIZE        2048

static void die(const char *msg) {
    perror(msg);
    exit(EXIT_FAILURE);
}

static void timestamp_now(char *buf, size_t len) {
    time_t t = time(NULL);
    struct tm tm_info;
    localtime_r(&t, &tm_info);
    strftime(buf, len, "%H:%M:%S", &tm_info);
}

/* ---------- multicast listener thread ------------------------------------
 * Joins the well-known multicast group and prints anything the server
 * relays to it. Runs independently of the TLS connection.
 * ------------------------------------------------------------------------*/
static void *multicast_listener(void *arg) {
    (void)arg;

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("[mcast] socket()"); return NULL; }

    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

#ifdef SO_REUSEPORT
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT,
                   &yes, sizeof(yes)) < 0)
    {
        perror("[mcast] SO_REUSEPORT");
    }
#endif

    struct sockaddr_in local;
    memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_port = htons(MCAST_PORT);
    local.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
        perror("[mcast] bind()");
        close(fd);
        return NULL;
    }

    struct ip_mreq mreq;

    inet_pton(AF_INET, MCAST_GROUP, &mreq.imr_multiaddr);
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
        perror("[mcast] IP_ADD_MEMBERSHIP");
        close(fd);
        return NULL;
    }

    printf("[mcast] Joined group %s:%d - listening for broadcasts...\n",
           MCAST_GROUP, MCAST_PORT);

    char buf[BUF_SIZE];
    for (;;) {
        ssize_t n = recvfrom(fd, buf, sizeof(buf) - 1, 0, NULL, NULL);
        if (n <= 0) continue;
        buf[n] = '\0';
        char ts[16];
        timestamp_now(ts, sizeof(ts));
        printf("\n[mcast %s] %s\n> ", ts, buf);
        fflush(stdout);
    }
    close(fd);
    return NULL;
}

/* ---------- TCP+TLS connect, family-agnostic (IPv4 or IPv6) --------------*/

static int tcp_connect(const char *host, const char *port) {
    struct addrinfo hints, *res, *rp;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;      /* let getaddrinfo pick v4 or v6 */
    hints.ai_socktype = SOCK_STREAM;

    int rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0) {
        fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(rc));
        exit(EXIT_FAILURE);
    }

    int fd = -1;
    for (rp = res; rp != NULL; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) {
            printf("[i] Connected via %s\n",
                   rp->ai_family == AF_INET6 ? "IPv6" : "IPv4");
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) die("connect()");
    return fd;
}

/* ---------- TLS reader thread ---------------------------------------------
 * Runs continuously, printing anything the server sends: our own echo
 * replies AND live chat broadcasts relayed from other connected clients.
 * Reading in its own thread (while the main thread only writes) means chat
 * broadcasts show up immediately instead of waiting for our next SSL_write.
 * OpenSSL supports one thread reading while another writes on the same SSL
 * object, as long as two threads never call the same direction at once.
 * ------------------------------------------------------------------------*/
typedef struct {
    SSL *ssl;
} reader_args_t;

static void *tls_reader(void *arg) {
    SSL *ssl = ((reader_args_t *)arg)->ssl;
    char buf[BUF_SIZE];
    for (;;) {
        int n = SSL_read(ssl, buf, sizeof(buf) - 1);
        if (n <= 0) {
            printf("\n[!] Server closed connection.\n");
            fflush(stdout);
            exit(EXIT_SUCCESS);
        }
        buf[n] = '\0';
        printf("\n%s> ", buf);
        fflush(stdout);
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <server-host> [port] [client.crt] [client.key] [ca.crt]\n", argv[0]);
        return EXIT_FAILURE;
    }
    const char *host    = argv[1];
    const char *port    = (argc > 2) ? argv[2] : DEFAULT_PORT;
    const char *ccert   = (argc > 3) ? argv[3] : "client.crt";
    const char *ckey    = (argc > 4) ? argv[4] : "client.key";
    const char *cafile  = (argc > 5) ? argv[5] : "ca.crt";

    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) { ERR_print_errors_fp(stderr); return EXIT_FAILURE; }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    /* --- Mutual TLS: present our own client certificate/key --- */
    if (SSL_CTX_use_certificate_file(ctx, ccert, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "[!] Could not load client certificate '%s'\n", ccert);
        ERR_print_errors_fp(stderr);
        return EXIT_FAILURE;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, ckey, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "[!] Could not load client private key '%s'\n", ckey);
        ERR_print_errors_fp(stderr);
        return EXIT_FAILURE;
    }
    if (!SSL_CTX_check_private_key(ctx)) {
        fprintf(stderr, "[!] Client private key does not match client certificate\n");
        return EXIT_FAILURE;
    }

    /* --- Mutual TLS: verify the server's certificate against our CA,
       instead of trusting it blindly --- */
    if (SSL_CTX_load_verify_locations(ctx, cafile, NULL) <= 0) {
        fprintf(stderr, "[!] Could not load CA file '%s' to verify the server\n", cafile);
        ERR_print_errors_fp(stderr);
        return EXIT_FAILURE;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    int fd = tcp_connect(host, port);

    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    /* Hostname the server's cert SAN is checked against */
    /* Hostname the server's cert SAN is checked against — use whatever
       hostname the user actually passed in, not a hardcoded value. This
       matters as soon as you connect via a real DNS name instead of an
       IP literal or "localhost"; a mismatch here would make an otherwise
       valid handshake fail the hostname check. */
    SSL_set1_host(ssl, host);
    if (SSL_connect(ssl) <= 0) {
        ERR_print_errors_fp(stderr);
        return EXIT_FAILURE;
    }
    long verify_result = SSL_get_verify_result(ssl);
    printf("[tls] Handshake OK, using %s, cipher %s (server cert verify=%s)\n",
           SSL_get_version(ssl), SSL_get_cipher(ssl),
           verify_result == X509_V_OK ? "OK" : "FAILED");

    /* Start multicast listener in background */
    pthread_t mcast_tid;
    pthread_create(&mcast_tid, NULL, multicast_listener, NULL);
    pthread_detach(mcast_tid);

    /* Start TLS reader thread (handles both our echo replies and any
       live chat broadcasts pushed asynchronously by the server) */
    reader_args_t rargs = { .ssl = ssl };
    pthread_t reader_tid;
    pthread_create(&reader_tid, NULL, tls_reader, &rargs);
    pthread_detach(reader_tid);

    printf("Type messages and press Enter (Ctrl+D to quit).\n> ");
    fflush(stdout);

    char line[BUF_SIZE];
    while (fgets(line, sizeof(line), stdin)) {
        SSL_write(ssl, line, strlen(line));
    }

    /* Give the async reader thread a brief moment to print any in-flight
       echo reply / chat broadcast for our last message before we tear the
       connection down (relevant mainly for piped/non-interactive input,
       where EOF arrives immediately after the last write). */
    usleep(300000);

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 0;
}
