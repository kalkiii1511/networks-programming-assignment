/*
 * server.c - Enhanced Echo Server
 *
 * Base feature : TCP echo over a dual-stack (IPv4 + IPv6) listening socket.
 *
 * Added features (see README.md for full write-up):
 *   1. IPv6 support        - single dual-stack listening socket accepts both
 *                             IPv4-mapped and native IPv6 TCP connections.
 *   2. SSL/TLS encryption  - every echo connection is wrapped in TLS using
 *                             OpenSSL, with a server certificate/key pair.
 *   3. IPv4 multicast      - every message received from any client is also
 *                             relayed (timestamped) to a multicast group so
 *                             that all subscribed multicast listeners
 *                             (extra clients) receive it in near real time.
 *   4. Timestamping        - every echoed line and every multicast relay is
 *                             stamped with the server's wall-clock time.
 *   5. Mutual TLS (mTLS)   - the server requires and verifies a client
 *                             certificate (signed by our demo CA) before
 *                             completing the TLS handshake, not just the
 *                             other way around.
 *   6. Multi-client chat   - beyond the private echo reply, every message
 *      broadcast              is fanned out live to every other currently
 *                             TCP-connected client (over their own TLS
 *                             session), turning the pairwise echo service
 *                             into a small encrypted group chat.
 *
 * Build: see Makefile (links -lssl -lcrypto -lpthread)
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

#define DEFAULT_TCP_PORT "4433"
#define MCAST_GROUP "239.255.0.1"
#define MCAST_PORT 5000
#define BACKLOG 16
#define BUF_SIZE 2048
#define MAX_CLIENTS 64

static int mcast_send_sock = -1;
static struct sockaddr_in mcast_addr;
static pthread_mutex_t mcast_lock = PTHREAD_MUTEX_INITIALIZER;

/* ---------- live client registry (for chat broadcast) -------------------
 * Every currently-connected TCP/TLS client is registered here so that any
 * message can be fanned out to all the *other* connected clients, not just
 * echoed back to the sender and relayed over multicast.
 * -------------------------------------------------------------------------*/
typedef struct
{
    SSL *ssl;
    char who[NI_MAXHOST];
    int in_use;
} registered_client_t;

static registered_client_t clients[MAX_CLIENTS];
static pthread_mutex_t clients_lock = PTHREAD_MUTEX_INITIALIZER;

static int client_register(SSL *ssl, const char *who)
{
    pthread_mutex_lock(&clients_lock);
    int slot = -1;
    for (int i = 0; i < MAX_CLIENTS; i++)
    {
        if (!clients[i].in_use)
        {
            slot = i;
            break;
        }
    }
    if (slot >= 0)
    {
        clients[slot].ssl = ssl;
        strncpy(clients[slot].who, who, sizeof(clients[slot].who) - 1);
        clients[slot].who[sizeof(clients[slot].who) - 1] = '\0';
        clients[slot].in_use = 1;
    }
    pthread_mutex_unlock(&clients_lock);
    if (slot < 0)
        fprintf(stderr, "[!] Client table full (max %d) - not registered for chat broadcast\n", MAX_CLIENTS);
    return slot;
}

static void client_unregister(int slot)
{
    if (slot < 0)
        return;
    pthread_mutex_lock(&clients_lock);
    clients[slot].in_use = 0;
    clients[slot].ssl = NULL;
    pthread_mutex_unlock(&clients_lock);
}

/* Send `text` to every registered client except `except_slot`. */
static void chat_broadcast(int except_slot, const char *text)
{
    pthread_mutex_lock(&clients_lock);
    for (int i = 0; i < MAX_CLIENTS; i++)
    {
        if (!clients[i].in_use || i == except_slot)
            continue;
        /* Best-effort: if a peer's connection is mid-teardown this may
           fail; that is fine, its own reader thread will notice and
           unregister it. */
        SSL_write(clients[i].ssl, text, (int)strlen(text));
    }
    pthread_mutex_unlock(&clients_lock);
}

/* ---------- helpers ---------------------------------------------------- */

static void die(const char *msg)
{
    perror(msg);
    exit(EXIT_FAILURE);
}

/* Human readable timestamp: "2026-08-30 12:34:56" */
static void timestamp_now(char *buf, size_t len)
{
    time_t t = time(NULL);
    struct tm tm_info;
    localtime_r(&t, &tm_info);
    strftime(buf, len, "%Y-%m-%d %H:%M:%S", &tm_info);
}

/* Print IP:port of a peer regardless of IPv4/IPv6 */
static void print_peer(struct sockaddr_storage *addr, socklen_t addrlen)
{
    char host[NI_MAXHOST], serv[NI_MAXSERV];
    int rc = getnameinfo((struct sockaddr *)addr, addrlen,
                         host, sizeof(host), serv, sizeof(serv),
                         NI_NUMERICHOST | NI_NUMERICSERV);
    if (rc == 0)
        printf("[+] Connection from %s:%s\n", host, serv);
    else
        printf("[+] Connection from <unknown>\n");
}

/* ---------- multicast --------------------------------------------------- */

/* Set up the UDP socket used by the server to *send* multicast relays. */
static void multicast_sender_init(void)
{
    mcast_send_sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (mcast_send_sock < 0)
        die("multicast socket()");

    unsigned char ttl = 8; /* allow it to cross a few routers/hops if needed */
    setsockopt(mcast_send_sock, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));

    /* Allow the server itself to also receive its own relayed packets if it
       ever joins the group (not required for sending). */
    unsigned char loop = 1;
    setsockopt(mcast_send_sock, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));

    memset(&mcast_addr, 0, sizeof(mcast_addr));
    mcast_addr.sin_family = AF_INET;
    mcast_addr.sin_port = htons(MCAST_PORT);
    inet_pton(AF_INET, MCAST_GROUP, &mcast_addr.sin_addr);

    printf("[i] Multicast relay ready -> group %s:%d (TTL=%d)\n",
           MCAST_GROUP, MCAST_PORT, ttl);
}

/* Relay a timestamped copy of `msg` (from `who`) to the multicast group. */
static void multicast_relay(const char *who, const char *msg)
{
    char ts[64];
    timestamp_now(ts, sizeof(ts));

    char packet[BUF_SIZE + 128];
    snprintf(packet, sizeof(packet), "[%s] %s says: %s", ts, who, msg);

    pthread_mutex_lock(&mcast_lock);
    ssize_t n = sendto(mcast_send_sock, packet, strlen(packet), 0,
                       (struct sockaddr *)&mcast_addr, sizeof(mcast_addr));
    pthread_mutex_unlock(&mcast_lock);

    if (n < 0)
        perror("[!] multicast sendto()");
    else
        printf("[mcast] relayed: %s\n", packet);
}

/* ---------- SSL setup ---------------------------------------------------- */

static SSL_CTX *ssl_ctx_init(const char *certfile, const char *keyfile, const char *cafile)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx)
    {
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }

    /* Reasonably modern minimum */
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    if (SSL_CTX_use_certificate_file(ctx, certfile, SSL_FILETYPE_PEM) <= 0)
    {
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, keyfile, SSL_FILETYPE_PEM) <= 0)
    {
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
    if (!SSL_CTX_check_private_key(ctx))
    {
        fprintf(stderr, "[!] Private key does not match certificate\n");
        exit(EXIT_FAILURE);
    }

    /* --- Mutual TLS (mTLS): require and verify a client certificate --- */
    if (SSL_CTX_load_verify_locations(ctx, cafile, NULL) <= 0)
    {
        fprintf(stderr, "[!] Failed to load CA file '%s' for client verification\n", cafile);
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
    /* Advertise the CA so clients know which cert to present */
    SSL_CTX_set_client_CA_list(ctx, SSL_load_client_CA_file(cafile));
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    SSL_CTX_set_verify_depth(ctx, 2);

    return ctx;
}

/* ---------- per-client thread -------------------------------------------- */

typedef struct
{
    int fd;
    SSL_CTX *ctx;
    struct sockaddr_storage addr;
    socklen_t addrlen;
} client_args_t;

static void *client_thread(void *arg)
{
    client_args_t *ca = (client_args_t *)arg;
    char who[NI_MAXHOST];

    print_peer(&ca->addr, ca->addrlen);
    getnameinfo((struct sockaddr *)&ca->addr, ca->addrlen,
                who, sizeof(who), NULL, 0, NI_NUMERICHOST);

    SSL *ssl = SSL_new(ca->ctx);
    SSL_set_fd(ssl, ca->fd);

    if (SSL_accept(ssl) <= 0)
    {
        fprintf(stderr, "[!] TLS handshake failed with %s\n", who);
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        close(ca->fd);
        free(ca);
        return NULL;
    }
    printf("[tls] Handshake OK with %s using %s\n", who, SSL_get_version(ssl));

    /* --- Mutual TLS: report the verified client certificate identity --- */
    X509 *peer_cert = SSL_get_peer_certificate(ssl);
    if (peer_cert)
    {
        char subj[256];
        X509_NAME_oneline(X509_get_subject_name(peer_cert), subj, sizeof(subj));
        long verify_result = SSL_get_verify_result(ssl);
        printf("[mtls] Client cert subject: %s (verify=%s)\n",
               subj, verify_result == X509_V_OK ? "OK" : "FAILED");
        X509_free(peer_cert);
    }
    else
    {
        /* Should not happen given SSL_VERIFY_FAIL_IF_NO_PEER_CERT, but be safe */
        fprintf(stderr, "[!] No client certificate presented by %s\n", who);
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(ca->fd);
        free(ca);
        return NULL;
    }

    int slot = client_register(ssl, who);

    /* Announce to the rest of the chat that someone joined */
    char join_msg[NI_MAXHOST + 32];
    snprintf(join_msg, sizeof(join_msg), "*** %s joined the chat ***\n", who);
    chat_broadcast(slot, join_msg);

    char buf[BUF_SIZE];
    for (;;)
    {
        int n = SSL_read(ssl, buf, sizeof(buf) - 1);
        if (n <= 0)
            break;
        buf[n] = '\0';

        /* strip trailing newline for clean logging */
        char clean[BUF_SIZE];
        strncpy(clean, buf, sizeof(clean));
        clean[sizeof(clean) - 1] = '\0';
        size_t clen = strlen(clean);
        while (clen > 0 && (clean[clen - 1] == '\n' || clean[clen - 1] == '\r'))
            clean[--clen] = '\0';

        char ts[64];
        timestamp_now(ts, sizeof(ts));
        printf("[recv][%s] from %s: %s\n", ts, who, clean);

        /* Feature: timestamped echo back to the sender over TLS */
        char reply[BUF_SIZE + 128];
        snprintf(reply, sizeof(reply), "[%s] echo: %s\n", ts, clean);
        SSL_write(ssl, reply, strlen(reply));

        /* Feature: relay the same message to all multicast subscribers */
        multicast_relay(who, clean);

        /* Feature: fan the message out live to every other connected
           TCP/TLS client, turning the echo service into a group chat */
        char chat_msg[BUF_SIZE + 128];
        snprintf(chat_msg, sizeof(chat_msg), "[chat %s] %s: %s\n", ts, who, clean);
        chat_broadcast(slot, chat_msg);
    }

    printf("[-] Connection closed: %s\n", who);

    char leave_msg[NI_MAXHOST + 32];
    snprintf(leave_msg, sizeof(leave_msg), "*** %s left the chat ***\n", who);
    chat_broadcast(slot, leave_msg);
    client_unregister(slot);

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(ca->fd);
    free(ca);
    return NULL;
}

/* ---------- dual-stack listening socket ---------------------------------- */

static int try_listener(int family, const char *port, int dual_stack)
{
    struct addrinfo hints, *res, *rp;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    int rc = getaddrinfo(NULL, port, &hints, &res);
    if (rc != 0)
        return -1;

    int fd = -1;
    for (rp = res; rp != NULL; rp = rp->ai_next)
    {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0)
            continue;

        int yes = 1;

        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR,
                   &yes, sizeof(yes));

#ifdef SO_REUSEPORT
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT,
                   &yes, sizeof(yes));
#endif

        if (dual_stack && rp->ai_family == AF_INET6)
        {
            /* Key line for IPv6+IPv4 dual-stack: also accept mapped IPv4 */
            int no = 0;
            setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &no, sizeof(no));
        }

        if (bind(fd, rp->ai_addr, rp->ai_addrlen) == 0)
            break;

        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

/*
 * Preferred path: a single AF_INET6 socket with IPV6_V6ONLY disabled,
 * which transparently accepts both native IPv6 connections and IPv4
 * connections (delivered as IPv4-mapped IPv6 addresses). This is the
 * standard way to serve IPv4 *and* IPv6 clients from one listening socket.
 *
 * Fallback: if the host/kernel has no IPv6 stack at all (e.g. some minimal
 * containers), socket(AF_INET6, ...) itself fails at the OS level before
 * bind() is ever reached; in that case we fall back to a plain IPv4-only
 * listener so the server still runs, and we say so on stdout.
 */
static int create_dual_stack_listener(const char *port)
{
    int fd = try_listener(AF_INET6, port, 1 /* dual_stack */);
    if (fd >= 0)
    {
        printf("[i] Dual-stack (IPv4+IPv6) TCP/TLS listener on port %s\n", port);
    }
    else
    {
        fprintf(stderr, "[!] IPv6 unavailable on this host (%s); "
                        "falling back to IPv4-only listener.\n",
                strerror(errno));
        fd = try_listener(AF_INET, port, 0);
        if (fd < 0)
            die("bind() IPv4 listener");
        printf("[i] IPv4-only TCP/TLS listener on port %s "
               "(run on an IPv6-capable host for dual-stack)\n",
               port);
    }

    if (listen(fd, BACKLOG) < 0)
        die("listen()");
    return fd;
}

/* ---------- main ----------------------------------------------------------*/

int main(int argc, char **argv)
{
    if (argc > 1 && (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0))
    {
        fprintf(stderr,
                "Usage: %s [port] [server.crt] [server.key] [ca.crt]\n"
                "  All arguments are optional and positional; defaults:\n"
                "  %s    server.crt   server.key   ca.crt \n",
                argv[0], DEFAULT_TCP_PORT);
        return EXIT_SUCCESS;
    }

    setvbuf(stdout, NULL, _IOLBF, 0); /* line-buffer so logs show up promptly
                                          even when redirected to a file */
    const char *port = (argc > 1) ? argv[1] : DEFAULT_TCP_PORT;
    const char *certfile = (argc > 2) ? argv[2] : "server.crt";
    const char *keyfile = (argc > 3) ? argv[3] : "server.key";
    const char *cafile = (argc > 4) ? argv[4] : "ca.crt";


    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    for (int i = 0; i < MAX_CLIENTS; i++)
        clients[i].in_use = 0;

    SSL_CTX *ctx = ssl_ctx_init(certfile, keyfile, cafile);
    printf("[i] Mutual TLS enabled: clients must present a certificate signed by %s\n", cafile);
    multicast_sender_init();

    int listen_fd = create_dual_stack_listener(port);

    for (;;)
    {
        struct sockaddr_storage peer;
        socklen_t peerlen = sizeof(peer);
        int cfd = accept(listen_fd, (struct sockaddr *)&peer, &peerlen);
        if (cfd < 0)
        {
            if (errno == EINTR)
                continue;
            perror("accept()");
            continue;
        }

        client_args_t *ca = malloc(sizeof(*ca));
        ca->fd = cfd;
        ca->ctx = ctx;
        ca->addr = peer;
        ca->addrlen = peerlen;

        pthread_t tid;
        pthread_create(&tid, NULL, client_thread, ca);
        pthread_detach(tid);
    }

    close(listen_fd);
    close(mcast_send_sock);
    SSL_CTX_free(ctx);
    return 0;
}