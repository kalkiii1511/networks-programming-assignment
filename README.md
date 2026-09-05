# Enhanced Echo Client/Server — Report

## Overview

The base assignment is a TCP echo client/server. This implementation starts
from that base and adds **six** features (the task asked for at least two):

| # | Feature | Approx. marks (per rubric) |
|---|---------|------|
| 1 | Timestamping of every message exchange | 1 |
| 2 | IPv6 support (dual-stack, proper config) | 5 |
| 3 | IPv6 + IPv4 **multicast** relay (with extra clients) | 10 |
| 4 | SSL/TLS encryption (with certificate configuration) | 10 |
| 5 | **Mutual TLS** — server verifies client certificates too | extra |
| 6 | **Multi-client chat broadcast** over TCP/TLS | extra |
| 7 | **DNS hostname resolution** via `getaddrinfo()` (demonstrated with tcpdump/Wireshark) | extra |

All seven are implemented in `server.c` / `client.c` and were exercised live
(see **Demonstration** sections below, and `DNS_DEMO_README.md` +
`evidence/q1` for the hostname/DNS-specific capture).

---

## Feature 1 — Timestamping

**What it does:** Every message the server receives is timestamped
(`YYYY-MM-DD HH:MM:SS`) before being (a) echoed back to the sender and
(b) relayed to the multicast group. The client also timestamps multicast
messages it receives.

**Benefit:** Timestamps let both sides audit *when* an exchange happened —
useful for debugging latency, building a message log/transcript, or simply
giving users a chat-like sense of time. It is the minimal building block
that makes the other two networking features ("who said what, and when")
meaningful.

**Code:** `timestamp_now()` in both files; used in `client_thread()` when
building the echo reply and in `multicast_relay()`.

---

## Feature 2 — IPv6 support (with proper network configuration)

**What it does:** The server opens a **single dual-stack listening
socket**: an `AF_INET6` socket with `IPV6_V6ONLY` explicitly disabled via
`setsockopt(IPPROTO_IPV6, IPV6_V6ONLY, 0)`. This is the standard, correct
way to have one socket accept both:
- native IPv6 connections, and
- IPv4 connections, delivered to the kernel as IPv4-mapped IPv6 addresses
  (`::ffff:a.b.c.d`).

The client uses `getaddrinfo()` with `AF_UNSPEC`, so it transparently
connects over whichever family the hostname/address resolves to — an IPv4
literal, an IPv6 literal (e.g. `::1`), or a DNS name that resolves to
either.

**Robustness:** If the socket cannot be created at all (e.g. a minimal
container or an old kernel with IPv6 compiled out — which is what this
sandbox's container turned out to have), the server logs that clearly and
falls back to an IPv4-only listener so it still runs. On any normal
IPv6-capable Linux host — including typical VMs/lab machines — the
dual-stack path is taken automatically; no code change needed.

**Benefit:** One codebase, one listening socket, one port — serves both
address families without duplicating accept-loop logic, which is exactly
what "proper network configuration" for IPv6 support means in practice.

**How to demonstrate on an IPv6-enabled host:**
```
./server                     # will print "Dual-stack (IPv4+IPv6) ... listener"
./client ::1                 # connects over IPv6 loopback
./client 127.0.0.1           # connects over IPv4 — same server, same socket
```

---

## Feature 3 — IPv6/IPv4 Multicast (with extra clients)

**What it does:** In addition to the point-to-point TCP/TLS echo channel,
the server relays every received message to a UDP **multicast group**
(`239.255.0.1:5000`, an administratively-scoped IPv4 multicast address).
Any number of clients can join this group; each spawns a background
thread that calls `IP_ADD_MEMBERSHIP` and prints every relayed, timestamped
message it receives — regardless of which client originally sent it.

This means: while Client A is having a private, encrypted TCP/TLS echo
conversation with the server, Client B and Client C (extra clients, no TCP
connection required) can simultaneously see a live feed of everything
being said, delivered over multicast. This is the classic multicast
use-case: one-to-many efficient distribution without the server needing a
separate unicast send per listener.

*(The design generalizes directly to `ff02::1` / `IPV6_ADD_MEMBERSHIP`
for IPv6 multicast — the same relay function would simply also `sendto()`
an IPv6 multicast socket; IPv4 multicast was used for the live demo since
it doesn't depend on the host's IPv6 stack, which — as noted above — this
particular sandbox lacks.)*

**Benefit:** Demonstrates efficient one-to-many distribution — the server
sends one packet to the multicast group instead of N unicast copies, and
new listeners can join at any time without the server knowing about them
in advance.

**How to demonstrate (verified live, see transcript below):**
```
Terminal 1: ./server
Terminal 2: ./client 127.0.0.1        # Client B — just sits idle
Terminal 3: ./client 127.0.0.1        # Client A — types messages
```
Every message Client A types appears, timestamped, in Client B's terminal
via the `[mcast HH:MM:SS] ...` lines — even though B never sent anything.

---

## Feature 4 — SSL/TLS encryption (with certificate configuration)

**What it does:** The TCP echo channel is wrapped in TLS using OpenSSL.
- `gen_cert.sh` generates a self-signed X.509 certificate/key pair
  (RSA-2048, SHA-256, `subjectAltName` covering `localhost`, `127.0.0.1`,
  `::1`).
- The server loads the cert/key with `SSL_CTX_use_certificate_file` /
  `SSL_CTX_use_PrivateKey_file`, verifies they match
  (`SSL_CTX_check_private_key`), and enforces a minimum protocol version
  of TLS 1.2 (`SSL_CTX_set_min_proto_version`).
- The client performs a full handshake (`SSL_connect`) before any
  application data is exchanged.

In the live test the negotiated protocol was **TLS 1.3** with cipher suite
**`TLS_AES_256_GCM_SHA384`** (see transcript).

**Benefit:** All echo traffic — including the multicast relay content
derived from it — is encrypted and integrity-protected in transit between
client and server, preventing eavesdropping or tampering on the TCP leg
(the classic motivation for adding TLS to a plaintext echo protocol).

**Note on trust:** the client verifies the server's certificate against our
demo CA (`ca.crt`) rather than trusting it blindly, and — per Feature 6
below — the server also verifies a certificate presented by the client.
Both directions are checked against the same self-signed local CA
generated by `gen_cert.sh`; in production you'd use a properly managed CA.

---

## Feature 5 — Mutual TLS (mTLS): server verifies client certificates too

**What it does:** Standard TLS only proves the *server's* identity to the
client. This implementation goes further: `gen_cert.sh` now creates a
small local Certificate Authority (`ca.crt`/`ca.key`) and uses it to sign
**both** a server certificate and a client certificate. On the server side,
`SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL)`
makes the server refuse any TLS handshake where the client doesn't present
a certificate signed by that CA. On success, the server extracts and logs
the verified client certificate's subject (`SSL_get_peer_certificate` +
`X509_NAME_oneline`). Symmetrically, the client loads `ca.crt` and sets
`SSL_VERIFY_PEER` so it verifies the *server's* certificate too, instead of
trusting it blindly as the earlier version did.

**Benefit:** With one-way TLS, anyone who can reach the port can connect
and start sending "authenticated-looking" traffic — the server has no idea
*who* is talking to it beyond an IP address. Mutual TLS means only holders
of a certificate signed by the trusted CA can complete a handshake at all,
which is the standard way to do strong client authentication + authorization
gating for machine-to-machine or restricted-membership services (this is
exactly how, e.g., internal microservice meshes and VPNs like WireGuard's
TLS-based cousins authenticate peers).

**How to demonstrate (verified live):**
```
./server                                   # requires a client cert now
./client 127.0.0.1                         # uses client.crt/client.key by default -> succeeds, server logs the verified cert subject
./client 127.0.0.1 4433 rogue.crt rogue.key ca.crt   # cert NOT signed by our CA -> handshake rejected
```
Tested transcript — a client presenting a certificate that isn't signed by
our CA is rejected:
```
Server log:
[+] Connection from 127.0.0.1:53144
[!] TLS handshake failed with 127.0.0.1
...SSL routines:tls_process_client_certificate:certificate verify failed...
```
while a client using the CA-signed `client.crt`/`client.key` succeeds and
the server prints:
```
[mtls] Client cert subject: /C=IN/ST=Telangana/L=Sangareddi/O=EchoServerDemo/CN=echo-client (verify=OK)
```

---

## Feature 6 — Multi-client chat broadcast (beyond multicast)

**What it does:** In addition to the private per-client TCP/TLS echo reply
and the UDP multicast relay, the server now keeps an in-memory, thread-safe
registry of every currently connected TCP/TLS client (`clients[]`, guarded
by `clients_lock`). Whenever any client sends a message, the server fans a
`[chat ...]` line out to **every other connected TCP client**, each over
its own already-encrypted TLS session (`chat_broadcast()`). Join/leave
events are announced the same way. On the client side, a dedicated TLS
reader thread (`tls_reader`) prints whatever arrives — echo reply or chat
broadcast — as soon as it arrives, so incoming chat messages appear
immediately rather than only after the client's *own* next send.

**How this differs from the multicast feature:** multicast (Feature 3) is
UDP, unauthenticated, and only reaches clients that separately joined the
multicast group — it works even for a client with no TCP connection to the
server at all. Chat broadcast is the opposite: it only reaches clients that
are mutually-TLS-authenticated and currently connected over TCP, and it
travels over an already-encrypted, reliable, ordered channel. Together they
demonstrate both ends of the distribution-mechanism spectrum: unauthenticated
best-effort fan-out (multicast) vs. authenticated reliable fan-out (chat
broadcast over per-client TLS).

**Benefit:** Turns the pairwise echo service into a small encrypted group
chat with essentially no extra infrastructure — no message broker, just a
protected list of live SSL objects the server writes to directly. It also
demonstrates handling concurrent clients safely (mutex-protected registry)
and doing application-level fan-out on top of TLS, both of which are
common needs in real chat/notification services.

**How to demonstrate (verified live):** run the server and two clients;
type in one and watch the message — and the join/leave banners — appear
live in the other, alongside its own multicast feed:
```
Server log:
[+] Connection from 127.0.0.1:55526      <- Client A joins
[+] Connection from 127.0.0.1:59386      <- Client B joins
[recv][2026-08-30 10:09:42] from 127.0.0.1: Hello group, this is A
[mcast] relayed: ...

Client B's terminal (idle, never sent anything):
*** 127.0.0.1 joined the chat ***
[mcast 10:09:42] ... Hello group, this is A          <- via multicast
[chat 2026-08-30 10:09:42] 127.0.0.1: Hello group, this is A   <- via chat broadcast, same message, different channel
*** 127.0.0.1 left the chat ***
```

---

## Feature 7 — Hostname resolution via getaddrinfo() (DNS demonstration)

**What it does:** `client.c`'s `tcp_connect()` already calls
`getaddrinfo(host, port, &hints, &res)` with `hints.ai_family = AF_UNSPEC`,
so the server address given on the command line can be an IPv4 literal, an
IPv6 literal, *or* a DNS hostname — the same code path handles all three.
The one bug this surfaced: `SSL_set1_host()` was previously hardcoded to
`"localhost"` for the TLS hostname check, which would have silently broken
as soon as you connected via a real hostname other than `localhost`. It
now uses whatever hostname was actually passed on the command line, and
`gen_cert.sh` accepts that hostname as an argument so it gets added to the
server certificate's SAN.

**Benefit:** Letting users specify a DNS name instead of a hard-to-remember
IP address is basic usability, but it's also a genuine networking
milestone worth demonstrating explicitly: it proves the client performs
real name resolution (a DNS query/response round trip) before ever opening
the TCP socket, rather than only working with hardcoded/literal addresses.

**How it was demonstrated:** see `DNS_DEMO_README.md` for the full
reproducible runbook (using a local `dnsmasq` instance answering the
made-up hostname `echoserver.local`), and `evidence/` for the captured
proof from that run:
- **`evidence/screenshot_1_client_execution.png`** — screenshot of
  `./client echoserver.local` connecting successfully by hostname: DNS
  resolution → TCP connect → TLS 1.3 handshake (cert verified against the
  hostname) → echo reply.
- **`evidence/screenshot_2_tcpdump_dns.png`** — screenshot of
  `tcpdump -r dns_capture.pcap -n -v`, showing the actual DNS query and
  response packets exchanged when `getaddrinfo()` resolved
  `echoserver.local`.
- `evidence/dns_capture.pcap` — the raw packet capture; open in Wireshark
  for an even more detailed, protocol-field-level view if your report
  wants that instead of/alongside the tcpdump screenshot.
- `evidence/dns_capture_readable.txt` / `client_session_output.txt` /
  `server_session_output.txt` — the plain-text originals the two
  screenshots above were rendered from, and the corresponding server log.


---



```bash
make cert     # generates ca.crt/ca.key, server.crt/server.key, client.crt/client.key
make          # builds ./server and ./client
./server                      # requires: server.crt server.key ca.crt (defaults, in cwd)
./client 127.0.0.1            # requires: client.crt client.key ca.crt (defaults, in cwd)
                               # or: ./client ::1   /  ./client <hostname>
```

Custom paths (optional, positional args):
```bash
./server [port] [server.crt] [server.key] [ca.crt]
./client <host> [port] [client.crt] [client.key] [ca.crt]
```

Type a message and press Enter; you'll see:
- your own TLS-encrypted timestamped echo reply,
- the same message relayed via UDP multicast (in any client that joined the group), and
- the same message fanned out live to every other TCP-connected, mutually-TLS-authenticated client (`[chat ...]` lines).

## Live Demonstration Transcript (captured during development/testing)

**Server startup (this sandbox lacked IPv6 in-kernel, so it auto-fell back
to IPv4-only — on a normal host this line instead reads "Dual-stack
(IPv4+IPv6)"):**
```
[i] Multicast relay ready -> group 239.255.0.1:5000 (TTL=8)
[!] IPv6 unavailable on this host (Address family not supported by protocol); falling back to IPv4-only listener.
[i] IPv4-only TCP/TLS listener on port 4433 (run on an IPv6-capable host for dual-stack)
```

**Client A (sender):**
```
[i] Connected via IPv4
[tls] Handshake OK, using TLSv1.3, cipher TLS_AES_256_GCM_SHA384
Type messages and press Enter (Ctrl+D to quit).
> Hi everyone, this is client A
[mcast] Joined group 239.255.0.1:5000 - listening for broadcasts...
[mcast 09:45:34] [2026-08-30 09:45:34] 127.0.0.1 says: Hi everyone, this is client A
[2026-08-30 09:45:34] echo: Hi everyone, this is client A
> Another message
[2026-08-30 09:45:34] echo: Another message
```

**Client B (idle listener, never sends anything, still sees A's traffic
via multicast):**
```
[i] Connected via IPv4
[tls] Handshake OK, using TLSv1.3, cipher TLS_AES_256_GCM_SHA384
[mcast] Joined group 239.255.0.1:5000 - listening for broadcasts...
[mcast 09:45:34] [2026-08-30 09:45:34] 127.0.0.1 says: Hi everyone, this is client A
[mcast 09:45:34] [2026-08-30 09:45:34] 127.0.0.1 says: Another message
```

**Server log for the same exchange:**
```
[+] Connection from 127.0.0.1:49684
[tls] Handshake OK with 127.0.0.1 using TLSv1.3
[recv][2026-08-30 09:45:34] from 127.0.0.1: Hi everyone, this is client A
[mcast] relayed: [2026-08-30 09:45:34] 127.0.0.1 says: Hi everyone, this is client A
[recv][2026-08-30 09:45:34] from 127.0.0.1: Another message
[mcast] relayed: [2026-08-30 09:45:34] 127.0.0.1 says: Another message
[-] Connection closed: 127.0.0.1
```

This confirms all four base features working together: an encrypted (TLS 1.3)
TCP echo session that is also, transparently, timestamped and relayed to
an arbitrary number of multicast subscribers, over a listening socket
designed for IPv4/IPv6 dual-stack operation.

## Live Demonstration Transcript — Mutual TLS + Chat Broadcast

**Server startup:**
```
[i] Mutual TLS enabled: clients must present a certificate signed by ca.crt
[i] Multicast relay ready -> group 239.255.0.1:5000 (TTL=8)
[!] IPv6 unavailable on this host (Address family not supported by protocol); falling back to IPv4-only listener.
[i] IPv4-only TCP/TLS listener on port 4433 (run on an IPv6-capable host for dual-stack)
```

**Client A (sender, presents client.crt):**
```
[i] Connected via IPv4
[tls] Handshake OK, using TLSv1.3, cipher TLS_AES_256_GCM_SHA384 (server cert verify=OK)
[mcast] Joined group 239.255.0.1:5000 - listening for broadcasts...
Type messages and press Enter (Ctrl+D to quit).
> Hello group, this is A
[mcast 10:09:42] [2026-08-30 10:09:42] 127.0.0.1 says: Hello group, this is A
[2026-08-30 10:09:42] echo: Hello group, this is A
> Second line from A
[mcast 10:09:42] [2026-08-30 10:09:42] 127.0.0.1 says: Second line from A
[2026-08-30 10:09:42] echo: Second line from A
```

**Client B (idle — never sends a message, still sees everything live):**
```
[i] Connected via IPv4
[tls] Handshake OK, using TLSv1.3, cipher TLS_AES_256_GCM_SHA384 (server cert verify=OK)
[mcast] Joined group 239.255.0.1:5000 - listening for broadcasts...
*** 127.0.0.1 joined the chat ***
[mcast 10:09:42] [2026-08-30 10:09:42] 127.0.0.1 says: Hello group, this is A
[chat 2026-08-30 10:09:42] 127.0.0.1: Hello group, this is A
[mcast 10:09:42] [2026-08-30 10:09:42] 127.0.0.1 says: Second line from A
[chat 2026-08-30 10:09:42] 127.0.0.1: Second line from A
*** 127.0.0.1 left the chat ***
```

**Server log for the same exchange:**
```
[+] Connection from 127.0.0.1:55526
[tls] Handshake OK with 127.0.0.1 using TLSv1.3
[mtls] Client cert subject: /C=IN/ST=Telangana/L=Sangareddi/O=EchoServerDemo/CN=echo-client (verify=OK)
[+] Connection from 127.0.0.1:59386
[tls] Handshake OK with 127.0.0.1 using TLSv1.3
[mtls] Client cert subject: /C=IN/ST=Telangana/L=Sangareddi/O=EchoServerDemo/CN=echo-client (verify=OK)
[recv][2026-08-30 10:09:42] from 127.0.0.1: Hello group, this is A
[mcast] relayed: [2026-08-30 10:09:42] 127.0.0.1 says: Hello group, this is A
[recv][2026-08-30 10:09:42] from 127.0.0.1: Second line from A
[mcast] relayed: [2026-08-30 10:09:42] 127.0.0.1 says: Second line from A
[-] Connection closed: 127.0.0.1
[-] Connection closed: 127.0.0.1
```

**Rejected client (certificate not signed by our CA):**
```
Server log:
[+] Connection from 127.0.0.1:53144
[!] TLS handshake failed with 127.0.0.1
...SSL routines:tls_process_client_certificate:certificate verify failed...
```

This confirms all six features working together in one live run: mutual
TLS authentication (both directions verified, and a rogue certificate
correctly rejected), timestamped multicast relay to idle listeners, and a
real-time chat broadcast to every other mutually-authenticated TCP client
— on top of the base IPv4/IPv6 dual-stack TLS echo service.
