#!/bin/bash
# Generates a small local Certificate Authority (CA), then a server
# certificate AND a client certificate signed by that CA. This enables
# mutual TLS (mTLS): the server verifies the client's certificate, and the
# client verifies the server's certificate, both against the same CA.
#
# The server cert's SAN always covers localhost/127.0.0.1/::1. If you plan
# to connect using a real DNS hostname (e.g. so getaddrinfo() has to do an
# actual DNS lookup), pass that hostname as an argument so it's added to
# the SAN too -- otherwise the client's hostname check (SSL_set1_host) will
# reject the handshake even though the connection itself succeeds:
#
#   ./gen_cert.sh myserver.example.com
#
# In a real deployment you would use a properly managed CA (or a public
# one, for the server side) instead of a throwaway local one.
set -e

EXTRA_HOST="$1"
SAN="DNS:localhost,IP:127.0.0.1,IP:::1"
if [ -n "$EXTRA_HOST" ]; then
    SAN="DNS:${EXTRA_HOST},${SAN}"
    echo "Adding '${EXTRA_HOST}' to the server certificate's SAN list."
fi

# 1. Certificate Authority (self-signed root)
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout ca.key -out ca.crt -days 3650 \
    -subj "/C=IN/ST=Telangana/L=Sangareddi/O=EchoServerDemo/CN=EchoDemoCA"

# 2. Server certificate, signed by our CA
openssl req -newkey rsa:2048 -nodes \
    -keyout server.key -out server.csr \
    -subj "/C=IN/ST=Telangana/L=Sangareddi/O=EchoServerDemo/CN=${EXTRA_HOST:-localhost}"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out server.crt -days 365 \
    -extfile <(printf "subjectAltName=%s" "$SAN")

# 3. Client certificate, signed by the same CA (for mutual TLS)
openssl req -newkey rsa:2048 -nodes \
    -keyout client.key -out client.csr \
    -subj "/C=IN/ST=Telangana/L=Sangareddi/O=EchoServerDemo/CN=echo-client"
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out client.crt -days 365

rm -f server.csr client.csr

echo "Generated: ca.crt/ca.key, server.crt/server.key, client.crt/client.key"
echo "Server verifies clients against ca.crt; client verifies server against ca.crt (mutual TLS)."
