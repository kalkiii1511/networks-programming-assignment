CC = gcc

CFLAGS = -Wall -Wextra -O2 -I/opt/homebrew/opt/openssl@3/include

LDFLAGS = -L/opt/homebrew/opt/openssl@3/lib

LDLIBS = -lssl -lcrypto -lpthread

all: server client

server: server.c
	$(CC) $(CFLAGS) -o server server.c $(LDFLAGS) $(LDLIBS)

client: client.c
	$(CC) $(CFLAGS) -o client client.c $(LDFLAGS) $(LDLIBS)

cert:
	./gen_cert.sh

clean:
	rm -f server client server.crt server.key

.PHONY: all clean cert