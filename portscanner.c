#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <fcntl.h>
#include <poll.h>

#define TIMEOUT_MS 300

static int probe(const char *ip, int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    fcntl(fd, F_SETFL, O_NONBLOCK);

    struct sockaddr_in sa = {
        .sin_family = AF_INET,
        .sin_port   = htons(port),
    };
    inet_pton(AF_INET, ip, &sa.sin_addr);

    connect(fd, (struct sockaddr *)&sa, sizeof(sa));

    struct pollfd pfd = { .fd = fd, .events = POLLOUT };
    int ret = poll(&pfd, 1, TIMEOUT_MS);

    int open = 0;
    if (ret > 0) {
        int err = 0;
        socklen_t len = sizeof(err);
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len);
        open = (err == 0);
    }

    close(fd);
    return open;
}

int main(int argc, char *argv[])
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <host> <port[-port]> [timeout_ms]\n", argv[0]);
        return 1;
    }

    /* resolve hostname */
    struct addrinfo *res, hints = { .ai_family = AF_INET };
    if (getaddrinfo(argv[1], NULL, &hints, &res) != 0) {
        fprintf(stderr, "can't resolve %s\n", argv[1]);
        return 1;
    }
    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET,
              &((struct sockaddr_in *)res->ai_addr)->sin_addr,
              ip, sizeof(ip));
    freeaddrinfo(res);

    /* parse port range */
    int lo, hi;
    if (sscanf(argv[2], "%d-%d", &lo, &hi) != 2)
        hi = lo = atoi(argv[2]);

    int timeout = (argc > 3) ? atoi(argv[3]) : TIMEOUT_MS;
    (void)timeout; /* extend: make configurable per-probe */

    printf("scanning %s (%s) ports %d-%d\n\n", argv[1], ip, lo, hi);

    int found = 0;
    for (int p = lo; p <= hi; p++) {
        if (probe(ip, p)) {
            struct servent *sv = getservbyport(htons(p), "tcp");
            printf("  %5d/tcp  open  %s\n", p, sv ? sv->s_name : "???");
            found++;
        }
    }

    printf("\n%d open port%s\n", found, found == 1 ? "" : "s");
    return 0;
}
