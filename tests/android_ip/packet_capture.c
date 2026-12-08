/* Test-emulator-only independent observation at the actual Linux TUN device. */
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int relevant(const unsigned char *packet, ssize_t length) {
    const unsigned char peer4[4] = {10, 77, 0, 1};
    const unsigned char peer6[16] = {0xfd, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    if (length >= 20 && packet[0] >> 4 == 4)
        return !memcmp(packet + 12, peer4, 4) || !memcmp(packet + 16, peer4, 4);
    if (length >= 40 && packet[0] >> 4 == 6)
        return !memcmp(packet + 8, peer6, 16) || !memcmp(packet + 24, peer6, 16);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    int fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_NONBLOCK, htons(ETH_P_ALL));
    if (fd < 0) { perror("packet socket"); return 3; }
    struct sockaddr_ll address = {0}; address.sll_family = AF_PACKET;
    address.sll_ifindex = (int)if_nametoindex(argv[1]); address.sll_protocol = htons(ETH_P_ALL);
    if (!address.sll_ifindex || bind(fd, (struct sockaddr *)&address, sizeof(address))) { perror("bind capture"); close(fd); return 4; }
    puts("CAPTURE_READY"); fflush(stdout);
    time_t deadline = time(NULL) + 35; unsigned count = 0;
    while (time(NULL) < deadline && count < 2048) {
        struct pollfd wait = {fd, POLLIN, 0}; if (poll(&wait, 1, 200) <= 0) continue;
        if (!(wait.revents & POLLIN)) break;
        unsigned char packet[2048]; ssize_t size = recv(fd, packet, sizeof(packet), 0);
        if (size <= 0 || !relevant(packet, size)) continue;
        printf("PACKET "); for (ssize_t i = 0; i < size; i++) printf("%02x", packet[i]); putchar('\n'); fflush(stdout); count++;
    }
    close(fd); return 0;
}
