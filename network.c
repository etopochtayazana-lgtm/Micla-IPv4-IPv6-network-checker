#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct {
    char dir[4];               // "IN" або "OUT"
    int ip_version;            // 4 або 6
    int proto;                 // IPPROTO_TCP (6), IPPROTO_UDP (17) тощо
    char src_ip[INET6_ADDRSTRLEN];
    char dst_ip[INET6_ADDRSTRLEN];
    uint16_t src_port;         // у host byte order
    uint16_t dst_port;         // у host byte order
    int pkt_len;
} PacketInfo;

static void fill_ports(const uint8_t *l4, size_t l4_len, uint8_t proto, PacketInfo *out) {
    out->src_port = 0;
    out->dst_port = 0;
    if (proto == IPPROTO_TCP && l4_len >= sizeof(struct tcphdr)) {
        const struct tcphdr *tcp = (const struct tcphdr *)l4;
        out->src_port = ntohs(tcp->source);
        out->dst_port = ntohs(tcp->dest);
    } else if (proto == IPPROTO_UDP && l4_len >= sizeof(struct udphdr)) {
        const struct udphdr *udp = (const struct udphdr *)l4;
        out->src_port = ntohs(udp->source);
        out->dst_port = ntohs(udp->dest);
    }
}

int sniffer_open(void) {
    return socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
}

int sniffer_next(int fd, PacketInfo *out) {
    if (fd < 0 || !out) return -1;

    uint8_t buf[65536];
    struct sockaddr_ll sll;
    socklen_t slen = sizeof(sll);

    ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&sll, &slen);
    if (n < 0) return -1;
    if (n < (ssize_t)sizeof(struct ethhdr)) return 0;

    const struct ethhdr *eth = (const struct ethhdr *)buf;
    uint16_t eth_proto = ntohs(eth->h_proto);

    memset(out, 0, sizeof(*out));
    if (sll.sll_pkttype == PACKET_OUTGOING) {
        memcpy(out->dir, "OUT", 4);
    } else {
        memcpy(out->dir, "IN", 3);
    }
    out->pkt_len = (int)n;

    if (eth_proto == ETH_P_IP && n >= (ssize_t)(sizeof(struct ethhdr) + sizeof(struct iphdr))) {
        const struct iphdr *ip = (const struct iphdr *)(buf + sizeof(struct ethhdr));
        size_t ihl = (size_t)ip->ihl * 4;
        if (ihl < sizeof(struct iphdr)) return 0;
        size_t ip_total = sizeof(struct ethhdr) + ihl;
        if ((size_t)n < ip_total) return 0;

        out->ip_version = 4;
        out->proto = ip->protocol;
        inet_ntop(AF_INET, &ip->saddr, out->src_ip, sizeof(out->src_ip));
        inet_ntop(AF_INET, &ip->daddr, out->dst_ip, sizeof(out->dst_ip));
        fill_ports(buf + ip_total, (size_t)n - ip_total, ip->protocol, out);
        return 1;
    }

    if (eth_proto == ETH_P_IPV6 && n >= (ssize_t)(sizeof(struct ethhdr) + sizeof(struct ip6_hdr))) {
        const struct ip6_hdr *ip6 = (const struct ip6_hdr *)(buf + sizeof(struct ethhdr));
        size_t ip6_end = sizeof(struct ethhdr) + sizeof(struct ip6_hdr);

        out->ip_version = 6;
        out->proto = ip6->ip6_nxt;
        inet_ntop(AF_INET6, &ip6->ip6_src, out->src_ip, sizeof(out->src_ip));
        inet_ntop(AF_INET6, &ip6->ip6_dst, out->dst_ip, sizeof(out->dst_ip));
        fill_ports(buf + ip6_end, (size_t)n - ip6_end, ip6->ip6_nxt, out);
        return 1;
    }

    return 0;
}

void sniffer_close(int fd) {
    if (fd >= 0) {
        close(fd);
    }
}
