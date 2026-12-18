#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#include "llmnr_snoop.h"
#include "sloth_clock.h"
#include "netstr.h"
#include "dns_wire.h"
#include "bytes.h"
#include "name_res_feed.h"

/* Every name this reader surfaces goes through netstr_copy at the
 * source (#138), same convention as dns_snoop/mdns_snoop/nbns_snoop. */
static int read_name(const uint8_t *msg, int msglen, int off,
                     char *buf, int bufsz) {
    char raw[256];
    int  next = dns_read_name(msg, msglen, off, raw, (int)sizeof(raw));
    if (next >= 0)
        netstr_copy(buf, (size_t)bufsz, (const uint8_t *)raw, strlen(raw));
    return next;
}

int llmnr_snoop_from_at(const char *sender_ip, const uint8_t *msg, int len,
                        char *info, int infosz, time_t now) {
    if (len < 12) return 0;

    uint16_t flags   = be16(msg + 2);
    int      is_resp = (flags >> 15) & 1;
    int      qdcount = (int)be16(msg + 4);
    int      ancount = (int)be16(msg + 6);

    /* RFC 4795 §2.1.1: a sender MUST set QDCOUNT to 1 (query) or echo
     * the query's QDCOUNT (response); never more than one question is
     * seen in practice. Generous but bounded, as nbns_snoop is. */
    if (qdcount > 8 || ancount > 8) return 0;

    int  off = 12;
    char qname[256] = "";
    for (int q = 0; q < qdcount; q++) {
        char tmp[256];
        int  noff = read_name(msg, len, off, tmp, sizeof(tmp));
        if (noff < 0 || noff + 4 > len) return 0;
        if (q == 0) snprintf(qname, sizeof(qname), "%s", tmp);
        off = noff + 4; /* QTYPE + QCLASS */
    }

    if (!is_resp) {
        if (qname[0] && info && infosz > 0)
            snprintf(info, (size_t)infosz, "LLMNR %s?", qname);
        return (info && info[0]) ? 1 : 0;
    }

    for (int i = 0; i < ancount && off < len; i++) {
        char rname[256];
        int  noff = read_name(msg, len, off, rname, sizeof(rname));
        if (noff < 0 || noff + 10 > len) break;

        uint16_t       rtype = be16(msg + noff);
        uint16_t       rdlen = be16(msg + noff + 8);
        int            rdata = noff + 10;
        if (rdata + (int)rdlen > len) break;

        if (rtype == 1 && rdlen == 4) {                 /* A */
            struct in_addr a;
            memcpy(&a, msg + rdata, 4);
            char ip[INET_ADDRSTRLEN] = "";
            inet_ntop(AF_INET, &a, ip, sizeof(ip));
            if (sender_ip) name_res_feed(sender_ip, rname, NAME_RES_PROTO_LLMNR, now);
            if (ip[0] && info && infosz > 0)
                snprintf(info, (size_t)infosz, "LLMNR %s -> %s", rname, ip);
        } else if (rtype == 28 && rdlen == 16) {         /* AAAA */
            struct in6_addr a6;
            memcpy(&a6, msg + rdata, 16);
            char ip[INET6_ADDRSTRLEN] = "";
            inet_ntop(AF_INET6, &a6, ip, sizeof(ip));
            if (sender_ip) name_res_feed(sender_ip, rname, NAME_RES_PROTO_LLMNR, now);
            if (ip[0] && info && infosz > 0)
                snprintf(info, (size_t)infosz, "LLMNR %s -> %s", rname, ip);
        }

        off = rdata + (int)rdlen;
    }

    return (info && info[0]) ? 1 : 0;
}

int llmnr_snoop_from(const char *sender_ip, const uint8_t *msg, int len,
                     char *info, int infosz) {
    return llmnr_snoop_from_at(sender_ip, msg, len, info, infosz, sloth_wall());
}
