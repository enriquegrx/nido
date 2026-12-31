// macOS can return an empty system-wide TCP table to a bundled app. Inspect
// our own descriptors only. No process names or other users' traffic. Ports
// identify our own sockets across two snapshots and are never published.
#include <arpa/inet.h>
#include <errno.h>
#include <stddef.h>
#include <netinet/tcp.h>
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct NidoRoute { uint8_t family, local[16], remote[16]; uint16_t lport, rport; };

struct Tx { uint64_t socket, bytes; };
static int census(struct NidoRoute *rows, struct Tx *tx, int capacity) {
    if ((!rows && !tx) || capacity < 0) return -1;
    const int pid = getpid();
    int size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (size <= 0 || size > 16 * 1024 * 1024) return -1;
    size += 64 * sizeof(struct proc_fdinfo);
    struct proc_fdinfo *files = malloc(size);
    if (!files) return -1;
    int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, files, size);
    if (bytes <= 0 || bytes >= size || bytes % sizeof(*files)) {
        free(files);
        return -1;
    }
    int used = 0;
    for (size_t i = 0; i < bytes / sizeof(*files); ++i) {
        if (files[i].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
        struct socket_fdinfo info = {0};
        errno = 0;
        int got = proc_pidfdinfo(pid, files[i].proc_fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info));
        if (got != sizeof(info)) {
            // Closed after the listing, or the number now names a non-socket.
            // That socket no longer exists: skip it, never report it.
            if (got <= 0 && (errno == EBADF || errno == ENOTSOCK)) continue;
            used = -1;
            break;
        }
        if (info.psi.soi_kind != SOCKINFO_TCP) continue;
        const struct tcp_sockinfo *tcp = &info.psi.soi_proto.pri_tcp;
        if (tcp->tcpsi_state != TSI_S_ESTABLISHED) continue;
        if (used == capacity) { used = -1; break; }
        const struct in_sockinfo *ip = &tcp->tcpsi_ini;
        struct NidoRoute temp, *r = rows ? &rows[used] : &temp;
        memset(r, 0, sizeof(*r));
        if (ip->insi_vflag & INI_IPV4) {
            r->family = 4;
            memcpy(r->local, &ip->insi_laddr.ina_46.i46a_addr4, 4);
            memcpy(r->remote, &ip->insi_faddr.ina_46.i46a_addr4, 4);
        } else if (ip->insi_vflag & INI_IPV6) {
            r->family = 6;
            memcpy(r->local, &ip->insi_laddr.ina_6, 16);
            memcpy(r->remote, &ip->insi_faddr.ina_6, 16);
        } else { used = -1; break; }
        r->lport = ntohs((uint16_t)ip->insi_lport);
        r->rport = ntohs((uint16_t)ip->insi_fport);
        if (tx) {
            struct in6_addr addr;
            memcpy(&addr, r->remote, sizeof(addr));
            if ((r->family == 4 && r->remote[0] == 127) ||
                (r->family == 6 && (IN6_IS_ADDR_LOOPBACK(&addr) ||
                 (IN6_IS_ADDR_V4MAPPED(&addr) && r->remote[12] == 127)))) continue;
            struct tcp_connection_info counters = {0};
            socklen_t len = sizeof(counters);
            if (getsockopt(files[i].proc_fd, IPPROTO_TCP, TCP_CONNECTION_INFO, &counters, &len) ||
                len < offsetof(struct tcp_connection_info, tcpi_txbytes) + sizeof(uint64_t)) continue;
            struct socket_fdinfo check;
            if (proc_pidfdinfo(pid, files[i].proc_fd, PROC_PIDFDSOCKETINFO, &check, sizeof(check)) != sizeof(check)
                || check.psi.soi_so != info.psi.soi_so) continue;
            tx[used] = (struct Tx){info.psi.soi_so, counters.tcpi_txbytes};
        }
        ++used;
    }
    free(files);
    return used;
}

int nido_tcp_routes(struct NidoRoute *rows, int capacity) { return census(rows, NULL, capacity); }
int nido_tx(struct Tx *tx, int capacity) { return census(NULL, tx, capacity); }
