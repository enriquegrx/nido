// macOS can return an empty system-wide TCP table to a bundled app. Inspect
// our own descriptors only. No process names, ports or other users' traffic.
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct NidoRoute { uint8_t family, local[16], remote[16]; };

int nido_tcp_routes(struct NidoRoute *rows, int capacity) {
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
        if (proc_pidfdinfo(pid, files[i].proc_fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info)) != sizeof(info)) {
            // A concurrent close can invalidate a descriptor. Retry next sample.
            used = -1;
            break;
        }
        if (info.psi.soi_kind != SOCKINFO_TCP) continue;
        const struct tcp_sockinfo *tcp = &info.psi.soi_proto.pri_tcp;
        if (tcp->tcpsi_state != TSI_S_ESTABLISHED) continue;
        if (used == capacity) { used = -1; break; }
        const struct in_sockinfo *ip = &tcp->tcpsi_ini;
        struct NidoRoute *r = &rows[used++];
        if (ip->insi_vflag == INI_IPV4) {
            r->family = 4;
            memcpy(r->local, &ip->insi_laddr.ina_46.i46a_addr4, 4);
            memcpy(r->remote, &ip->insi_faddr.ina_46.i46a_addr4, 4);
        } else if (ip->insi_vflag == INI_IPV6) {
            r->family = 6;
            memcpy(r->local, &ip->insi_laddr.ina_6, 16);
            memcpy(r->remote, &ip->insi_faddr.ina_6, 16);
        } else { used = -1; break; }
    }
    free(files);
    return used;
}
