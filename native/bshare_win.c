#define _CRT_SECURE_NO_WARNINGS
#include "bshare_win.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <winhttp.h>
#include <winioctl.h>
#include <shlobj.h>
#include <shellapi.h>
#include <commdlg.h>
#include <tlhelp32.h>
#include <shlwapi.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#ifndef IO_REPARSE_TAG_MOUNT_POINT
#define IO_REPARSE_TAG_MOUNT_POINT 0xA0000003UL
#endif

#ifndef FSCTL_SET_REPARSE_POINT
#define FSCTL_SET_REPARSE_POINT CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 41, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#endif

// =============================================================================
// Internal UTF-8 / UTF-16 & JSON buffer helpers
// =============================================================================

static wchar_t *utf8_to_wide_alloc(const uint8_t *s, size_t len) {
    if (!s || len == 0) {
        wchar_t *empty = (wchar_t *)calloc(1, sizeof(wchar_t));
        return empty;
    }
    int needed = MultiByteToWideChar(CP_UTF8, 0, (const char *)s, (int)len, NULL, 0);
    if (needed <= 0) {
        wchar_t *empty = (wchar_t *)calloc(1, sizeof(wchar_t));
        return empty;
    }
    wchar_t *w = (wchar_t *)malloc(((size_t)needed + 1) * sizeof(wchar_t));
    if (!w) return NULL;
    MultiByteToWideChar(CP_UTF8, 0, (const char *)s, (int)len, w, needed);
    w[needed] = L'\0';
    return w;
}

static int32_t wide_to_utf8_buf(const wchar_t *w, uint8_t *out, size_t out_len) {
    if (!w || !out || out_len == 0) return -1;
    int needed = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (needed <= 0) return -1;
    size_t bytes = (size_t)(needed - 1);
    if (bytes > out_len) return -1;
    WideCharToMultiByte(CP_UTF8, 0, w, -1, (char *)out, (int)bytes, NULL, NULL);
    return (int32_t)bytes;
}

static wchar_t *make_long_path_alloc(const wchar_t *p) {
    if (!p || !p[0]) return NULL;
    if (wcsncmp(p, L"\\\\?\\", 4) == 0 || wcsncmp(p, L"\\\\.\\", 4) == 0) {
        size_t n = wcslen(p);
        wchar_t *copy = (wchar_t *)malloc((n + 1) * sizeof(wchar_t));
        if (copy) memcpy(copy, p, (n + 1) * sizeof(wchar_t));
        return copy;
    }
    if (p[0] == L'\\' && p[1] == L'\\') {
        size_t n = wcslen(p + 2);
        wchar_t *copy = (wchar_t *)malloc((n + 9) * sizeof(wchar_t));
        if (copy) {
            wcscpy(copy, L"\\\\?\\UNC\\");
            wcscpy(copy + 8, p + 2);
        }
        return copy;
    }
    if (iswalpha(p[0]) && p[1] == L':') {
        size_t n = wcslen(p);
        wchar_t *copy = (wchar_t *)malloc((n + 5) * sizeof(wchar_t));
        if (copy) {
            wcscpy(copy, L"\\\\?\\");
            wcscpy(copy + 4, p);
        }
        return copy;
    }
    size_t n = wcslen(p);
    wchar_t *copy = (wchar_t *)malloc((n + 1) * sizeof(wchar_t));
    if (copy) memcpy(copy, p, (n + 1) * sizeof(wchar_t));
    return copy;
}

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t pos;
    int overflow;
} JBuf;

static void jb_init(JBuf *j, uint8_t *buf, size_t cap) {
    j->buf = buf;
    j->cap = cap;
    j->pos = 0;
    j->overflow = 0;
}

static void jb_byte(JBuf *j, uint8_t b) {
    if (j->pos < j->cap) {
        j->buf[j->pos++] = b;
    } else {
        j->overflow = 1;
    }
}

static void jb_str(JBuf *j, const char *s) {
    while (*s) jb_byte(j, (uint8_t)(*s++));
}

static void jb_u64(JBuf *j, uint64_t v) {
    char tmp[32];
    snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
    jb_str(j, tmp);
}

static void jb_json_esc_utf8(JBuf *j, const char *s, size_t len) {
    static const char hex[] = "0123456789abcdef";
    jb_byte(j, '"');
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"') jb_str(j, "\\\"");
        else if (c == '\\') jb_str(j, "\\\\");
        else if (c == '\n') jb_str(j, "\\n");
        else if (c == '\r') jb_str(j, "\\r");
        else if (c == '\t') jb_str(j, "\\t");
        else if (c < 0x20) {
            jb_str(j, "\\u00");
            jb_byte(j, (uint8_t)hex[(c >> 4) & 0xF]);
            jb_byte(j, (uint8_t)hex[c & 0xF]);
        } else {
            jb_byte(j, c);
        }
    }
    jb_byte(j, '"');
}

static void jb_json_esc_wide(JBuf *j, const wchar_t *w) {
    if (!w || !w[0]) {
        jb_str(j, "\"\"");
        return;
    }
    int needed = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (needed <= 1) {
        jb_str(j, "\"\"");
        return;
    }
    char *tmp = (char *)malloc((size_t)needed);
    if (!tmp) {
        j->overflow = 1;
        return;
    }
    WideCharToMultiByte(CP_UTF8, 0, w, -1, tmp, needed, NULL, NULL);
    jb_json_esc_utf8(j, tmp, (size_t)(needed - 1));
    free(tmp);
}

static int ensure_parent_dirs_w(const wchar_t *path) {
    size_t n = wcslen(path);
    if (n == 0) return -1;
    wchar_t *tmp = (wchar_t *)malloc((n + 1) * sizeof(wchar_t));
    if (!tmp) return -1;
    wcscpy(tmp, path);
    for (size_t i = 0; i < n; ++i) {
        if ((tmp[i] == L'\\' || tmp[i] == L'/') && i > 2) {
            wchar_t saved = tmp[i];
            tmp[i] = L'\0';
            CreateDirectoryW(tmp, NULL);
            tmp[i] = saved;
        }
    }
    int ok = CreateDirectoryW(tmp, NULL) || GetLastError() == ERROR_ALREADY_EXISTS;
    free(tmp);
    return ok ? 0 : -1;
}

static volatile LONG g_wsa_ready = 0;

int32_t bsw_net_init(void) {
    if (InterlockedCompareExchange(&g_wsa_ready, 1, 0) == 0) {
        // Prevent blocking Windows critical-error dialogs when probing offline/virtual drives
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            InterlockedExchange(&g_wsa_ready, 0);
            return -1;
        }
    }
    return 0;
}

int32_t bsw_get_adapters_json(uint8_t *out, size_t out_len) {
    if (!out || out_len < 2) return -1;
    bsw_net_init();

    ULONG bufsz = 16384;
    uint8_t *buf = (uint8_t *)malloc(bufsz);
    if (!buf) return -1;
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    DWORD ret = GetAdaptersAddresses(AF_INET, flags, NULL, (PIP_ADAPTER_ADDRESSES)buf, &bufsz);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        free(buf);
        buf = (uint8_t *)malloc(bufsz);
        if (!buf) return -1;
        ret = GetAdaptersAddresses(AF_INET, flags, NULL, (PIP_ADAPTER_ADDRESSES)buf, &bufsz);
    }

    JBuf jb;
    jb_init(&jb, out, out_len);
    jb_byte(&jb, '[');
    int first = 1;

    if (ret == NO_ERROR) {
        for (PIP_ADAPTER_ADDRESSES cur = (PIP_ADAPTER_ADDRESSES)buf; cur != NULL; cur = cur->Next) {
            if (cur->OperStatus != IfOperStatusUp) continue;
            if (cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK || cur->IfType == IF_TYPE_TUNNEL) continue;
            for (PIP_ADAPTER_UNICAST_ADDRESS uni = cur->FirstUnicastAddress; uni != NULL; uni = uni->Next) {
                if (!uni->Address.lpSockaddr || uni->Address.lpSockaddr->sa_family != AF_INET) continue;
                struct sockaddr_in *sa = (struct sockaddr_in *)uni->Address.lpSockaddr;
                uint32_t ip_h = ntohl(sa->sin_addr.s_addr);
                if ((ip_h >> 24) == 127 || ip_h == 0) continue;
                if ((ip_h >> 16) == 0xA9FEU) continue; // skip 169.254.x.x link-local APIPA

                uint8_t prefix = uni->OnLinkPrefixLength;
                if (prefix > 32) prefix = 24;
                uint32_t mask_h = (prefix == 0) ? 0U : (0xFFFFFFFFU << (32U - prefix));
                uint32_t bcast_h = ip_h | (~mask_h);

                struct in_addr ip_a, bc_a, mk_a;
                ip_a.s_addr = htonl(ip_h);
                bc_a.s_addr = htonl(bcast_h);
                mk_a.s_addr = htonl(mask_h);
                char ip_s[INET_ADDRSTRLEN] = {0};
                char bc_s[INET_ADDRSTRLEN] = {0};
                char mk_s[INET_ADDRSTRLEN] = {0};
                inet_ntop(AF_INET, &ip_a, ip_s, sizeof(ip_s));
                inet_ntop(AF_INET, &bc_a, bc_s, sizeof(bc_s));
                inet_ntop(AF_INET, &mk_a, mk_s, sizeof(mk_s));

                if (!first) jb_byte(&jb, ',');
                first = 0;
                jb_str(&jb, "{\"name\":");
                jb_json_esc_wide(&jb, cur->FriendlyName);
                jb_str(&jb, ",\"ip\":");
                jb_json_esc_utf8(&jb, ip_s, strlen(ip_s));
                jb_str(&jb, ",\"broadcast\":");
                jb_json_esc_utf8(&jb, bc_s, strlen(bc_s));
                jb_str(&jb, ",\"mask\":");
                jb_json_esc_utf8(&jb, mk_s, strlen(mk_s));
                jb_byte(&jb, '}');
            }
        }
    }
    free(buf);
    jb_byte(&jb, ']');
    return jb.overflow ? -1 : (int32_t)jb.pos;
}

int32_t bsw_get_computer_name(uint8_t *out, size_t out_len) {
    wchar_t wname[MAX_COMPUTERNAME_LENGTH + 1] = {0};
    DWORD n = MAX_COMPUTERNAME_LENGTH + 1;
    if (!GetComputerNameW(wname, &n)) {
        const char *fb = "LanHare-PC";
        size_t fl = strlen(fb);
        if (fl > out_len) return -1;
        memcpy(out, fb, fl);
        return (int32_t)fl;
    }
    return wide_to_utf8_buf(wname, out, out_len);
}

int32_t bsw_get_self_path(uint8_t *out, size_t out_len) {
    wchar_t wpath[4096] = {0};
    DWORD n = GetModuleFileNameW(NULL, wpath, 4096);
    if (n == 0 || n >= 4096) return -1;
    return wide_to_utf8_buf(wpath, out, out_len);
}

int32_t bsw_get_user_data_dir(uint8_t *out, size_t out_len) {
    wchar_t base[MAX_PATH] = {0};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", base, MAX_PATH);
    if (n == 0 || n >= MAX_PATH - 16) return -1;
    wchar_t full[MAX_PATH] = {0};
    swprintf(full, MAX_PATH, L"%ls\\LanHare", base);
    return wide_to_utf8_buf(full, out, out_len);
}

// =============================================================================
// TCP / UDP Sockets
// =============================================================================

static void apply_socket_bufs(SOCKET s, int32_t nodelay, int32_t buf_bytes) {
    if (nodelay) {
        int nd = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&nd, sizeof(nd));
    }
    int ka = 1;
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (const char *)&ka, sizeof(ka));
    if (buf_bytes > 0) {
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&buf_bytes, sizeof(buf_bytes));
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&buf_bytes, sizeof(buf_bytes));
    }
}

uint64_t bsw_tcp_listen(uint16_t port, int32_t loopback_only) {
    bsw_net_init();
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 0;

    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = loopback_only ? htonl(INADDR_LOOPBACK) : INADDR_ANY;

    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR ||
        listen(s, SOMAXCONN) == SOCKET_ERROR) {
        closesocket(s);
        return 0;
    }
    return (uint64_t)s + 1ULL;
}

uint64_t bsw_tcp_accept(uint64_t listen_fd, uint8_t *peer_ip_out, size_t peer_ip_cap, uint32_t *peer_ip_len, size_t peer_ip_len_cap) {
    if (listen_fd == 0) return 0;
    SOCKET ls = (SOCKET)(listen_fd - 1ULL);

    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(ls, &rf);
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 250000;
    int sel = select(0, &rf, NULL, NULL, &tv);
    if (sel <= 0) return 0;

    struct sockaddr_in caddr;
    int clen = sizeof(caddr);
    SOCKET cs = accept(ls, (struct sockaddr *)&caddr, &clen);
    if (cs == INVALID_SOCKET) return 0;

    if (peer_ip_out && peer_ip_cap > 0 && peer_ip_len && peer_ip_len_cap > 0) {
        char ipbuf[INET_ADDRSTRLEN] = {0};
        if (inet_ntop(AF_INET, &caddr.sin_addr, ipbuf, sizeof(ipbuf))) {
            size_t il = strlen(ipbuf);
            if (il <= peer_ip_cap) {
                memcpy(peer_ip_out, ipbuf, il);
                *peer_ip_len = (uint32_t)il;
            } else {
                *peer_ip_len = 0;
            }
        } else {
            *peer_ip_len = 0;
        }
    }
    return (uint64_t)cs + 1ULL;
}

int32_t bsw_tcp_peer_ip(uint64_t fd, uint8_t *out, size_t out_len) {
    if (fd == 0 || !out || out_len == 0) return -1;
    struct sockaddr_in addr;
    int alen = sizeof(addr);
    if (getpeername((SOCKET)(fd - 1ULL), (struct sockaddr *)&addr, &alen) != 0) return -1;
    char ipbuf[INET_ADDRSTRLEN] = {0};
    if (!inet_ntop(AF_INET, &addr.sin_addr, ipbuf, sizeof(ipbuf))) return -1;
    size_t il = strlen(ipbuf);
    if (il > out_len) return -1;
    memcpy(out, ipbuf, il);
    return (int32_t)il;
}

uint64_t bsw_tcp_connect(const uint8_t *ip, size_t ip_len, uint16_t port, int32_t timeout_ms) {
    if (!ip || ip_len == 0 || ip_len >= 64) return 0;
    bsw_net_init();
    char ip_z[64];
    memcpy(ip_z, ip, ip_len);
    ip_z[ip_len] = '\0';
    if (strcmp(ip_z, "localhost") == 0) {
        strcpy(ip_z, "127.0.0.1");
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip_z, &addr.sin_addr) != 1) return 0;

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 0;

    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    int rc = connect(s, (struct sockaddr *)&addr, sizeof(addr));
    if (rc == SOCKET_ERROR) {
        if (WSAGetLastError() != WSAEWOULDBLOCK) {
            closesocket(s);
            return 0;
        }
        fd_set wf, ef;
        FD_ZERO(&wf);
        FD_ZERO(&ef);
        FD_SET(s, &wf);
        FD_SET(s, &ef);
        if (timeout_ms <= 0) timeout_ms = 2500;
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        int sel = select(0, NULL, &wf, &ef, &tv);
        int so_err = 0;
        int sl = sizeof(so_err);
        if (sel <= 0 || FD_ISSET(s, &ef) || !FD_ISSET(s, &wf) ||
            getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so_err, &sl) != 0 || so_err != 0) {
            closesocket(s);
            return 0;
        }
    }
    nb = 0;
    ioctlsocket(s, FIONBIO, &nb);
    return (uint64_t)s + 1ULL;
}

int32_t bsw_tcp_tune(uint64_t fd, int32_t nodelay, int32_t buf_bytes) {
    if (fd == 0) return -1;
    apply_socket_bufs((SOCKET)(fd - 1ULL), nodelay, buf_bytes);
    return 0;
}

int32_t bsw_tcp_send(uint64_t fd, const uint8_t *data, size_t len) {
    if (fd == 0) return -1;
    if (!data || len == 0) return 0;
    SOCKET s = (SOCKET)(fd - 1ULL);
    size_t sent_total = 0;
    while (sent_total < len) {
        size_t chunk = len - sent_total;
        if (chunk > 0x1000000U) chunk = 0x1000000U;
        int w = send(s, (const char *)(data + sent_total), (int)chunk, 0);
        if (w > 0) {
            sent_total += (size_t)w;
            continue;
        }
        if (w == 0) return -1;
        if (WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set wf;
            FD_ZERO(&wf);
            FD_SET(s, &wf);
            struct timeval tv = { 0, 200000 };
            if (select(0, NULL, &wf, NULL, &tv) < 0) return -1;
            continue;
        }
        return -1;
    }
    return (int32_t)sent_total;
}

int32_t bsw_tcp_recv(uint64_t fd, uint8_t *buf, size_t len, int32_t timeout_ms) {
    if (fd == 0 || !buf || len == 0) return -1;
    SOCKET s = (SOCKET)(fd - 1ULL);
    if (timeout_ms >= 0) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(s, &rf);
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        int sel = select(0, &rf, NULL, NULL, &tv);
        if (sel == 0) return -2; // timeout
        if (sel < 0) return -1;
    }
    if (len > 0x1000000U) len = 0x1000000U;
    int r = recv(s, (char *)buf, (int)len, 0);
    if (r > 0) return (int32_t)r;
    if (r == 0) return 0;
    if (WSAGetLastError() == WSAEWOULDBLOCK) return -2;
    return -1;
}

int32_t bsw_tcp_recv_exact(uint64_t fd, uint8_t *buf, size_t len, int32_t timeout_ms) {
    if (fd == 0 || !buf) return -1;
    if (len == 0) return 0;
    SOCKET s = (SOCKET)(fd - 1ULL);
    uint64_t deadline = (timeout_ms >= 0) ? (GetTickCount64() + (uint64_t)timeout_ms) : 0ULL;
    size_t pos = 0;
    while (pos < len) {
        if (timeout_ms >= 0) {
            uint64_t now = GetTickCount64();
            if (now >= deadline) return -2;
            uint64_t rem_ms = deadline - now;
            fd_set rf;
            FD_ZERO(&rf);
            FD_SET(s, &rf);
            struct timeval tv;
            tv.tv_sec = (long)(rem_ms / 1000ULL);
            tv.tv_usec = (long)((rem_ms % 1000ULL) * 1000ULL);
            int sel = select(0, &rf, NULL, NULL, &tv);
            if (sel == 0) return -2;
            if (sel < 0) return -1;
        }
        size_t want = len - pos;
        if (want > 0x1000000U) want = 0x1000000U;
        int r = recv(s, (char *)(buf + pos), (int)want, 0);
        if (r > 0) {
            pos += (size_t)r;
            continue;
        }
        if (r == 0) return 0;
        if (WSAGetLastError() == WSAEWOULDBLOCK) continue;
        return -1;
    }
    return (int32_t)pos;
}

// =============================================================================
// Fast Buffer Copy & Coalesced iSCSI PDU Transmit
// =============================================================================

static inline uint16_t bsw_rd_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}
static inline uint32_t bsw_rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline uint64_t bsw_rd_be64(const uint8_t *p) {
    return ((uint64_t)bsw_rd_be32(p) << 32) | (uint64_t)bsw_rd_be32(p + 4);
}
static inline void bsw_wr_be24(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 16) & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)(v & 0xFFU);
}
static inline void bsw_wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}
static inline void bsw_wr_be64(uint8_t *p, uint64_t v) {
    bsw_wr_be32(p, (uint32_t)(v >> 32));
    bsw_wr_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFULL));
}

void bsw_copy_bytes(uint8_t *dst, size_t dst_len, size_t dst_off, const uint8_t *src, size_t src_len, size_t src_off, size_t count) {
    if (!dst || !src || count == 0) return;
    if (dst_off > dst_len || src_off > src_len) return;
    if (count > dst_len - dst_off || count > src_len - src_off) return;
    memcpy(dst + dst_off, src + src_off, count);
}

int32_t bsw_send_iscsi_pdu(uint64_t fd, const uint8_t *bhs, size_t bhs_len, const uint8_t *data, size_t data_len) {
    if (fd == 0 || !bhs || bhs_len < 48) return 0;
    uint32_t dlen = (uint32_t)data_len;
    uint32_t pad = (4U - (dlen & 3U)) & 3U;
    size_t total = 48U + data_len + (size_t)pad;
    uint8_t stack_buf[512];
    uint8_t *pkt = (total <= sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc(total);
    if (!pkt) return -1;
    memcpy(pkt, bhs, 48U);
    pkt[4] = 0; // TotalAHSLength
    bsw_wr_be24(pkt + 5, dlen);
    if (data && data_len > 0) {
        memcpy(pkt + 48U, data, data_len);
    }
    if (pad > 0) {
        memset(pkt + 48U + data_len, 0, pad);
    }
    int32_t sent = bsw_tcp_send(fd, pkt, total);
    if (pkt != stack_buf) free(pkt);
    return (sent == (int32_t)total) ? 1 : 0;
}

#define BSW_TX_POOL_CAP 4
#define BSW_TX_POOL_MAX_BYTES 2359296U // ~2.25 MiB (fits 2 MiB Data-In + BHS framing)
typedef struct {
    uint8_t *ptr;
    size_t   cap;
} BswTxBufSlot;
static SRWLOCK      g_tx_pool_lock = SRWLOCK_INIT;
static BswTxBufSlot g_tx_pool[BSW_TX_POOL_CAP];
static int          g_tx_pool_cnt = 0;

static uint8_t *tx_pool_acquire(size_t need) {
    if (need > BSW_TX_POOL_MAX_BYTES) return (uint8_t *)malloc(need);
    AcquireSRWLockExclusive(&g_tx_pool_lock);
    for (int i = g_tx_pool_cnt - 1; i >= 0; --i) {
        if (g_tx_pool[i].cap >= need) {
            uint8_t *p = g_tx_pool[i].ptr;
            g_tx_pool[i] = g_tx_pool[--g_tx_pool_cnt];
            ReleaseSRWLockExclusive(&g_tx_pool_lock);
            return p;
        }
    }
    ReleaseSRWLockExclusive(&g_tx_pool_lock);
    return (uint8_t *)malloc(need);
}

static void tx_pool_release(uint8_t *ptr, size_t cap) {
    if (!ptr) return;
    if (cap > BSW_TX_POOL_MAX_BYTES) {
        free(ptr);
        return;
    }
    AcquireSRWLockExclusive(&g_tx_pool_lock);
    if (g_tx_pool_cnt < BSW_TX_POOL_CAP) {
        g_tx_pool[g_tx_pool_cnt].ptr = ptr;
        g_tx_pool[g_tx_pool_cnt].cap = cap;
        g_tx_pool_cnt++;
        ptr = NULL;
    }
    ReleaseSRWLockExclusive(&g_tx_pool_lock);
    if (ptr) free(ptr);
}

int32_t bsw_send_iscsi_data_in_and_good(
    uint64_t fd,
    uint32_t itt,
    uint32_t edtl,
    uint32_t stat_sn,
    uint32_t exp_cmd_sn,
    uint32_t max_cmd_sn,
    uint32_t max_seg,
    const uint8_t *data,
    size_t data_len
) {
    if (fd == 0) return 0;
    uint32_t send_len = (uint32_t)data_len;
    if (edtl > 0 && edtl < send_len) send_len = edtl;
    uint32_t seg = max_seg;
    if (seg < 512U) seg = 512U;
    if (seg > 262144U) seg = 262144U;

    size_t total = 48U; // trailing SCSI Response PDU
    if (send_len > 0 && data) {
        uint32_t off = 0;
        while (off < send_len) {
            uint32_t chunk = send_len - off;
            if (chunk > seg) chunk = seg;
            uint32_t pad = (4U - (chunk & 3U)) & 3U;
            total += 48U + (size_t)chunk + (size_t)pad;
            off += chunk;
        }
    } else {
        send_len = 0;
    }

    uint8_t stack_buf[4096];
    size_t buf_cap = total;
    uint8_t *buf = (total <= sizeof(stack_buf)) ? stack_buf : tx_pool_acquire(total);
    if (!buf) return -1;

    size_t pos = 0;
    uint32_t off = 0;
    uint32_t data_sn = 0;
    while (off < send_len) {
        uint32_t chunk = send_len - off;
        if (chunk > seg) chunk = seg;
        int is_last = (off + chunk == send_len);
        uint32_t pad = (4U - (chunk & 3U)) & 3U;

        uint8_t *hdr = buf + pos;
        memset(hdr, 0, 48U);
        hdr[0] = 0x25; // SCSI Data-In
        hdr[1] = is_last ? 0x80 : 0x00; // F=1 on last, S=0 (explicit SCSI Response coalesced after)
        bsw_wr_be24(hdr + 5, chunk);
        bsw_wr_be32(hdr + 16, itt);
        bsw_wr_be32(hdr + 20, 0xFFFFFFFFU); // TTT reserved
        bsw_wr_be32(hdr + 24, 0U);          // StatSN reserved when S=0
        bsw_wr_be32(hdr + 28, exp_cmd_sn);
        bsw_wr_be32(hdr + 32, max_cmd_sn);
        bsw_wr_be32(hdr + 36, data_sn++);
        bsw_wr_be32(hdr + 40, off);

        memcpy(buf + pos + 48U, data + off, chunk);
        if (pad > 0) memset(buf + pos + 48U + chunk, 0, pad);
        pos += 48U + (size_t)chunk + (size_t)pad;
        off += chunk;
    }

    // Coalesced trailing SCSI Response (GOOD)
    uint8_t *resp = buf + pos;
    memset(resp, 0, 48U);
    resp[0] = 0x21; // SCSI Response
    resp[1] = 0x80; // F=1
    if (send_len < edtl) {
        resp[1] |= 0x02; // Underflow
        bsw_wr_be32(resp + 44, edtl - send_len);
    }
    resp[3] = 0x00; // GOOD
    bsw_wr_be32(resp + 16, itt);
    bsw_wr_be32(resp + 24, stat_sn);
    bsw_wr_be32(resp + 28, exp_cmd_sn);
    bsw_wr_be32(resp + 32, max_cmd_sn);

    int32_t sent = bsw_tcp_send(fd, buf, total);
    if (buf != stack_buf) tx_pool_release(buf, buf_cap);
    return (sent == (int32_t)total) ? 1 : 0;
}

// =============================================================================
// Pipelined NBD Client (Dedicated RX thread + 2 Prefetchers + 256 MB LRU Cache)
// =============================================================================

#define BSW_NBD_CHUNK_SECTORS 64ULL   // 32 KiB (matches exFAT cluster size)
#define BSW_NBD_CHUNK_BYTES   32768U
#define BSW_NBD_CACHE_CAP     8192U   // 256 MiB RAM cache (8192 * 32 KiB)
#define BSW_NBD_HASH_BUCKETS  16384U
#define BSW_NBD_BATCH_MAX     16U     // 512 KiB coalesced foreground NBD reads (saturates Wi-Fi & GbE)
#define BSW_NBD_PF_BATCH_MAX  8U      // 256 KiB prefetch chunks (limits wasted lookahead on seeks)
#define BSW_NBD_MAX_INFLIGHT  64U
#define BSW_NBD_MAX_PF_Q      3U
#define BSW_NBD_MAX_RANGES    64U
#define BSW_NBD_SOCK_BUF      2097152 // 2 MiB socket buffers (saturates GbE without Wi-Fi bloat)
#define BSW_NBD_PF_WORKERS    2

typedef struct {
    int      in_use;
    uint64_t chunk_idx;
    uint32_t valid_len;
    uint8_t  from_pf;
    uint8_t  fg_used;
    uint8_t *data;
    int      lru_prev;
    int      lru_next;
    int      hash_next;
} BswNbdCacheSlot;

typedef struct {
    LONG     refcnt;
    uint64_t handle;
    uint8_t *buf;
    uint32_t byte_len;
    int      done;
    int      ok;
    int      hard_error;
} BswNbdPendingReq;

typedef struct {
    uint64_t start_chunk;
    uint32_t count;
    uint32_t gen;
} BswNbdPrefetchJob;

typedef struct {
    uint64_t start_chunk;
    uint32_t count;
    int      active;
} BswNbdRangeSlot;

typedef struct {
    char     host_ip[64];
    uint16_t port;
    HANDLE   stop_ev;
    volatile LONG stopping;

    SRWLOCK            conn_mtx;
    SRWLOCK            tx_mtx;
    SRWLOCK            inflight_mtx;
    CONDITION_VARIABLE inflight_cv;
    SOCKET             nbd_sock;
    uint64_t           sock_gen;
    uint64_t           rx_dead_gen;
    HANDLE             rx_thread;
    uint64_t           next_handle;
    uint64_t           last_rx_progress_ms;
    BswNbdPendingReq  *inflight[BSW_NBD_MAX_INFLIGHT];
    int                inflight_cnt;

    SRWLOCK            cache_mtx;
    CONDITION_VARIABLE cache_cv;
    CONDITION_VARIABLE pf_cv;
    BswNbdCacheSlot    slots[BSW_NBD_CACHE_CAP];
    int                buckets[BSW_NBD_HASH_BUCKETS];
    int                slot_used;
    int                lru_head;
    int                lru_tail;
    BswNbdRangeSlot    ranges[BSW_NBD_MAX_RANGES];

    uint64_t           last_read_end_lba;
    int                seq_streak;
    uint32_t           pf_gen;
    uint64_t           prefetch_watermark;
    BswNbdPrefetchJob  pf_q[BSW_NBD_MAX_PF_Q];
    int                pf_head;
    int                pf_tail;
    int                pf_cnt;
    HANDLE             pf_threads[BSW_NBD_PF_WORKERS];
    int                max_cache_chunks;

    uint64_t           disk_bytes;
    uint64_t           read_bytes_total;
    uint64_t           cache_hits;
    uint64_t           cache_misses;
    uint64_t           reconnects;
    uint64_t           fg_reqs;
    uint64_t           fg_small_reqs;
    uint64_t           fg_bytes_requested;
    uint64_t           fg_miss_bytes;
    uint64_t           pf_bytes_fetched;
    uint64_t           pf_hits;
    uint64_t           pf_wasted_evicts;
    uint64_t           fg_wait_ms_total;
    uint64_t           fg_wait_ms_max;
    uint64_t           pf_dropped_seek;
    uint64_t           last_fail_ms;
    int                healthy;
    int                disk_changed;
} BswNbdClient;

static inline uint32_t bsw_nbd_hash(uint64_t k) {
    k ^= k >> 33;
    k *= 0xff51afd7ed558ccdULL;
    k ^= k >> 33;
    return (uint32_t)(k & (BSW_NBD_HASH_BUCKETS - 1U));
}

static int nbd_is_stopping(BswNbdClient *c) {
    if (InterlockedCompareExchange(&c->stopping, 0, 0) != 0) return 1;
    if (c->stop_ev && WaitForSingleObject(c->stop_ev, 0) == WAIT_OBJECT_0) {
        InterlockedExchange(&c->stopping, 1);
        return 1;
    }
    return 0;
}

static BswNbdPendingReq *nbd_req_create(uint64_t handle, uint32_t byte_len) {
    BswNbdPendingReq *r = (BswNbdPendingReq *)calloc(1, sizeof(BswNbdPendingReq));
    if (!r) return NULL;
    if (byte_len > 0) {
        r->buf = (uint8_t *)malloc(byte_len);
        if (!r->buf) {
            free(r);
            return NULL;
        }
    }
    r->refcnt = 2; // 1 caller, 1 inflight/rx_thread
    r->handle = handle;
    r->byte_len = byte_len;
    return r;
}

static void nbd_req_release(BswNbdPendingReq *r) {
    if (!r) return;
    if (InterlockedDecrement(&r->refcnt) == 0) {
        free(r->buf);
        free(r);
    }
}

static int nbd_send_all_nb(BswNbdClient *c, SOCKET s, const uint8_t *data, size_t len, uint32_t timeout_ms) {
    size_t sent = 0;
    uint64_t deadline = GetTickCount64() + (uint64_t)timeout_ms;
    while (sent < len) {
        if (nbd_is_stopping(c)) return 0;
        size_t chunk = len - sent;
        if (chunk > 0x1000000U) chunk = 0x1000000U;
        int w = send(s, (const char *)(data + sent), (int)chunk, 0);
        if (w > 0) {
            sent += (size_t)w;
            continue;
        }
        if (w == 0) return 0;
        if (WSAGetLastError() != WSAEWOULDBLOCK) return 0;
        if (GetTickCount64() >= deadline) return 0;
        fd_set wf;
        FD_ZERO(&wf);
        FD_SET(s, &wf);
        struct timeval tv = { 0, 100000 };
        if (select(0, NULL, &wf, NULL, &tv) < 0) return 0;
    }
    return 1;
}

static int nbd_rx_exact(BswNbdClient *c, SOCKET s, uint8_t *buf, size_t len, uint32_t stall_ms) {
    size_t got = 0;
    uint64_t last_prog = GetTickCount64();
    while (got < len) {
        if (nbd_is_stopping(c)) return 0;
        size_t want = len - got;
        if (want > 0x1000000U) want = 0x1000000U;
        int r = recv(s, (char *)(buf + got), (int)want, 0);
        if (r > 0) {
            got += (size_t)r;
            last_prog = GetTickCount64();
            continue;
        }
        if (r == 0) return 0;
        if (WSAGetLastError() != WSAEWOULDBLOCK) return 0;
        if (GetTickCount64() - last_prog >= (uint64_t)stall_ms) return 0;
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(s, &rf);
        struct timeval tv = { 0, 100000 };
        if (select(0, &rf, NULL, NULL, &tv) < 0) return 0;
    }
    return 1;
}

static void nbd_lru_remove_locked(BswNbdClient *c, int idx) {
    BswNbdCacheSlot *s = &c->slots[idx];
    if (s->lru_prev != -1) c->slots[s->lru_prev].lru_next = s->lru_next;
    else c->lru_head = s->lru_next;
    if (s->lru_next != -1) c->slots[s->lru_next].lru_prev = s->lru_prev;
    else c->lru_tail = s->lru_prev;
    s->lru_prev = -1;
    s->lru_next = -1;
}

static void nbd_lru_push_front_locked(BswNbdClient *c, int idx) {
    BswNbdCacheSlot *s = &c->slots[idx];
    s->lru_prev = -1;
    s->lru_next = c->lru_head;
    if (c->lru_head != -1) c->slots[c->lru_head].lru_prev = idx;
    else c->lru_tail = idx;
    c->lru_head = idx;
}

static int nbd_cache_find_locked(BswNbdClient *c, uint64_t chunk_idx) {
    uint32_t h = bsw_nbd_hash(chunk_idx);
    int idx = c->buckets[h];
    while (idx != -1) {
        if (c->slots[idx].in_use && c->slots[idx].chunk_idx == chunk_idx) return idx;
        idx = c->slots[idx].hash_next;
    }
    return -1;
}

static void nbd_cache_put_locked(BswNbdClient *c, uint64_t chunk_idx, const uint8_t *src, uint32_t len, int is_pf) {
    if (len > BSW_NBD_CHUNK_BYTES) len = BSW_NBD_CHUNK_BYTES;
    int idx = nbd_cache_find_locked(c, chunk_idx);
    if (idx != -1) {
        if (c->slots[idx].data && len > 0) memcpy(c->slots[idx].data, src, len);
        c->slots[idx].valid_len = len;
        nbd_lru_remove_locked(c, idx);
        nbd_lru_push_front_locked(c, idx);
        return;
    }
    if (c->slot_used < c->max_cache_chunks) {
        idx = c->slot_used++;
        if (!c->slots[idx].data) {
            c->slots[idx].data = (uint8_t *)malloc(BSW_NBD_CHUNK_BYTES);
            if (!c->slots[idx].data) {
                c->slot_used--;
                return;
            }
        }
    } else {
        idx = c->lru_tail;
        if (idx < 0) return;
        if (c->slots[idx].in_use && c->slots[idx].from_pf && !c->slots[idx].fg_used) {
            c->pf_wasted_evicts++;
        }
        nbd_lru_remove_locked(c, idx);
        uint32_t old_h = bsw_nbd_hash(c->slots[idx].chunk_idx);
        int *pp = &c->buckets[old_h];
        while (*pp != -1) {
            if (*pp == idx) {
                *pp = c->slots[idx].hash_next;
                break;
            }
            pp = &c->slots[*pp].hash_next;
        }
    }
    BswNbdCacheSlot *s = &c->slots[idx];
    s->in_use = 1;
    s->chunk_idx = chunk_idx;
    s->valid_len = len;
    s->from_pf = (uint8_t)(is_pf ? 1 : 0);
    s->fg_used = 0;
    if (len > 0) memcpy(s->data, src, len);
    uint32_t h = bsw_nbd_hash(chunk_idx);
    s->hash_next = c->buckets[h];
    c->buckets[h] = idx;
    nbd_lru_push_front_locked(c, idx);
}

static void nbd_cache_clear_locked(BswNbdClient *c) {
    for (uint32_t i = 0; i < BSW_NBD_HASH_BUCKETS; ++i) c->buckets[i] = -1;
    for (int i = 0; i < c->slot_used; ++i) {
        c->slots[i].in_use = 0;
        c->slots[i].valid_len = 0;
        c->slots[i].from_pf = 0;
        c->slots[i].fg_used = 0;
        c->slots[i].lru_prev = -1;
        c->slots[i].lru_next = -1;
        c->slots[i].hash_next = -1;
    }
    c->slot_used = 0;
    c->lru_head = -1;
    c->lru_tail = -1;
    c->prefetch_watermark = 0;
    c->seq_streak = 0;
    c->last_read_end_lba = 0;
    c->pf_head = 0;
    c->pf_tail = 0;
    c->pf_cnt = 0;
    c->pf_gen++;
}

static int nbd_is_chunk_inflight_locked(BswNbdClient *c, uint64_t chunk_idx) {
    for (uint32_t i = 0; i < BSW_NBD_MAX_RANGES; ++i) {
        if (c->ranges[i].active &&
            chunk_idx >= c->ranges[i].start_chunk &&
            chunk_idx < c->ranges[i].start_chunk + c->ranges[i].count) {
            return 1;
        }
    }
    return 0;
}

static int nbd_claim_range_locked(BswNbdClient *c, uint64_t start_chunk, uint32_t count) {
    for (uint32_t i = 0; i < BSW_NBD_MAX_RANGES; ++i) {
        if (!c->ranges[i].active) {
            c->ranges[i].start_chunk = start_chunk;
            c->ranges[i].count = count;
            c->ranges[i].active = 1;
            return (int)i;
        }
    }
    return -1;
}

static void nbd_release_range(BswNbdClient *c, int slot) {
    if (slot < 0 || slot >= (int)BSW_NBD_MAX_RANGES) return;
    AcquireSRWLockExclusive(&c->cache_mtx);
    c->ranges[slot].active = 0;
    WakeAllConditionVariable(&c->cache_cv);
    ReleaseSRWLockExclusive(&c->cache_mtx);
}

static void nbd_enqueue_prefetch_locked(BswNbdClient *c, uint64_t next_chunk, int streak) {
    if (streak < 2) return; // Require confirmed sequential progression before prefetching
    if (c->disk_bytes < 512ULL) return;
    if (c->last_fail_ms != 0 && GetTickCount64() - c->last_fail_ms < 1500ULL) return;
    uint64_t total_chunks = ((c->disk_bytes / 512ULL) + BSW_NBD_CHUNK_SECTORS - 1ULL) / BSW_NBD_CHUNK_SECTORS;
    if (next_chunk >= total_chunks) return;

    uint64_t ahead = (streak == 2) ? 4ULL : (streak == 3) ? 8ULL : (streak <= 5) ? 12ULL : 16ULL; // 128 KiB -> 512 KiB (32 KiB chunks)
    uint64_t target_end = next_chunk + ahead;
    if (target_end > total_chunks) target_end = total_chunks;

    uint64_t cursor = (c->prefetch_watermark > next_chunk && c->prefetch_watermark < target_end)
        ? c->prefetch_watermark
        : next_chunk;

    while (cursor < target_end && c->pf_cnt < (int)BSW_NBD_MAX_PF_Q) {
        while (cursor < target_end &&
               (nbd_cache_find_locked(c, cursor) != -1 || nbd_is_chunk_inflight_locked(c, cursor))) {
            ++cursor;
        }
        if (cursor >= target_end) break;
        uint64_t job_start = cursor;
        uint32_t job_cnt = 0;
        while (cursor < target_end && job_cnt < BSW_NBD_PF_BATCH_MAX &&
               nbd_cache_find_locked(c, cursor) == -1 && !nbd_is_chunk_inflight_locked(c, cursor)) {
            ++cursor;
            ++job_cnt;
        }
        if (job_cnt > 0) {
            c->pf_q[c->pf_tail].start_chunk = job_start;
            c->pf_q[c->pf_tail].count = job_cnt;
            c->pf_q[c->pf_tail].gen = c->pf_gen;
            c->pf_tail = (c->pf_tail + 1) % (int)BSW_NBD_MAX_PF_Q;
            c->pf_cnt++;
            if (cursor > c->prefetch_watermark) c->prefetch_watermark = cursor;
        }
    }
    if (c->pf_cnt > 0) {
        WakeAllConditionVariable(&c->pf_cv);
    }
}

typedef struct {
    BswNbdClient *c;
    SOCKET        s;
    uint64_t      gen;
} BswRxArgs;

static DWORD WINAPI nbd_rx_thread_proc(LPVOID param) {
    BswRxArgs *args = (BswRxArgs *)param;
    BswNbdClient *c = args->c;
    SOCKET s = args->s;
    uint64_t my_gen = args->gen;
    free(args);

    uint8_t rpl[16];
    int failed_mid_inflight = 0;
    while (!nbd_is_stopping(c)) {
        // Poll gently when idle so healthy idle links stay open without killing them
        AcquireSRWLockExclusive(&c->inflight_mtx);
        int pending = c->inflight_cnt;
        uint64_t last_prog = c->last_rx_progress_ms;
        ReleaseSRWLockExclusive(&c->inflight_mtx);

        if (pending == 0) {
            fd_set rf;
            FD_ZERO(&rf);
            FD_SET(s, &rf);
            struct timeval tv = { 0, 200000 };
            int sel = select(0, &rf, NULL, NULL, &tv);
            if (sel == 0) continue;
            if (sel < 0) break;
        } else if (last_prog != 0 && GetTickCount64() - last_prog >= 8000ULL) {
            failed_mid_inflight = 1;
            break;
        }

        if (!nbd_rx_exact(c, s, rpl, 16U, 8000U)) {
            if (pending > 0) failed_mid_inflight = 1;
            break;
        }
        if (bsw_rd_be32(rpl) != 0x67446698U) {
            failed_mid_inflight = 1;
            break;
        }
        uint32_t err = bsw_rd_be32(rpl + 4);
        uint64_t handle = bsw_rd_be64(rpl + 8); // handles are sent/echoed big-endian

        BswNbdPendingReq *req = NULL;
        AcquireSRWLockExclusive(&c->inflight_mtx);
        c->last_rx_progress_ms = GetTickCount64();
        for (uint32_t i = 0; i < BSW_NBD_MAX_INFLIGHT; ++i) {
            if (c->inflight[i] && c->inflight[i]->handle == handle) {
                req = c->inflight[i];
                c->inflight[i] = NULL;
                c->inflight_cnt--;
                break;
            }
        }
        ReleaseSRWLockExclusive(&c->inflight_mtx);
        if (!req) {
            failed_mid_inflight = 1;
            break;
        }

        if (err != 0) {
            AcquireSRWLockExclusive(&c->inflight_mtx);
            req->ok = 0;
            req->hard_error = 1;
            req->done = 1;
            WakeAllConditionVariable(&c->inflight_cv);
            ReleaseSRWLockExclusive(&c->inflight_mtx);
            nbd_req_release(req);
            continue;
        }

        if (req->byte_len > 0 && !nbd_rx_exact(c, s, req->buf, req->byte_len, 8000U)) {
            AcquireSRWLockExclusive(&c->inflight_mtx);
            req->ok = 0;
            req->done = 1;
            WakeAllConditionVariable(&c->inflight_cv);
            ReleaseSRWLockExclusive(&c->inflight_mtx);
            nbd_req_release(req);
            failed_mid_inflight = 1;
            break;
        }

        AcquireSRWLockExclusive(&c->inflight_mtx);
        c->last_rx_progress_ms = GetTickCount64();
        req->ok = 1;
        req->done = 1;
        WakeAllConditionVariable(&c->inflight_cv);
        ReleaseSRWLockExclusive(&c->inflight_mtx);
        nbd_req_release(req);
    }

    AcquireSRWLockExclusive(&c->tx_mtx);
    c->rx_dead_gen = my_gen;
    if (c->nbd_sock == s) {
        shutdown(s, SD_BOTH);
    }
    ReleaseSRWLockExclusive(&c->tx_mtx);

    AcquireSRWLockExclusive(&c->inflight_mtx);
    for (uint32_t i = 0; i < BSW_NBD_MAX_INFLIGHT; ++i) {
        BswNbdPendingReq *r = c->inflight[i];
        if (r) {
            c->inflight[i] = NULL;
            r->ok = 0;
            r->done = 1;
            nbd_req_release(r);
        }
    }
    c->inflight_cnt = 0;
    WakeAllConditionVariable(&c->inflight_cv);
    ReleaseSRWLockExclusive(&c->inflight_mtx);

    if (failed_mid_inflight) {
        AcquireSRWLockExclusive(&c->cache_mtx);
        c->healthy = 0;
        c->last_fail_ms = GetTickCount64();
        WakeAllConditionVariable(&c->cache_cv);
        ReleaseSRWLockExclusive(&c->cache_mtx);
    }
    return 0;
}

static void nbd_teardown_conn_locked(BswNbdClient *c) {
    HANDLE rt = NULL;
    AcquireSRWLockExclusive(&c->tx_mtx);
    if (c->nbd_sock != INVALID_SOCKET) {
        c->rx_dead_gen = c->sock_gen;
        shutdown(c->nbd_sock, SD_BOTH);
    }
    rt = c->rx_thread;
    c->rx_thread = NULL;
    ReleaseSRWLockExclusive(&c->tx_mtx);

    if (rt) {
        WaitForSingleObject(rt, INFINITE);
        CloseHandle(rt);
    }

    AcquireSRWLockExclusive(&c->tx_mtx);
    if (c->nbd_sock != INVALID_SOCKET) {
        closesocket(c->nbd_sock);
        c->nbd_sock = INVALID_SOCKET;
    }
    ReleaseSRWLockExclusive(&c->tx_mtx);
}

static int nbd_connect_locked(BswNbdClient *c) {
    AcquireSRWLockExclusive(&c->tx_mtx);
    int alive = (c->nbd_sock != INVALID_SOCKET && c->rx_dead_gen != c->sock_gen);
    ReleaseSRWLockExclusive(&c->tx_mtx);
    if (alive && c->disk_bytes >= 512ULL) return 1;

    nbd_teardown_conn_locked(c);
    if (nbd_is_stopping(c)) return 0;

    AcquireSRWLockExclusive(&c->cache_mtx);
    uint64_t lfail = c->last_fail_ms;
    ReleaseSRWLockExclusive(&c->cache_mtx);
    if (lfail != 0 && GetTickCount64() - lfail < 1500ULL) {
        return 0;
    }

    uint64_t fd = bsw_tcp_connect((const uint8_t *)c->host_ip, strlen(c->host_ip), c->port, 1500);
    if (fd == 0) {
        AcquireSRWLockExclusive(&c->cache_mtx);
        c->healthy = 0;
        c->last_fail_ms = GetTickCount64();
        ReleaseSRWLockExclusive(&c->cache_mtx);
        return 0;
    }
    SOCKET s = (SOCKET)(fd - 1ULL);
    apply_socket_bufs(s, 1, BSW_NBD_SOCK_BUF);

    uint8_t greet[18];
    if (bsw_tcp_recv_exact(fd, greet, 18U, 3000) != 18 ||
        greet[0] != 'N' || greet[1] != 'B' || greet[2] != 'D' ||
        bsw_rd_be64(greet + 8) != 0x49484156454F5054ULL) {
        closesocket(s);
        AcquireSRWLockExclusive(&c->cache_mtx);
        c->healthy = 0;
        c->last_fail_ms = GetTickCount64();
        ReleaseSRWLockExclusive(&c->cache_mtx);
        return 0;
    }

    uint16_t gflags = bsw_rd_be16(greet + 16);
    uint8_t cfb[4];
    bsw_wr_be32(cfb, 1U | ((gflags & 2U) ? 2U : 0U));
    if (bsw_tcp_send(fd, cfb, 4U) != 4) {
        closesocket(s);
        AcquireSRWLockExclusive(&c->cache_mtx);
        c->healthy = 0;
        c->last_fail_ms = GetTickCount64();
        ReleaseSRWLockExclusive(&c->cache_mtx);
        return 0;
    }

    static const char exp_name[] = "lanhare";
    const uint32_t elen = 7U;
    uint8_t oreq[29];
    bsw_wr_be64(oreq, 0x49484156454F5054ULL);
    bsw_wr_be32(oreq + 8, 7U); // NBD_OPT_GO
    bsw_wr_be32(oreq + 12, 4U + elen + 2U);
    bsw_wr_be32(oreq + 16, elen);
    memcpy(oreq + 20, exp_name, elen);
    oreq[27] = 0;
    oreq[28] = 0;
    if (bsw_tcp_send(fd, oreq, sizeof(oreq)) != (int32_t)sizeof(oreq)) {
        closesocket(s);
        AcquireSRWLockExclusive(&c->cache_mtx);
        c->healthy = 0;
        c->last_fail_ms = GetTickCount64();
        ReleaseSRWLockExclusive(&c->cache_mtx);
        return 0;
    }

    uint64_t exported_sz = 0;
    int done = 0;
    uint8_t orpl[20];
    while (!done) {
        if (bsw_tcp_recv_exact(fd, orpl, 20U, 3000) != 20) {
            closesocket(s);
            AcquireSRWLockExclusive(&c->cache_mtx);
            c->healthy = 0;
            c->last_fail_ms = GetTickCount64();
            ReleaseSRWLockExclusive(&c->cache_mtx);
            return 0;
        }
        uint64_t rmag = bsw_rd_be64(orpl);
        uint32_t rtype = bsw_rd_be32(orpl + 12);
        uint32_t dsz = bsw_rd_be32(orpl + 16);
        if (rmag != 0x3e889045565a9ULL || dsz > 65536U) {
            closesocket(s);
            AcquireSRWLockExclusive(&c->cache_mtx);
            c->healthy = 0;
            c->last_fail_ms = GetTickCount64();
            ReleaseSRWLockExclusive(&c->cache_mtx);
            return 0;
        }
        uint8_t *rdata = (dsz > 0) ? (uint8_t *)malloc(dsz) : NULL;
        if (dsz > 0 && (!rdata || bsw_tcp_recv_exact(fd, rdata, dsz, 3000) != (int32_t)dsz)) {
            free(rdata);
            closesocket(s);
            AcquireSRWLockExclusive(&c->cache_mtx);
            c->healthy = 0;
            c->last_fail_ms = GetTickCount64();
            ReleaseSRWLockExclusive(&c->cache_mtx);
            return 0;
        }
        if (rtype == 3U && dsz >= 12U && rdata && bsw_rd_be16(rdata) == 0U) {
            exported_sz = bsw_rd_be64(rdata + 2);
        } else if (rtype == 1U) {
            done = 1;
        } else if (rtype & 0x80000000U) {
            free(rdata);
            closesocket(s);
            AcquireSRWLockExclusive(&c->cache_mtx);
            c->healthy = 0;
            c->last_fail_ms = GetTickCount64();
            ReleaseSRWLockExclusive(&c->cache_mtx);
            return 0;
        }
        free(rdata);
    }

    if (exported_sz < 512ULL) {
        closesocket(s);
        AcquireSRWLockExclusive(&c->cache_mtx);
        c->healthy = 0;
        c->last_fail_ms = GetTickCount64();
        ReleaseSRWLockExclusive(&c->cache_mtx);
        return 0;
    }

    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);

    BswRxArgs *args = (BswRxArgs *)malloc(sizeof(BswRxArgs));
    if (!args) {
        closesocket(s);
        return 0;
    }

    AcquireSRWLockExclusive(&c->cache_mtx);
    if (c->disk_bytes != 0 && c->disk_bytes != exported_sz) {
        nbd_cache_clear_locked(c);
        c->disk_changed = 1;
    }
    c->disk_bytes = exported_sz;
    c->healthy = 1;
    c->last_fail_ms = 0;
    c->reconnects++;
    ReleaseSRWLockExclusive(&c->cache_mtx);

    AcquireSRWLockExclusive(&c->tx_mtx);
    c->nbd_sock = s;
    c->sock_gen++;
    args->c = c;
    args->s = s;
    args->gen = c->sock_gen;
    HANDLE rt = CreateThread(NULL, 0, nbd_rx_thread_proc, args, 0, NULL);
    c->rx_thread = rt;
    ReleaseSRWLockExclusive(&c->tx_mtx);

    if (!rt) {
        free(args);
        AcquireSRWLockExclusive(&c->tx_mtx);
        closesocket(s);
        c->nbd_sock = INVALID_SOCKET;
        c->rx_dead_gen = c->sock_gen;
        ReleaseSRWLockExclusive(&c->tx_mtx);
        return 0;
    }
    return 1;
}

static int nbd_ensure_connected(BswNbdClient *c) {
    AcquireSRWLockExclusive(&c->tx_mtx);
    int alive = (c->nbd_sock != INVALID_SOCKET && c->rx_dead_gen != c->sock_gen);
    ReleaseSRWLockExclusive(&c->tx_mtx);
    if (alive && c->disk_bytes >= 512ULL) return 1;

    AcquireSRWLockExclusive(&c->conn_mtx);
    int ok = nbd_connect_locked(c);
    ReleaseSRWLockExclusive(&c->conn_mtx);
    return ok;
}

static BswNbdPendingReq *nbd_submit_read(BswNbdClient *c, uint64_t byte_off, uint32_t byte_len) {
    if (!nbd_ensure_connected(c)) return NULL;

    uint64_t handle = 0;
    BswNbdPendingReq *req = NULL;
    AcquireSRWLockExclusive(&c->tx_mtx);
    if (c->nbd_sock == INVALID_SOCKET || c->rx_dead_gen == c->sock_gen) {
        ReleaseSRWLockExclusive(&c->tx_mtx);
        return NULL;
    }
    handle = c->next_handle++;
    if (handle == 0) handle = c->next_handle++;
    req = nbd_req_create(handle, byte_len);
    if (!req) {
        ReleaseSRWLockExclusive(&c->tx_mtx);
        return NULL;
    }

    int slot = -1;
    AcquireSRWLockExclusive(&c->inflight_mtx);
    for (uint32_t i = 0; i < BSW_NBD_MAX_INFLIGHT; ++i) {
        if (!c->inflight[i]) {
            c->inflight[i] = req;
            c->inflight_cnt++;
            if (c->inflight_cnt == 1) c->last_rx_progress_ms = GetTickCount64();
            slot = (int)i;
            break;
        }
    }
    ReleaseSRWLockExclusive(&c->inflight_mtx);

    if (slot < 0) {
        ReleaseSRWLockExclusive(&c->tx_mtx);
        nbd_req_release(req);
        nbd_req_release(req);
        return NULL;
    }

    uint8_t hdr[28];
    bsw_wr_be32(hdr, 0x25609513U); // NBD_REQUEST_MAGIC
    bsw_wr_be32(hdr + 4, 0U);      // NBD_CMD_READ
    bsw_wr_be64(hdr + 8, handle);
    bsw_wr_be64(hdr + 16, byte_off);
    bsw_wr_be32(hdr + 24, byte_len);

    if (!nbd_send_all_nb(c, c->nbd_sock, hdr, 28U, 2000U)) {
        AcquireSRWLockExclusive(&c->inflight_mtx);
        if (c->inflight[slot] == req) {
            c->inflight[slot] = NULL;
            c->inflight_cnt--;
            nbd_req_release(req);
        }
        ReleaseSRWLockExclusive(&c->inflight_mtx);
        c->rx_dead_gen = c->sock_gen;
        shutdown(c->nbd_sock, SD_BOTH);
        ReleaseSRWLockExclusive(&c->tx_mtx);
        nbd_req_release(req);
        return NULL;
    }
    ReleaseSRWLockExclusive(&c->tx_mtx);
    return req;
}

static int nbd_wait_req(BswNbdClient *c, BswNbdPendingReq *req, uint32_t timeout_ms) {
    uint64_t deadline = GetTickCount64() + (uint64_t)timeout_ms;
    AcquireSRWLockExclusive(&c->inflight_mtx);
    while (!req->done && !nbd_is_stopping(c)) {
        uint64_t now = GetTickCount64();
        if (now >= deadline) {
            ReleaseSRWLockExclusive(&c->inflight_mtx);
            AcquireSRWLockExclusive(&c->tx_mtx);
            if (c->nbd_sock != INVALID_SOCKET) {
                c->rx_dead_gen = c->sock_gen;
                shutdown(c->nbd_sock, SD_BOTH);
            }
            ReleaseSRWLockExclusive(&c->tx_mtx);
            AcquireSRWLockExclusive(&c->inflight_mtx);
            break;
        }
        SleepConditionVariableSRW(&c->inflight_cv, &c->inflight_mtx, 150U, 0);
    }
    int ok = (req->done && req->ok);
    ReleaseSRWLockExclusive(&c->inflight_mtx);
    return ok;
}

static void nbd_store_batch_result(BswNbdClient *c, uint64_t start_c, uint32_t cnt, uint32_t req_len, const uint8_t *buf, int ok, int is_pf) {
    AcquireSRWLockExclusive(&c->cache_mtx);
    if (ok && buf) {
        for (uint32_t i = 0; i < cnt; ++i) {
            uint32_t off = i * BSW_NBD_CHUNK_BYTES;
            if (off >= req_len) break;
            uint32_t slen = req_len - off;
            if (slen > BSW_NBD_CHUNK_BYTES) slen = BSW_NBD_CHUNK_BYTES;
            nbd_cache_put_locked(c, start_c + i, buf + off, slen, is_pf);
        }
        c->read_bytes_total += (uint64_t)req_len;
        if (is_pf) {
            c->pf_bytes_fetched += (uint64_t)req_len;
        } else {
            c->fg_miss_bytes += (uint64_t)req_len;
        }
        c->cache_misses += (uint64_t)cnt;
        c->healthy = 1;
        c->last_fail_ms = 0;
    } else {
        c->healthy = 0;
        c->last_fail_ms = GetTickCount64();
    }
    WakeAllConditionVariable(&c->cache_cv);
    ReleaseSRWLockExclusive(&c->cache_mtx);
}

static DWORD WINAPI nbd_prefetch_thread_proc(LPVOID param) {
    BswNbdClient *c = (BswNbdClient *)param;
    while (!nbd_is_stopping(c)) {
        BswNbdPrefetchJob job;
        AcquireSRWLockExclusive(&c->cache_mtx);
        while (!nbd_is_stopping(c) && c->pf_cnt == 0) {
            SleepConditionVariableSRW(&c->pf_cv, &c->cache_mtx, 200U, 0);
        }
        if (nbd_is_stopping(c)) {
            ReleaseSRWLockExclusive(&c->cache_mtx);
            break;
        }
        job = c->pf_q[c->pf_head];
        c->pf_head = (c->pf_head + 1) % (int)BSW_NBD_MAX_PF_Q;
        c->pf_cnt--;
        ReleaseSRWLockExclusive(&c->cache_mtx);

        uint64_t cur = job.start_chunk;
        uint64_t end = job.start_chunk + job.count;
        while (cur < end && !nbd_is_stopping(c)) {
            uint64_t run_start = 0;
            uint32_t run_cnt = 0;
            int rslot = -1;
            uint64_t disk_bytes = 0;
            AcquireSRWLockExclusive(&c->cache_mtx);
            if (job.gen != c->pf_gen) {
                // True random seek invalidated this speculative prefetch — drop immediately
                c->pf_dropped_seek++;
                ReleaseSRWLockExclusive(&c->cache_mtx);
                break;
            }
            if (c->last_fail_ms != 0 && GetTickCount64() - c->last_fail_ms < 1500ULL) {
                ReleaseSRWLockExclusive(&c->cache_mtx);
                break;
            }
            disk_bytes = c->disk_bytes;
            while (cur < end && (nbd_cache_find_locked(c, cur) != -1 || nbd_is_chunk_inflight_locked(c, cur))) {
                ++cur;
            }
            if (cur < end) {
                run_start = cur;
                while (cur < end && run_cnt < BSW_NBD_PF_BATCH_MAX &&
                       nbd_cache_find_locked(c, cur) == -1 && !nbd_is_chunk_inflight_locked(c, cur)) {
                    ++cur;
                    ++run_cnt;
                }
                if (run_cnt > 0) {
                    rslot = nbd_claim_range_locked(c, run_start, run_cnt);
                    if (rslot < 0) {
                        SleepConditionVariableSRW(&c->cache_cv, &c->cache_mtx, 20U, 0);
                    }
                }
            }
            ReleaseSRWLockExclusive(&c->cache_mtx);
            if (run_cnt == 0 || rslot < 0) continue;

            uint64_t byte_off = run_start * (uint64_t)BSW_NBD_CHUNK_BYTES;
            if (byte_off >= disk_bytes) {
                nbd_release_range(c, rslot);
                break;
            }
            uint64_t want = (uint64_t)run_cnt * (uint64_t)BSW_NBD_CHUNK_BYTES;
            uint32_t req_len = (uint32_t)((want < disk_bytes - byte_off) ? want : (disk_bytes - byte_off));
            BswNbdPendingReq *req = nbd_submit_read(c, byte_off, req_len);
            if (!req) {
                nbd_release_range(c, rslot);
                break;
            }
            int ok = nbd_wait_req(c, req, 8000U);
            nbd_store_batch_result(c, run_start, run_cnt, req_len, req->buf, ok, 1);
            nbd_release_range(c, rslot);
            nbd_req_release(req);
            if (!ok) break;
        }
    }
    return 0;
}

uint64_t bsw_nbd_client_create(const uint8_t *host_ip, size_t ip_len, uint16_t port, uint64_t stop_ev, uint64_t cached_disk_bytes) {
    if (!host_ip || ip_len == 0 || ip_len >= 64) return 0;
    bsw_net_init();
    BswNbdClient *c = (BswNbdClient *)calloc(1, sizeof(BswNbdClient));
    if (!c) return 0;
    memcpy(c->host_ip, host_ip, ip_len);
    c->host_ip[ip_len] = '\0';
    c->port = (port == 0) ? 10809U : port;
    c->stop_ev = (HANDLE)(uintptr_t)stop_ev;
    c->nbd_sock = INVALID_SOCKET;
    c->next_handle = 1ULL;
    c->disk_bytes = cached_disk_bytes;
    c->lru_head = -1;
    c->lru_tail = -1;
    MEMORYSTATUSEX ms;
    memset(&ms, 0, sizeof(ms));
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms) && ms.ullTotalPhys >= (8ULL * 1024ULL * 1024ULL * 1024ULL)) {
        c->max_cache_chunks = (int)BSW_NBD_CACHE_CAP; // 256 MiB cache on >= 8 GB RAM systems (8192 * 32 KiB)
    } else {
        c->max_cache_chunks = 4096; // 128 MiB cache fallback (4096 * 32 KiB)
    }
    for (uint32_t i = 0; i < BSW_NBD_HASH_BUCKETS; ++i) c->buckets[i] = -1;
    InitializeSRWLock(&c->conn_mtx);
    InitializeSRWLock(&c->tx_mtx);
    InitializeSRWLock(&c->inflight_mtx);
    InitializeConditionVariable(&c->inflight_cv);
    InitializeSRWLock(&c->cache_mtx);
    InitializeConditionVariable(&c->cache_cv);
    InitializeConditionVariable(&c->pf_cv);
    for (int i = 0; i < BSW_NBD_PF_WORKERS; ++i) {
        c->pf_threads[i] = CreateThread(NULL, 0, nbd_prefetch_thread_proc, c, 0, NULL);
    }
    return (uint64_t)(uintptr_t)c;
}

int32_t bsw_nbd_client_ensure_connected(uint64_t client, uint64_t *disk_bytes_out, size_t disk_bytes_len) {
    if (client == 0) return 0;
    BswNbdClient *c = (BswNbdClient *)(uintptr_t)client;
    int ok = nbd_ensure_connected(c);
    if (disk_bytes_out && disk_bytes_len > 0) {
        AcquireSRWLockExclusive(&c->cache_mtx);
        *disk_bytes_out = c->disk_bytes;
        ReleaseSRWLockExclusive(&c->cache_mtx);
    }
    return ok ? 1 : 0;
}

typedef struct {
    uint64_t          start_c;
    uint32_t          cnt;
    uint32_t          req_len;
    int               rslot;
    BswNbdPendingReq *req;
} BswFgBatch;

int32_t bsw_nbd_client_read(uint64_t client, uint64_t start_lba, uint32_t count, uint8_t *out, size_t out_len) {
    if (client == 0 || !out) return 0;
    if (count == 0) return 1;
    uint64_t need_bytes = (uint64_t)count * 512ULL;
    if (need_bytes > (uint64_t)out_len) return 0;

    BswNbdClient *c = (BswNbdClient *)(uintptr_t)client;
    uint64_t c0 = start_lba / BSW_NBD_CHUNK_SECTORS;
    uint64_t c1 = (start_lba + (uint64_t)count - 1ULL) / BSW_NBD_CHUNK_SECTORS;
    size_t num_chunks = (size_t)(c1 - c0 + 1ULL);

    uint8_t stack_flags[128];
    uint8_t *copied = (num_chunks <= sizeof(stack_flags)) ? stack_flags : (uint8_t *)calloc(num_chunks, 1);
    uint8_t stack_missed[128];
    uint8_t *missed = (num_chunks <= sizeof(stack_missed)) ? stack_missed : (uint8_t *)calloc(num_chunks, 1);
    if (!copied || !missed) {
        if (copied && copied != stack_flags) free(copied);
        if (missed && missed != stack_missed) free(missed);
        return 0;
    }
    if (copied == stack_flags) memset(copied, 0, num_chunks);
    if (missed == stack_missed) memset(missed, 0, num_chunks);

    int seq_updated = 0;
    size_t done_cnt = 0;
    uint64_t t_start = GetTickCount64();
    uint64_t wait_deadline = t_start + 10000ULL;
    int result = 0;

    while (!nbd_is_stopping(c)) {
        BswFgBatch batches[16];
        int batch_cnt = 0;
        int need_wait = 0;
        uint64_t disk_bytes = 0;

        AcquireSRWLockExclusive(&c->cache_mtx);
        disk_bytes = c->disk_bytes;
        if (!seq_updated) {
            seq_updated = 1;
            c->fg_reqs++;
            c->fg_bytes_requested += need_bytes;
            if (need_bytes <= 32768ULL) c->fg_small_reqs++;
            int adj_prev = (c0 > 0) &&
                (nbd_cache_find_locked(c, c0 - 1ULL) != -1 ||
                 nbd_is_chunk_inflight_locked(c, c0 - 1ULL));
            if ((c->last_read_end_lba > 0 &&
                 start_lba >= c->last_read_end_lba &&
                 start_lba <= c->last_read_end_lba + 256ULL) ||
                adj_prev) {
                if (c->seq_streak < 16) c->seq_streak++;
            } else {
                // Non-sequential jump: always cancel stale queued/in-flight prefetch and wait for streak >= 2
                if (c->pf_cnt > 0) c->pf_dropped_seek += (uint64_t)c->pf_cnt;
                c->prefetch_watermark = 0;
                c->pf_head = 0;
                c->pf_tail = 0;
                c->pf_cnt = 0;
                c->pf_gen++;
                c->seq_streak = 0;
            }
            c->last_read_end_lba = start_lba + (uint64_t)count;
            if (c->seq_streak >= 2) {
                nbd_enqueue_prefetch_locked(c, c1 + 1ULL, c->seq_streak);
            }
        }

        size_t i = 0;
        while (i < num_chunks) {
            if (copied[i]) { ++i; continue; }
            uint64_t ci = c0 + (uint64_t)i;
            int sidx = nbd_cache_find_locked(c, ci);
            if (sidx != -1) {
                BswNbdCacheSlot *sl = &c->slots[sidx];
                uint64_t chunk_lba_start = ci * BSW_NBD_CHUNK_SECTORS;
                uint64_t chunk_lba_end = chunk_lba_start + BSW_NBD_CHUNK_SECTORS;
                uint64_t ov_start = (start_lba > chunk_lba_start) ? start_lba : chunk_lba_start;
                uint64_t ov_end = ((start_lba + (uint64_t)count) < chunk_lba_end) ? (start_lba + (uint64_t)count) : chunk_lba_end;
                size_t dst_off = (size_t)((ov_start - start_lba) * 512ULL);
                size_t src_off = (size_t)((ov_start - chunk_lba_start) * 512ULL);
                size_t copy_n = (size_t)((ov_end - ov_start) * 512ULL);
                if (src_off < sl->valid_len) {
                    size_t avail = (copy_n < sl->valid_len - src_off) ? copy_n : (sl->valid_len - src_off);
                    memcpy(out + dst_off, sl->data + src_off, avail);
                    if (avail < copy_n) memset(out + dst_off + avail, 0, copy_n - avail);
                } else {
                    memset(out + dst_off, 0, copy_n);
                }
                nbd_lru_remove_locked(c, sidx);
                nbd_lru_push_front_locked(c, sidx);
                if (!sl->fg_used) {
                    sl->fg_used = 1;
                    if (sl->from_pf) c->pf_hits++;
                }
                if (!missed[i]) c->cache_hits++;
                copied[i] = 1;
                done_cnt++;
                ++i;
                continue;
            }
            if (nbd_is_chunk_inflight_locked(c, ci)) {
                need_wait = 1;
                ++i;
                continue;
            }
            if (batch_cnt >= 16) {
                need_wait = 1;
                break;
            }
            missed[i] = 1;
            uint64_t b_start = ci;
            uint32_t b_cnt = 1U;
            while (i + b_cnt < num_chunks && b_cnt < BSW_NBD_BATCH_MAX && !copied[i + b_cnt]) {
                uint64_t nc = ci + b_cnt;
                if (nbd_cache_find_locked(c, nc) != -1 || nbd_is_chunk_inflight_locked(c, nc)) break;
                missed[i + b_cnt] = 1;
                b_cnt++;
            }
            int rslot = nbd_claim_range_locked(c, b_start, b_cnt);
            if (rslot < 0) {
                need_wait = 1;
                break;
            }
            batches[batch_cnt].start_c = b_start;
            batches[batch_cnt].cnt = b_cnt;
            batches[batch_cnt].req_len = 0;
            batches[batch_cnt].rslot = rslot;
            batches[batch_cnt].req = NULL;
            batch_cnt++;
            i += b_cnt;
        }

        if (done_cnt == num_chunks) {
            ReleaseSRWLockExclusive(&c->cache_mtx);
            result = 1;
            break;
        }
        ReleaseSRWLockExclusive(&c->cache_mtx);

        if (batch_cnt > 0) {
            if (!nbd_ensure_connected(c)) {
                for (int b = 0; b < batch_cnt; ++b) nbd_release_range(c, batches[b].rslot);
                break;
            }
            AcquireSRWLockExclusive(&c->cache_mtx);
            disk_bytes = c->disk_bytes;
            ReleaseSRWLockExclusive(&c->cache_mtx);

            // Pipeline ALL foreground batches onto the wire before waiting for replies
            int submit_ok = 1;
            for (int b = 0; b < batch_cnt; ++b) {
                uint64_t byte_off = batches[b].start_c * (uint64_t)BSW_NBD_CHUNK_BYTES;
                if (byte_off >= disk_bytes) {
                    submit_ok = 0;
                    break;
                }
                uint64_t want = (uint64_t)batches[b].cnt * (uint64_t)BSW_NBD_CHUNK_BYTES;
                uint32_t req_len = (uint32_t)((want < disk_bytes - byte_off) ? want : (disk_bytes - byte_off));
                batches[b].req_len = req_len;
                batches[b].req = nbd_submit_read(c, byte_off, req_len);
                if (!batches[b].req) {
                    submit_ok = 0;
                    break;
                }
            }

            int all_ok = submit_ok;
            for (int b = 0; b < batch_cnt; ++b) {
                if (!batches[b].req) {
                    nbd_release_range(c, batches[b].rslot);
                    continue;
                }
                int ok = nbd_wait_req(c, batches[b].req, 8000U);
                if (!ok) all_ok = 0;
                nbd_store_batch_result(c, batches[b].start_c, batches[b].cnt, batches[b].req_len, batches[b].req->buf, ok, 0);
                nbd_release_range(c, batches[b].rslot);
                nbd_req_release(batches[b].req);
            }
            if (!all_ok) {
                break;
            }
            wait_deadline = GetTickCount64() + 10000ULL;
            continue;
        }

        if (need_wait) {
            if (GetTickCount64() >= wait_deadline) break;
            AcquireSRWLockExclusive(&c->cache_mtx);
            SleepConditionVariableSRW(&c->cache_cv, &c->cache_mtx, 150U, 0);
            ReleaseSRWLockExclusive(&c->cache_mtx);
        }
    }

    uint64_t elapsed_ms = GetTickCount64() - t_start;
    AcquireSRWLockExclusive(&c->cache_mtx);
    c->fg_wait_ms_total += elapsed_ms;
    if (elapsed_ms > c->fg_wait_ms_max) c->fg_wait_ms_max = elapsed_ms;
    ReleaseSRWLockExclusive(&c->cache_mtx);

    if (copied != stack_flags) free(copied);
    if (missed != stack_missed) free(missed);
    return result ? 1 : 0;
}

int32_t bsw_nbd_client_stats(uint64_t client, uint64_t *stats_out, size_t stats_len) {
    if (client == 0 || !stats_out || stats_len < 7) return 0;
    BswNbdClient *c = (BswNbdClient *)(uintptr_t)client;
    AcquireSRWLockExclusive(&c->cache_mtx);
    stats_out[0] = c->disk_bytes;
    stats_out[1] = c->read_bytes_total;
    stats_out[2] = c->cache_hits;
    stats_out[3] = c->cache_misses;
    stats_out[4] = c->reconnects;
    stats_out[5] = c->healthy ? 1ULL : 0ULL;
    stats_out[6] = c->disk_changed ? 1ULL : 0ULL;
    if (stats_len >= 17) {
        stats_out[7]  = c->fg_reqs;
        stats_out[8]  = c->fg_small_reqs;
        stats_out[9]  = c->fg_bytes_requested;
        stats_out[10] = c->fg_miss_bytes;
        stats_out[11] = c->pf_bytes_fetched;
        stats_out[12] = c->pf_hits;
        stats_out[13] = c->pf_wasted_evicts;
        stats_out[14] = c->fg_wait_ms_total;
        stats_out[15] = c->fg_wait_ms_max;
        stats_out[16] = c->pf_dropped_seek;
    }
    c->disk_changed = 0;
    ReleaseSRWLockExclusive(&c->cache_mtx);
    return 1;
}

void bsw_nbd_client_reset_cache(uint64_t client) {
    if (client == 0) return;
    BswNbdClient *c = (BswNbdClient *)(uintptr_t)client;
    AcquireSRWLockExclusive(&c->cache_mtx);
    nbd_cache_clear_locked(c);
    ReleaseSRWLockExclusive(&c->cache_mtx);
}

void bsw_nbd_client_close(uint64_t client) {
    if (client == 0) return;
    BswNbdClient *c = (BswNbdClient *)(uintptr_t)client;
    InterlockedExchange(&c->stopping, 1);

    AcquireSRWLockExclusive(&c->tx_mtx);
    if (c->nbd_sock != INVALID_SOCKET) {
        c->rx_dead_gen = c->sock_gen;
        shutdown(c->nbd_sock, SD_BOTH);
    }
    ReleaseSRWLockExclusive(&c->tx_mtx);

    AcquireSRWLockExclusive(&c->cache_mtx);
    WakeAllConditionVariable(&c->pf_cv);
    WakeAllConditionVariable(&c->cache_cv);
    ReleaseSRWLockExclusive(&c->cache_mtx);

    AcquireSRWLockExclusive(&c->inflight_mtx);
    WakeAllConditionVariable(&c->inflight_cv);
    ReleaseSRWLockExclusive(&c->inflight_mtx);

    for (int i = 0; i < BSW_NBD_PF_WORKERS; ++i) {
        if (c->pf_threads[i]) {
            WaitForSingleObject(c->pf_threads[i], INFINITE);
            CloseHandle(c->pf_threads[i]);
            c->pf_threads[i] = NULL;
        }
    }

    AcquireSRWLockExclusive(&c->conn_mtx);
    nbd_teardown_conn_locked(c);
    ReleaseSRWLockExclusive(&c->conn_mtx);

    for (uint32_t i = 0; i < BSW_NBD_CACHE_CAP; ++i) {
        free(c->slots[i].data);
    }
    free(c);
}

int32_t bsw_tcp_shutdown(uint64_t fd) {
    if (fd == 0) return -1;
    return shutdown((SOCKET)(fd - 1ULL), SD_BOTH) == 0 ? 0 : -1;
}

int32_t bsw_tcp_close(uint64_t fd) {
    if (fd == 0) return -1;
    return closesocket((SOCKET)(fd - 1ULL)) == 0 ? 0 : -1;
}

int32_t bsw_local_port_listening(uint16_t port) {
    uint64_t s = bsw_tcp_connect((const uint8_t *)"127.0.0.1", 9, port, 300);
    if (s == 0) return 0;
    bsw_tcp_close(s);
    return 1;
}

uint64_t bsw_udp_open_broadcast(uint16_t bind_port) {
    bsw_net_init();
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return 0;
    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));
    setsockopt(s, SOL_SOCKET, SO_BROADCAST, (const char *)&opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(bind_port);
    addr.sin_addr.s_addr = INADDR_ANY;
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR) {
        closesocket(s);
        return 0;
    }
    return (uint64_t)s + 1ULL;
}

int32_t bsw_udp_send_to(uint64_t fd, const uint8_t *ip, size_t ip_len, uint16_t port, const uint8_t *data, size_t len) {
    if (fd == 0 || !ip || ip_len == 0 || ip_len >= 64 || !data) return -1;
    char ip_z[64];
    memcpy(ip_z, ip, ip_len);
    ip_z[ip_len] = '\0';
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip_z, &addr.sin_addr) != 1) return -1;
    int w = sendto((SOCKET)(fd - 1ULL), (const char *)data, (int)len, 0, (struct sockaddr *)&addr, sizeof(addr));
    return (w >= 0) ? (int32_t)w : -1;
}

int32_t bsw_udp_recv_from(uint64_t fd, uint8_t *buf, size_t len, uint8_t *sender_ip_out, size_t sender_ip_cap, uint32_t *sender_ip_len, size_t sender_ip_len_cap, int32_t timeout_ms) {
    if (fd == 0 || !buf || len == 0) return -1;
    SOCKET s = (SOCKET)(fd - 1ULL);
    if (timeout_ms >= 0) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(s, &rf);
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        int sel = select(0, &rf, NULL, NULL, &tv);
        if (sel == 0) return -2;
        if (sel < 0) return -1;
    }
    struct sockaddr_in from;
    int flen = sizeof(from);
    int r = recvfrom(s, (char *)buf, (int)len, 0, (struct sockaddr *)&from, &flen);
    if (r < 0) return -1;
    if (sender_ip_out && sender_ip_cap > 0 && sender_ip_len && sender_ip_len_cap > 0) {
        char ipbuf[INET_ADDRSTRLEN] = {0};
        if (inet_ntop(AF_INET, &from.sin_addr, ipbuf, sizeof(ipbuf))) {
            size_t il = strlen(ipbuf);
            if (il <= sender_ip_cap) {
                memcpy(sender_ip_out, ipbuf, il);
                *sender_ip_len = (uint32_t)il;
            } else {
                *sender_ip_len = 0;
            }
        } else {
            *sender_ip_len = 0;
        }
    }
    return (int32_t)r;
}

// =============================================================================
// WinHTTP (PwPush invites + Steam Store metadata + optional HTTP range)
// =============================================================================

static int32_t https_req_impl(const uint8_t *host, size_t host_len,
                              const uint8_t *method, size_t method_len,
                              const uint8_t *path, size_t path_len,
                              const uint8_t *body, size_t body_len,
                              const wchar_t *hdrs,
                              DWORD recv_timeout_ms,
                              uint32_t *status_out, size_t status_len,
                              uint8_t *resp_out, size_t resp_cap) {
    if (status_out && status_len > 0) *status_out = 0;
    wchar_t *whost = utf8_to_wide_alloc(host, host_len);
    wchar_t *wmethod = utf8_to_wide_alloc(method, method_len);
    wchar_t *wpath = utf8_to_wide_alloc(path, path_len);
    if (!whost || !wmethod || !wpath) {
        free(whost); free(wmethod); free(wpath);
        return -1;
    }

    HINTERNET hSess = WinHttpOpen(L"LanHare/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                  WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSess) {
        free(whost); free(wmethod); free(wpath);
        return -1;
    }
    WinHttpSetTimeouts(hSess, 3500, 4000, 4000, recv_timeout_ms);

    HINTERNET hConn = WinHttpConnect(hSess, whost, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!hConn) {
        WinHttpCloseHandle(hSess);
        free(whost); free(wmethod); free(wpath);
        return -1;
    }

    HINTERNET hReq = WinHttpOpenRequest(hConn, wmethod, wpath, NULL,
                                        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                        WINHTTP_FLAG_SECURE);
    int32_t written = -1;
    if (hReq) {
        BOOL ok = WinHttpSendRequest(
            hReq, hdrs, (DWORD)(hdrs ? -1L : 0),
            (body && body_len > 0) ? (LPVOID)body : WINHTTP_NO_REQUEST_DATA,
            (DWORD)body_len, (DWORD)body_len, 0);
        if (ok && WinHttpReceiveResponse(hReq, NULL)) {
            DWORD sc = 0, sc_sz = sizeof(sc);
            WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &sc, &sc_sz, WINHTTP_NO_HEADER_INDEX);
            if (status_out && status_len > 0) *status_out = sc;
            written = 0;
            DWORD avail = 0;
            while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
                size_t room = (resp_out && (size_t)written < resp_cap) ? (resp_cap - (size_t)written) : 0;
                if (room == 0) break;
                DWORD to_read = (avail < room) ? avail : (DWORD)room;
                DWORD got = 0;
                if (!WinHttpReadData(hReq, resp_out + written, to_read, &got) || got == 0) break;
                written += (int32_t)got;
            }
        }
        WinHttpCloseHandle(hReq);
    }

    WinHttpCloseHandle(hConn);
    WinHttpCloseHandle(hSess);
    free(whost); free(wmethod); free(wpath);
    return written;
}

int32_t bsw_https_req(const uint8_t *host, size_t host_len,
                      const uint8_t *method, size_t method_len,
                      const uint8_t *path, size_t path_len,
                      const uint8_t *body, size_t body_len,
                      uint32_t *status_out, size_t status_len,
                      uint8_t *resp_out, size_t resp_cap) {
    return https_req_impl(
        host, host_len, method, method_len, path, path_len, body, body_len,
        L"Content-Type: application/json\r\nAccept: application/json\r\n",
        8000, status_out, status_len, resp_out, resp_cap
    );
}

int32_t bsw_https_get_bytes(const uint8_t *host, size_t host_len,
                            const uint8_t *path, size_t path_len,
                            uint32_t *status_out, size_t status_len,
                            uint8_t *resp_out, size_t resp_cap) {
    return https_req_impl(
        host, host_len, (const uint8_t *)"GET", 3, path, path_len, NULL, 0,
        L"Accept: */*\r\n",
        10000, status_out, status_len, resp_out, resp_cap
    );
}

static int http_crack(const uint8_t *url, size_t url_len, HINTERNET *hSessOut, HINTERNET *hConnOut, wchar_t **wpathOut, int *isHttpsOut) {
    wchar_t *wurl = utf8_to_wide_alloc(url, url_len);
    if (!wurl) return 0;
    URL_COMPONENTS uc;
    memset(&uc, 0, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    wchar_t whost[256] = {0};
    wchar_t wpath[2048] = {0};
    uc.lpszHostName = whost;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = wpath;
    uc.dwUrlPathLength = 2048;
    BOOL ok = WinHttpCrackUrl(wurl, (DWORD)wcslen(wurl), 0, &uc);
    free(wurl);
    if (!ok || !whost[0]) return 0;

    HINTERNET hs = WinHttpOpen(L"LanHare/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                               WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hs) return 0;
    WinHttpSetTimeouts(hs, 5000, 5000, 10000, 15000);
    HINTERNET hc = WinHttpConnect(hs, whost, uc.nPort, 0);
    if (!hc) { WinHttpCloseHandle(hs); return 0; }
    size_t pl = wcslen(wpath);
    wchar_t *pc = (wchar_t *)malloc((pl > 0 ? pl + 1 : 2) * sizeof(wchar_t));
    if (!pc) { WinHttpCloseHandle(hc); WinHttpCloseHandle(hs); return 0; }
    wcscpy(pc, pl > 0 ? wpath : L"/");
    *hSessOut = hs;
    *hConnOut = hc;
    *wpathOut = pc;
    *isHttpsOut = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    return 1;
}

uint64_t bsw_http_head_size(const uint8_t *url, size_t url_len) {
    HINTERNET hs = NULL, hc = NULL;
    wchar_t *wp = NULL;
    int is_https = 0;
    if (!http_crack(url, url_len, &hs, &hc, &wp, &is_https)) return 0;
    uint64_t total = 0;
    HINTERNET hr = WinHttpOpenRequest(hc, L"HEAD", wp, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, is_https ? WINHTTP_FLAG_SECURE : 0);
    if (hr) {
        if (WinHttpSendRequest(hr, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
            WinHttpReceiveResponse(hr, NULL)) {
            wchar_t cl[64] = {0};
            DWORD csz = sizeof(cl);
            if (WinHttpQueryHeaders(hr, WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_HEADER_NAME_BY_INDEX, cl, &csz, WINHTTP_NO_HEADER_INDEX)) {
                total = _wcstoui64(cl, NULL, 10);
            }
        }
        WinHttpCloseHandle(hr);
    }
    free(wp);
    WinHttpCloseHandle(hc);
    WinHttpCloseHandle(hs);
    return total;
}

int32_t bsw_http_read_range(const uint8_t *url, size_t url_len, uint64_t offset, uint8_t *buf, size_t len) {
    if (!buf || len == 0) return -1;
    HINTERNET hs = NULL, hc = NULL;
    wchar_t *wp = NULL;
    int is_https = 0;
    if (!http_crack(url, url_len, &hs, &hc, &wp, &is_https)) return -1;
    int32_t got = -1;
    HINTERNET hr = WinHttpOpenRequest(hc, L"GET", wp, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, is_https ? WINHTTP_FLAG_SECURE : 0);
    if (hr) {
        wchar_t hdr[128];
        swprintf(hdr, 128, L"Range: bytes=%llu-%llu", (unsigned long long)offset, (unsigned long long)(offset + len - 1));
        if (WinHttpSendRequest(hr, hdr, (DWORD)-1L, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
            WinHttpReceiveResponse(hr, NULL)) {
            DWORD sc = 0, ssz = sizeof(sc);
            WinHttpQueryHeaders(hr, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &sc, &ssz, WINHTTP_NO_HEADER_INDEX);
            if (sc == 206 || sc == 200) {
                got = 0;
                while ((size_t)got < len) {
                    DWORD avail = 0;
                    if (!WinHttpQueryDataAvailable(hr, &avail) || avail == 0) break;
                    size_t rem = len - (size_t)got;
                    DWORD want = (avail < rem) ? avail : (DWORD)rem;
                    DWORD rd = 0;
                    if (!WinHttpReadData(hr, buf + got, want, &rd) || rd == 0) break;
                    got += (int32_t)rd;
                }
            }
        }
        WinHttpCloseHandle(hr);
    }
    free(wp);
    WinHttpCloseHandle(hc);
    WinHttpCloseHandle(hs);
    return got;
}

// =============================================================================
// Drives, Filesystem, Junctions, Raw Virtual Disk Volume
// =============================================================================

uint32_t bsw_get_logical_drives_mask(void) {
    return (uint32_t)GetLogicalDrives();
}

int32_t bsw_get_system_drives_json(uint8_t *out, size_t out_len) {
    if (!out || out_len < 2) return -1;
    JBuf jb;
    jb_init(&jb, out, out_len);
    jb_byte(&jb, '[');
    int first = 1;
    DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if (!(mask & (1U << i))) continue;
        wchar_t letter = (wchar_t)(L'A' + i);
        wchar_t root[4] = { letter, L':', L'\\', L'\0' };
        wchar_t dc[3] = { letter, L':', L'\0' };
        UINT dtype = GetDriveTypeW(root);
        if (dtype == DRIVE_NO_ROOT_DIR || dtype == DRIVE_CDROM) continue;

        wchar_t dos_tgt[512] = {0};
        int is_subst = 0;
        if (QueryDosDeviceW(dc, dos_tgt, 512) > 0 && wcsncmp(dos_tgt, L"\\??\\", 4) == 0) {
            is_subst = 1;
        }

        int is_vhd = 0;
        if (!is_subst) {
            wchar_t raw_path[8] = { L'\\', L'\\', L'.', L'\\', letter, L':', L'\0', L'\0' };
            HANDLE hv = CreateFileW(raw_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (hv != INVALID_HANDLE_VALUE) {
                STORAGE_PROPERTY_QUERY q;
                memset(&q, 0, sizeof(q));
                q.PropertyId = StorageDeviceProperty;
                q.QueryType = PropertyStandardQuery;
                uint8_t qbuf[512];
                memset(qbuf, 0, sizeof(qbuf));
                DWORD ret = 0;
                if (DeviceIoControl(hv, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), qbuf, sizeof(qbuf), &ret, NULL) &&
                    ret >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
                    STORAGE_DEVICE_DESCRIPTOR *d = (STORAGE_DEVICE_DESCRIPTOR *)qbuf;
                    if (d->BusType == 15) is_vhd = 1;
                }
                CloseHandle(hv);
            }
        }

        wchar_t label[256] = {0};
        wchar_t fsname[64] = {0};
        GetVolumeInformationW(root, label, 256, NULL, NULL, NULL, fsname, 64);
        ULARGE_INTEGER free_b = {0}, total_b = {0};
        GetDiskFreeSpaceExW(root, &free_b, &total_b, NULL);

        const char *kind = "Physical";
        if (is_subst) kind = "Subst";
        else if (is_vhd) kind = "Virtual";
        else if (dtype == DRIVE_REMOVABLE) kind = "Removable";
        else if (dtype == DRIVE_REMOTE) kind = "Network";

        if (!first) jb_byte(&jb, ',');
        first = 0;
        jb_str(&jb, "{\"letter\":");
        jb_json_esc_wide(&jb, dc);
        jb_str(&jb, ",\"root\":");
        jb_json_esc_wide(&jb, root);
        jb_str(&jb, ",\"label\":");
        jb_json_esc_wide(&jb, label);
        jb_str(&jb, ",\"fs\":");
        jb_json_esc_wide(&jb, fsname);
        jb_str(&jb, ",\"kind\":");
        jb_json_esc_utf8(&jb, kind, strlen(kind));
        jb_str(&jb, ",\"total_bytes\":");
        jb_u64(&jb, (uint64_t)total_b.QuadPart);
        jb_str(&jb, ",\"free_bytes\":");
        jb_u64(&jb, (uint64_t)free_b.QuadPart);
        jb_str(&jb, ",\"is_vhd\":");
        jb_str(&jb, is_vhd ? "true" : "false");
        jb_str(&jb, ",\"is_subst\":");
        jb_str(&jb, is_subst ? "true" : "false");
        jb_str(&jb, ",\"target\":");
        jb_json_esc_wide(&jb, is_subst ? (dos_tgt + 4) : L"");
        jb_byte(&jb, '}');
    }
    jb_byte(&jb, ']');
    return jb.overflow ? -1 : (int32_t)jb.pos;
}

int32_t bsw_query_dos_device(const uint8_t *letter, size_t letter_len, uint8_t *out, size_t out_len) {
    wchar_t *wl = utf8_to_wide_alloc(letter, letter_len);
    if (!wl) return -1;
    wchar_t buf[1024] = {0};
    DWORD n = QueryDosDeviceW(wl, buf, 1024);
    free(wl);
    if (n == 0) return -1;
    return wide_to_utf8_buf(buf, out, out_len);
}

static int is_elevated_token(void) {
    HANDLE hTok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) return 0;
    TOKEN_ELEVATION elev;
    memset(&elev, 0, sizeof(elev));
    DWORD cb = sizeof(elev);
    BOOL ok = GetTokenInformation(hTok, TokenElevation, &elev, cb, &cb);
    CloseHandle(hTok);
    return (ok && elev.TokenIsElevated != 0) ? 1 : 0;
}

static int run_in_desktop_shell_w(const wchar_t *exe, const wchar_t *params) {
    HWND hShell = GetShellWindow();
    if (!hShell) return 0;
    DWORD shell_pid = 0;
    GetWindowThreadProcessId(hShell, &shell_pid);
    if (shell_pid == 0) return 0;

    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, shell_pid);
    if (!hProc) return 0;
    HANDLE hTok = NULL;
    BOOL tok_ok = OpenProcessToken(hProc, TOKEN_DUPLICATE, &hTok);
    CloseHandle(hProc);
    if (!tok_ok || !hTok) return 0;

    HANDLE hPrimary = NULL;
    BOOL dup_ok = DuplicateTokenEx(hTok, TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY |
                                   TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
                                   NULL, SecurityImpersonation, TokenPrimary, &hPrimary);
    CloseHandle(hTok);
    if (!dup_ok || !hPrimary) return 0;

    typedef BOOL (WINAPI *PFN_CreateProcessWithTokenW)(
        HANDLE, DWORD, LPCWSTR, LPWSTR, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
    HMODULE hAdv = GetModuleHandleW(L"advapi32.dll");
    PFN_CreateProcessWithTokenW fn = hAdv
        ? (PFN_CreateProcessWithTokenW)GetProcAddress(hAdv, "CreateProcessWithTokenW")
        : NULL;
    if (!fn) {
        CloseHandle(hPrimary);
        return 0;
    }

    wchar_t cmd[4096];
    swprintf(cmd, 4096, L"\"%ls\" %ls", exe, params);
    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    BOOL ok = fn(hPrimary, 0, NULL, cmd, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CloseHandle(hPrimary);
    if (!ok) return 0;
    WaitForSingleObject(pi.hProcess, 5000);
    DWORD ec = 1;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (ec == 0) ? 1 : 0;
}

static int is_dos_subst_w(const wchar_t *dc) {
    wchar_t tgt[512] = {0};
    return (QueryDosDeviceW(dc, tgt, 512) > 0 && wcsncmp(tgt, L"\\??\\", 4) == 0) ? 1 : 0;
}

int32_t bsw_map_subst_drive(const uint8_t *letter, size_t letter_len, const uint8_t *folder, size_t folder_len) {
    if (!letter || letter_len < 1 || !isalpha((unsigned char)letter[0])) return -1;
    wchar_t ch = (wchar_t)toupper((unsigned char)letter[0]);
    if (ch < L'D' || ch > L'Z') return -1;
    wchar_t dc[3] = { ch, L':', L'\0' };

    wchar_t *wf = utf8_to_wide_alloc(folder, folder_len);
    if (!wf || !wf[0]) { free(wf); return -2; }
    size_t fl = wcslen(wf);
    while (fl > 3 && (wf[fl - 1] == L'\\' || wf[fl - 1] == L'/')) {
        wf[--fl] = L'\0';
    }
    DWORD attr = GetFileAttributesW(wf);
    if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        free(wf);
        return -2;
    }

    DWORD used = GetLogicalDrives();
    if (used & (1U << (ch - L'A'))) {
        free(wf);
        return -3;
    }

    if (is_elevated_token()) {
        wchar_t params[4096];
        swprintf(params, 4096, L"%ls \"%ls\"", dc, wf);
        (void)run_in_desktop_shell_w(L"subst.exe", params);
    }

    int ok = is_dos_subst_w(dc);
    if (!ok) {
        ok = DefineDosDeviceW(0, dc, wf) ? 1 : 0;
    }
    free(wf);
    return ok ? 0 : -4;
}

int32_t bsw_unmap_subst_drive(const uint8_t *letter, size_t letter_len) {
    if (!letter || letter_len < 1 || !isalpha((unsigned char)letter[0])) return -1;
    wchar_t ch = (wchar_t)toupper((unsigned char)letter[0]);
    wchar_t dc[3] = { ch, L':', L'\0' };
    int elev = is_elevated_token();
    int had_elev = is_dos_subst_w(dc);
    if (!had_elev && !elev) return -2;

    if (had_elev) {
        (void)DefineDosDeviceW(DDD_REMOVE_DEFINITION, dc, NULL);
    }
    int desk_ok = 0;
    if (elev) {
        // Also remove any mapping owned by the non-elevated Explorer desktop token
        wchar_t params[32];
        swprintf(params, 32, L"%ls /D", dc);
        desk_ok = run_in_desktop_shell_w(L"subst.exe", params);
        if (is_dos_subst_w(dc)) {
            (void)DefineDosDeviceW(DDD_REMOVE_DEFINITION, dc, NULL);
        }
    }
    if (is_dos_subst_w(dc)) return -3;
    return (had_elev || desk_ok) ? 0 : -2;
}

#pragma pack(push, 1)
typedef struct {
    DWORD ReparseTag;
    WORD  ReparseDataLength;
    WORD  Reserved;
    WORD  SubstituteNameOffset;
    WORD  SubstituteNameLength;
    WORD  PrintNameOffset;
    WORD  PrintNameLength;
    WCHAR PathBuffer[1];
} BswMountPointBuffer;
#pragma pack(pop)

int32_t bsw_create_junction(const uint8_t *link_path, size_t link_len, const uint8_t *target_path, size_t target_len) {
    wchar_t *wlink = utf8_to_wide_alloc(link_path, link_len);
    wchar_t *wtgt = utf8_to_wide_alloc(target_path, target_len);
    if (!wlink || !wtgt) { free(wlink); free(wtgt); return -1; }

    DWORD tattr = GetFileAttributesW(wtgt);
    if (tattr == INVALID_FILE_ATTRIBUTES || !(tattr & FILE_ATTRIBUTE_DIRECTORY)) {
        DWORD e = GetLastError();
        free(wlink); free(wtgt);
        return (int32_t)(-1000 - (int32_t)(e & 0xFFFF));
    }

    size_t tl = wcslen(wtgt);
    while (tl > 3 && (wtgt[tl - 1] == L'\\' || wtgt[tl - 1] == L'/')) {
        wtgt[--tl] = L'\0';
    }

    DWORD lattr = GetFileAttributesW(wlink);
    if (lattr != INVALID_FILE_ATTRIBUTES) {
        if (lattr & FILE_ATTRIBUTE_DIRECTORY) RemoveDirectoryW(wlink);
        else DeleteFileW(wlink);
    }

    if (!CreateDirectoryW(wlink, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        DWORD e = GetLastError();
        free(wlink); free(wtgt);
        return (int32_t)(-2000 - (int32_t)(e & 0xFFFF));
    }

    HANDLE hDir = CreateFileW(wlink, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (hDir == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        RemoveDirectoryW(wlink);
        free(wlink); free(wtgt);
        return (int32_t)(-3000 - (int32_t)(e & 0xFFFF));
    }

    size_t subst_chars = tl + 4;
    wchar_t *wsubst = (wchar_t *)malloc((subst_chars + 1) * sizeof(wchar_t));
    if (!wsubst) {
        CloseHandle(hDir);
        RemoveDirectoryW(wlink);
        free(wlink); free(wtgt);
        return -4;
    }
    wcscpy(wsubst, L"\\??\\");
    wcscpy(wsubst + 4, wtgt);

    WORD subst_bytes = (WORD)(subst_chars * sizeof(WCHAR));
    WORD print_bytes = (WORD)(tl * sizeof(WCHAR));
    WORD print_off = (WORD)(subst_bytes + sizeof(WCHAR));
    WORD data_len = (WORD)(8 + print_off + print_bytes + sizeof(WCHAR));
    DWORD total_size = 8 + data_len;

    uint8_t *buf = (uint8_t *)calloc(1, total_size);
    int32_t rc = -5;
    if (buf) {
        BswMountPointBuffer *rp = (BswMountPointBuffer *)buf;
        rp->ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
        rp->ReparseDataLength = data_len;
        rp->SubstituteNameOffset = 0;
        rp->SubstituteNameLength = subst_bytes;
        rp->PrintNameOffset = print_off;
        rp->PrintNameLength = print_bytes;
        memcpy((uint8_t *)rp->PathBuffer, wsubst, subst_bytes);
        memcpy((uint8_t *)rp->PathBuffer + print_off, wtgt, print_bytes);
        DWORD ret = 0;
        if (DeviceIoControl(hDir, FSCTL_SET_REPARSE_POINT, buf, total_size, NULL, 0, &ret, NULL)) {
            rc = 0;
        } else {
            DWORD e = GetLastError();
            rc = (int32_t)(-4000 - (int32_t)(e & 0xFFFF));
        }
        free(buf);
    }

    CloseHandle(hDir);
    if (rc != 0) RemoveDirectoryW(wlink);
    free(wsubst);
    free(wlink);
    free(wtgt);
    return rc;
}

int32_t bsw_remove_junction(const uint8_t *link_path, size_t link_len) {
    wchar_t *wlink = utf8_to_wide_alloc(link_path, link_len);
    if (!wlink) return -1;
    DWORD attr = GetFileAttributesW(wlink);
    int32_t rc = -1;
    // Safety invariant: ONLY remove reparse points so real game folders are never touched.
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
        rc = RemoveDirectoryW(wlink) ? 0 : -1;
    }
    free(wlink);
    return rc;
}

int32_t bsw_list_dir_json(const uint8_t *dir_path, size_t dir_len, uint8_t *out, size_t out_len) {
    if (!out || out_len < 2) return -1;
    wchar_t *wdir = utf8_to_wide_alloc(dir_path, dir_len);
    if (!wdir) return -1;
    wchar_t *wlong = make_long_path_alloc(wdir);
    free(wdir);
    if (!wlong) return -1;

    size_t pl = wcslen(wlong);
    wchar_t *pat = (wchar_t *)malloc((pl + 4) * sizeof(wchar_t));
    if (!pat) { free(wlong); return -1; }
    wcscpy(pat, wlong);
    if (pl > 0 && pat[pl - 1] != L'\\' && pat[pl - 1] != L'/') wcscat(pat, L"\\");
    wcscat(pat, L"*");
    free(wlong);

    JBuf jb;
    jb_init(&jb, out, out_len);
    jb_byte(&jb, '[');
    int first = 1;

    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileExW(pat, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) {
        h = FindFirstFileW(pat, &fd);
    }
    free(pat);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            uint64_t sz = ((uint64_t)fd.nFileSizeHigh << 32) | (uint64_t)fd.nFileSizeLow;
            uint64_t ft_c = ((uint64_t)fd.ftCreationTime.dwHighDateTime << 32) | (uint64_t)fd.ftCreationTime.dwLowDateTime;
            uint64_t ft_w = ((uint64_t)fd.ftLastWriteTime.dwHighDateTime << 32) | (uint64_t)fd.ftLastWriteTime.dwLowDateTime;
            uint64_t ft_a = ((uint64_t)fd.ftLastAccessTime.dwHighDateTime << 32) | (uint64_t)fd.ftLastAccessTime.dwLowDateTime;
            int is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            int is_rp = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

            if (!first) jb_byte(&jb, ',');
            first = 0;
            jb_str(&jb, "{\"name\":");
            jb_json_esc_wide(&jb, fd.cFileName);
            jb_str(&jb, ",\"is_dir\":");
            jb_str(&jb, is_dir ? "true" : "false");
            jb_str(&jb, ",\"is_reparse\":");
            jb_str(&jb, is_rp ? "true" : "false");
            jb_str(&jb, ",\"size\":");
            jb_u64(&jb, sz);
            jb_str(&jb, ",\"ft_create\":");
            jb_u64(&jb, ft_c);
            jb_str(&jb, ",\"ft_write\":");
            jb_u64(&jb, ft_w);
            jb_str(&jb, ",\"ft_access\":");
            jb_u64(&jb, ft_a);
            jb_byte(&jb, '}');
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    jb_byte(&jb, ']');
    return jb.overflow ? -1 : (int32_t)jb.pos;
}

int32_t bsw_is_dir(const uint8_t *path, size_t len) {
    wchar_t *wp = utf8_to_wide_alloc(path, len);
    if (!wp) return 0;
    DWORD a = GetFileAttributesW(wp);
    free(wp);
    return (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY)) ? 1 : 0;
}

int32_t bsw_is_file(const uint8_t *path, size_t len) {
    wchar_t *wp = utf8_to_wide_alloc(path, len);
    if (!wp) return 0;
    DWORD a = GetFileAttributesW(wp);
    free(wp);
    return (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY)) ? 1 : 0;
}

int32_t bsw_is_reparse(const uint8_t *path, size_t len) {
    wchar_t *wp = utf8_to_wide_alloc(path, len);
    if (!wp) return 0;
    DWORD a = GetFileAttributesW(wp);
    free(wp);
    return (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT)) ? 1 : 0;
}

int32_t bsw_mkdir_all(const uint8_t *path, size_t len) {
    wchar_t *wp = utf8_to_wide_alloc(path, len);
    if (!wp) return -1;
    int rc = ensure_parent_dirs_w(wp);
    free(wp);
    return rc;
}

int32_t bsw_delete_file(const uint8_t *path, size_t len) {
    wchar_t *wp = utf8_to_wide_alloc(path, len);
    if (!wp) return -1;
    BOOL ok = DeleteFileW(wp);
    free(wp);
    return ok ? 0 : -1;
}

int32_t bsw_set_hidden(const uint8_t *path, size_t len) {
    wchar_t *wp = utf8_to_wide_alloc(path, len);
    if (!wp) return -1;
    BOOL ok = SetFileAttributesW(wp, FILE_ATTRIBUTE_HIDDEN);
    free(wp);
    return ok ? 0 : -1;
}

uint64_t bsw_open_raw_vhd_volume(const uint8_t *drive_letter, size_t letter_len, int32_t allow_physical, uint64_t *size_out, size_t size_len, int32_t *err_out, size_t err_len) {
    if (size_out && size_len > 0) *size_out = 0;
    if (err_out && err_len > 0) *err_out = 0;
    if (!drive_letter || letter_len < 1 || !isalpha(drive_letter[0])) {
        if (err_out && err_len > 0) *err_out = 1; // invalid
        return 0;
    }
    wchar_t ch = (wchar_t)toupper(drive_letter[0]);
    wchar_t dc[3] = { ch, L':', L'\0' };
    wchar_t dos_tgt[512] = {0};
    if (QueryDosDeviceW(dc, dos_tgt, 512) > 0 && wcsncmp(dos_tgt, L"\\??\\", 4) == 0) {
        if (err_out && err_len > 0) *err_out = 2; // subst drive blocked
        return 0;
    }
    wchar_t raw_path[8] = { L'\\', L'\\', L'.', L'\\', ch, L':', L'\0', L'\0' };
    HANDLE h = CreateFileW(raw_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        if (err_out && err_len > 0) *err_out = (e == ERROR_ACCESS_DENIED) ? 3 : 4; // 3 = admin required
        return 0;
    }
    DWORD ret = 0;
    if (!allow_physical) {
        STORAGE_PROPERTY_QUERY q;
        memset(&q, 0, sizeof(q));
        q.PropertyId = StorageDeviceProperty;
        q.QueryType = PropertyStandardQuery;
        uint8_t qbuf[512];
        memset(qbuf, 0, sizeof(qbuf));
        if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), qbuf, sizeof(qbuf), &ret, NULL) ||
            ret < sizeof(STORAGE_DEVICE_DESCRIPTOR) ||
            ((STORAGE_DEVICE_DESCRIPTOR *)qbuf)->BusType != 15) {
            CloseHandle(h);
            if (err_out && err_len > 0) *err_out = 5; // physical SSD/partition requires confirmation
            return 0;
        }
    }
    GET_LENGTH_INFORMATION li;
    memset(&li, 0, sizeof(li));
    if (!DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &li, sizeof(li), &ret, NULL)) {
        CloseHandle(h);
        if (err_out && err_len > 0) *err_out = 6;
        return 0;
    }
    if (size_out && size_len > 0) *size_out = (uint64_t)li.Length.QuadPart;
    return (uint64_t)(uintptr_t)h;
}

uint64_t bsw_open_file_rw(const uint8_t *path, size_t path_len, int32_t create_mode) {
    wchar_t *wp = utf8_to_wide_alloc(path, path_len);
    if (!wp) return 0;
    wchar_t *wlong = make_long_path_alloc(wp);
    free(wp);
    if (!wlong) return 0;
    DWORD disp = (create_mode == 1) ? CREATE_ALWAYS : OPEN_ALWAYS;
    HANDLE h = CreateFileW(wlong, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
                           NULL, disp, FILE_FLAG_RANDOM_ACCESS, NULL);
    free(wlong);
    return (h == INVALID_HANDLE_VALUE) ? 0 : (uint64_t)(uintptr_t)h;
}

uint64_t bsw_open_file_ro(const uint8_t *path, size_t path_len) {
    wchar_t *wp = utf8_to_wide_alloc(path, path_len);
    if (!wp) return 0;
    wchar_t *wlong = make_long_path_alloc(wp);
    free(wp);
    if (!wlong) return 0;
    HANDLE h = CreateFileW(wlong, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | FILE_FLAG_RANDOM_ACCESS, NULL);
    free(wlong);
    return (h == INVALID_HANDLE_VALUE) ? 0 : (uint64_t)(uintptr_t)h;
}

int32_t bsw_file_read_at(uint64_t handle, uint64_t offset, uint8_t *buf, size_t len) {
    if (handle == 0 || !buf || len == 0) return -1;
    HANDLE h = (HANDLE)(uintptr_t)handle;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.Offset = (DWORD)(offset & 0xFFFFFFFFULL);
    ov.OffsetHigh = (DWORD)(offset >> 32);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ov.hEvent) return -1;

    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, (DWORD)len, &got, &ov);
    DWORD err = GetLastError();
    if (!ok && err == ERROR_IO_PENDING) {
        ok = GetOverlappedResult(h, &ov, &got, TRUE);
        err = GetLastError();
    }
    CloseHandle(ov.hEvent);
    if (!ok && err == ERROR_HANDLE_EOF) {
        if (got < len) memset(buf + got, 0, len - got);
        return (int32_t)len;
    }
    return ok ? (int32_t)got : -1;
}

#define BSW_RO_CACHE_CAP 128

typedef struct {
    wchar_t *path;
    HANDLE   hFile;
    LONG     refcnt;
    int      evicted;
    uint64_t last_used;
} BswRoSlot;

static SRWLOCK    g_ro_lock = SRWLOCK_INIT;
static BswRoSlot *g_ro_slots[BSW_RO_CACHE_CAP];
static uint64_t   g_ro_tick = 0;

static BswRoSlot *ro_cache_acquire(const wchar_t *wlong) {
    AcquireSRWLockExclusive(&g_ro_lock);
    uint64_t tick = ++g_ro_tick;
    int free_idx = -1;
    int lru_idx = -1;
    uint64_t lru_tick = (uint64_t)-1;
    for (int i = 0; i < BSW_RO_CACHE_CAP; ++i) {
        BswRoSlot *s = g_ro_slots[i];
        if (!s) {
            if (free_idx < 0) free_idx = i;
            continue;
        }
        if (s->hFile != INVALID_HANDLE_VALUE && _wcsicmp(s->path, wlong) == 0) {
            s->last_used = tick;
            s->refcnt++;
            ReleaseSRWLockExclusive(&g_ro_lock);
            return s;
        }
        if (s->refcnt == 0 && s->last_used < lru_tick) {
            lru_tick = s->last_used;
            lru_idx = i;
        }
    }
    ReleaseSRWLockExclusive(&g_ro_lock);

    HANDLE h = CreateFileW(wlong, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;

    size_t plen = wcslen(wlong);
    BswRoSlot *ns = (BswRoSlot *)calloc(1, sizeof(BswRoSlot));
    wchar_t *pcopy = (wchar_t *)malloc((plen + 1) * sizeof(wchar_t));
    if (!ns || !pcopy) {
        free(ns);
        free(pcopy);
        CloseHandle(h);
        return NULL;
    }
    memcpy(pcopy, wlong, (plen + 1) * sizeof(wchar_t));
    ns->path = pcopy;
    ns->hFile = h;
    ns->refcnt = 1;
    ns->evicted = 0;

    BswRoSlot *to_free = NULL;
    AcquireSRWLockExclusive(&g_ro_lock);
    ns->last_used = ++g_ro_tick;
    int slot_idx = -1;
    lru_idx = -1;
    lru_tick = (uint64_t)-1;
    for (int i = 0; i < BSW_RO_CACHE_CAP; ++i) {
        BswRoSlot *s = g_ro_slots[i];
        if (!s) {
            slot_idx = i;
            break;
        }
        if (s->refcnt == 0 && s->last_used < lru_tick) {
            lru_tick = s->last_used;
            lru_idx = i;
        }
    }
    if (slot_idx < 0 && lru_idx >= 0) {
        to_free = g_ro_slots[lru_idx];
        to_free->evicted = 1;
        slot_idx = lru_idx;
    }
    if (slot_idx >= 0) {
        g_ro_slots[slot_idx] = ns;
    } else {
        ns->evicted = 1;
    }
    ReleaseSRWLockExclusive(&g_ro_lock);

    if (to_free) {
        CloseHandle(to_free->hFile);
        free(to_free->path);
        free(to_free);
    }
    return ns;
}

static void ro_cache_release(BswRoSlot *s) {
    if (!s) return;
    int destroy = 0;
    AcquireSRWLockExclusive(&g_ro_lock);
    s->refcnt--;
    if (s->evicted && s->refcnt == 0) destroy = 1;
    ReleaseSRWLockExclusive(&g_ro_lock);
    if (destroy) {
        CloseHandle(s->hFile);
        free(s->path);
        free(s);
    }
}

#define BSW_EV_POOL_CAP 16
static SRWLOCK g_ev_pool_lock = SRWLOCK_INIT;
static HANDLE  g_ev_pool[BSW_EV_POOL_CAP];
static int     g_ev_pool_cnt = 0;

static HANDLE ev_pool_acquire(void) {
    HANDLE h = NULL;
    AcquireSRWLockExclusive(&g_ev_pool_lock);
    if (g_ev_pool_cnt > 0) {
        h = g_ev_pool[--g_ev_pool_cnt];
    }
    ReleaseSRWLockExclusive(&g_ev_pool_lock);
    if (!h) h = CreateEventW(NULL, TRUE, FALSE, NULL);
    else ResetEvent(h);
    return h;
}

static void ev_pool_release(HANDLE h) {
    if (!h) return;
    AcquireSRWLockExclusive(&g_ev_pool_lock);
    if (g_ev_pool_cnt < BSW_EV_POOL_CAP) {
        g_ev_pool[g_ev_pool_cnt++] = h;
        h = NULL;
    }
    ReleaseSRWLockExclusive(&g_ev_pool_lock);
    if (h) CloseHandle(h);
}

int32_t bsw_read_path_at(const uint8_t *path, size_t path_len, uint64_t offset, uint8_t *buf, size_t len) {
    if (!path || path_len == 0 || !buf) return -1;
    if (len == 0) return 0;
    wchar_t *wp = utf8_to_wide_alloc(path, path_len);
    if (!wp) return -1;
    wchar_t *wlong = make_long_path_alloc(wp);
    free(wp);
    if (!wlong) return -1;

    BswRoSlot *slot = ro_cache_acquire(wlong);
    free(wlong);
    if (!slot) return -1;

    HANDLE hEv = ev_pool_acquire();
    if (!hEv) {
        ro_cache_release(slot);
        return -1;
    }

    size_t done = 0;
    int ok_all = 1;
    while (done < len) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        uint64_t cur = offset + (uint64_t)done;
        ov.Offset = (DWORD)(cur & 0xFFFFFFFFULL);
        ov.OffsetHigh = (DWORD)(cur >> 32);
        ov.hEvent = hEv;
        ResetEvent(hEv);

        DWORD want = (len - done > 0x1000000U) ? 0x1000000U : (DWORD)(len - done);
        DWORD got = 0;
        BOOL ok = ReadFile(slot->hFile, buf + done, want, NULL, &ov);
        DWORD err = GetLastError();
        if (!ok) {
            if (err == ERROR_IO_PENDING) {
                ok = GetOverlappedResult(slot->hFile, &ov, &got, TRUE);
                err = GetLastError();
            }
        } else {
            ok = GetOverlappedResult(slot->hFile, &ov, &got, FALSE);
            err = GetLastError();
        }
        if (!ok && err == ERROR_HANDLE_EOF) {
            done += (size_t)got;
            if (done < len) memset(buf + done, 0, len - done);
            done = len;
            break;
        }
        if (!ok) {
            ok_all = 0;
            break;
        }
        if (got == 0) {
            if (done < len) memset(buf + done, 0, len - done);
            done = len;
            break;
        }
        done += (size_t)got;
    }
    ev_pool_release(hEv);
    ro_cache_release(slot);
    return ok_all ? (int32_t)done : -1;
}

int32_t bsw_file_write_at(uint64_t handle, uint64_t offset, const uint8_t *data, size_t len) {
    if (handle == 0 || !data || len == 0) return -1;
    HANDLE h = (HANDLE)(uintptr_t)handle;
    LARGE_INTEGER pos;
    pos.QuadPart = (LONGLONG)offset;
    if (!SetFilePointerEx(h, pos, NULL, FILE_BEGIN)) return -1;
    DWORD wr = 0;
    return WriteFile(h, data, (DWORD)len, &wr, NULL) ? (int32_t)wr : -1;
}

uint64_t bsw_file_size(uint64_t handle) {
    if (handle == 0) return 0;
    LARGE_INTEGER sz;
    sz.QuadPart = 0;
    if (!GetFileSizeEx((HANDLE)(uintptr_t)handle, &sz)) return 0;
    return (uint64_t)sz.QuadPart;
}

int32_t bsw_file_truncate(uint64_t handle, uint64_t new_size) {
    if (handle == 0) return -1;
    HANDLE h = (HANDLE)(uintptr_t)handle;
    LARGE_INTEGER pos;
    pos.QuadPart = (LONGLONG)new_size;
    if (!SetFilePointerEx(h, pos, NULL, FILE_BEGIN)) return -1;
    return SetEndOfFile(h) ? 0 : -1;
}

int32_t bsw_file_flush(uint64_t handle) {
    if (handle == 0) return -1;
    return FlushFileBuffers((HANDLE)(uintptr_t)handle) ? 0 : -1;
}

int32_t bsw_file_close(uint64_t handle) {
    if (handle == 0) return -1;
    return CloseHandle((HANDLE)(uintptr_t)handle) ? 0 : -1;
}

// =============================================================================
// Registry
// =============================================================================

static int32_t reg_read_hive_str(HKEY hive, const uint8_t *subkey, size_t sub_len, const uint8_t *name, size_t name_len, uint8_t *out, size_t out_len) {
    wchar_t *ws = utf8_to_wide_alloc(subkey, sub_len);
    wchar_t *wn = utf8_to_wide_alloc(name, name_len);
    if (!ws || !wn) { free(ws); free(wn); return -1; }
    wchar_t buf[1024] = {0};
    DWORD cb = sizeof(buf);
    LSTATUS st = RegGetValueW(hive, ws, wn, RRF_RT_REG_SZ, NULL, buf, &cb);
    free(ws); free(wn);
    if (st != ERROR_SUCCESS || buf[0] == L'\0') return -1;
    return wide_to_utf8_buf(buf, out, out_len);
}

int32_t bsw_reg_read_str(const uint8_t *subkey, size_t sub_len, const uint8_t *name, size_t name_len, uint8_t *out, size_t out_len) {
    return reg_read_hive_str(HKEY_CURRENT_USER, subkey, sub_len, name, name_len, out, out_len);
}

int32_t bsw_reg_read_hklm_str(const uint8_t *subkey, size_t sub_len, const uint8_t *name, size_t name_len, uint8_t *out, size_t out_len) {
    return reg_read_hive_str(HKEY_LOCAL_MACHINE, subkey, sub_len, name, name_len, out, out_len);
}

int32_t bsw_reg_write_str(const uint8_t *subkey, size_t sub_len, const uint8_t *name, size_t name_len, const uint8_t *val, size_t val_len) {
    wchar_t *ws = utf8_to_wide_alloc(subkey, sub_len);
    wchar_t *wn = utf8_to_wide_alloc(name, name_len);
    wchar_t *wv = utf8_to_wide_alloc(val, val_len);
    if (!ws || !wn || !wv) { free(ws); free(wn); free(wv); return -1; }
    HKEY hk = NULL;
    int32_t rc = -1;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, ws, 0, NULL, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        DWORD cb = (DWORD)((wcslen(wv) + 1) * sizeof(wchar_t));
        if (RegSetValueExW(hk, wn, 0, REG_SZ, (const BYTE *)wv, cb) == ERROR_SUCCESS) rc = 0;
        RegCloseKey(hk);
    }
    free(ws); free(wn); free(wv);
    return rc;
}

int32_t bsw_reg_delete_val(const uint8_t *subkey, size_t sub_len, const uint8_t *name, size_t name_len) {
    wchar_t *ws = utf8_to_wide_alloc(subkey, sub_len);
    wchar_t *wn = utf8_to_wide_alloc(name, name_len);
    if (!ws || !wn) { free(ws); free(wn); return -1; }
    HKEY hk = NULL;
    int32_t rc = -1;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, ws, 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
        rc = (RegDeleteValueW(hk, wn) == ERROR_SUCCESS) ? 0 : -1;
        RegCloseKey(hk);
    }
    free(ws); free(wn);
    return rc;
}

int32_t bsw_reg_read_dword(const uint8_t *subkey, size_t sub_len, const uint8_t *name, size_t name_len, uint32_t *val_out, size_t val_len) {
    wchar_t *ws = utf8_to_wide_alloc(subkey, sub_len);
    wchar_t *wn = utf8_to_wide_alloc(name, name_len);
    if (!ws || !wn) { free(ws); free(wn); return -1; }
    DWORD v = 0, cb = sizeof(v);
    LSTATUS st = RegGetValueW(HKEY_CURRENT_USER, ws, wn, RRF_RT_REG_DWORD, NULL, &v, &cb);
    free(ws); free(wn);
    if (st != ERROR_SUCCESS) return -1;
    if (val_out && val_len > 0) *val_out = v;
    return 0;
}

int32_t bsw_reg_write_dword(const uint8_t *subkey, size_t sub_len, const uint8_t *name, size_t name_len, uint32_t val) {
    wchar_t *ws = utf8_to_wide_alloc(subkey, sub_len);
    wchar_t *wn = utf8_to_wide_alloc(name, name_len);
    if (!ws || !wn) { free(ws); free(wn); return -1; }
    HKEY hk = NULL;
    int32_t rc = -1;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, ws, 0, NULL, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        DWORD v = val;
        if (RegSetValueExW(hk, wn, 0, REG_DWORD, (const BYTE *)&v, sizeof(v)) == ERROR_SUCCESS) rc = 0;
        RegCloseKey(hk);
    }
    free(ws); free(wn);
    return rc;
}

// =============================================================================
// Shell, Clipboard, Processes, Events, Scripts, Dialogs
// =============================================================================

int32_t bsw_clipboard_set(const uint8_t *text, size_t len) {
    wchar_t *wt = utf8_to_wide_alloc(text, len);
    if (!wt) return -1;
    size_t bytes = (wcslen(wt) + 1) * sizeof(wchar_t);
    int32_t rc = -1;
    if (OpenClipboard(NULL)) {
        EmptyClipboard();
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if (hg) {
            void *dst = GlobalLock(hg);
            if (dst) {
                memcpy(dst, wt, bytes);
                GlobalUnlock(hg);
                if (SetClipboardData(CF_UNICODETEXT, hg)) rc = 0;
                else GlobalFree(hg);
            } else {
                GlobalFree(hg);
            }
        }
        CloseClipboard();
    }
    free(wt);
    return rc;
}

int32_t bsw_open_url_or_path(const uint8_t *target, size_t len) {
    wchar_t *wt = utf8_to_wide_alloc(target, len);
    if (!wt) return -1;
    HINSTANCE res = ShellExecuteW(NULL, L"open", wt, NULL, NULL, SW_SHOWNORMAL);
    free(wt);
    return ((INT_PTR)res > 32) ? 0 : -1;
}

uint32_t bsw_launch_game_exe_pid(const uint8_t *exe_path, size_t exe_len,
                                 const uint8_t *work_dir, size_t work_len,
                                 const uint8_t *steam_appid, size_t appid_len) {
    wchar_t *wexe = utf8_to_wide_alloc(exe_path, exe_len);
    wchar_t *wdir = (work_len > 0) ? utf8_to_wide_alloc(work_dir, work_len) : NULL;
    wchar_t *wapp = (appid_len > 0) ? utf8_to_wide_alloc(steam_appid, appid_len) : NULL;
    if (!wexe) { free(wdir); free(wapp); return 0; }

    if (wapp && wapp[0]) {
        SetEnvironmentVariableW(L"SteamAppId", wapp);
        SetEnvironmentVariableW(L"SteamGameId", wapp);
    }

    size_t cl = wcslen(wexe) + 4;
    wchar_t *cmd = (wchar_t *)malloc(cl * sizeof(wchar_t));
    if (!cmd) { free(wexe); free(wdir); free(wapp); return 0; }
    swprintf(cmd, cl, L"\"%ls\"", wexe);

    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    uint32_t pid = 0;
    BOOL ok = CreateProcessW(wexe, cmd, NULL, NULL, FALSE, 0, NULL, wdir, &si, &pi);
    if (ok) {
        pid = (uint32_t)pi.dwProcessId;
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    free(cmd);
    free(wexe);
    free(wdir);
    free(wapp);
    return ok ? pid : 0;
}

int32_t bsw_launch_game_exe(const uint8_t *exe_path, size_t exe_len,
                            const uint8_t *work_dir, size_t work_len,
                            const uint8_t *steam_appid, size_t appid_len) {
    return (bsw_launch_game_exe_pid(exe_path, exe_len, work_dir, work_len, steam_appid, appid_len) != 0) ? 0 : -1;
}

uint32_t bsw_launch_detached_proxy(const uint8_t *host_ip, size_t ip_len,
                                   const uint8_t *overlay_dir, size_t ov_len,
                                   const uint8_t *iqn, size_t iqn_len,
                                   uint16_t port,
                                   const uint8_t *stop_ev, size_t ev_len) {
    wchar_t exe[4096] = {0};
    if (GetModuleFileNameW(NULL, exe, 4096) == 0) return 0;
    wchar_t *wip = utf8_to_wide_alloc(host_ip, ip_len);
    wchar_t *wov = utf8_to_wide_alloc(overlay_dir, ov_len);
    wchar_t *wiqn = utf8_to_wide_alloc(iqn, iqn_len);
    wchar_t *wev = utf8_to_wide_alloc(stop_ev, ev_len);
    if (!wip || !wov || !wiqn || !wev) {
        free(wip); free(wov); free(wiqn); free(wev);
        return 0;
    }
    ensure_parent_dirs_w(wov);

    wchar_t params[4096];
    swprintf(params, 4096, L"--iscsi-proxy \"%ls\" \"%ls\" \"%ls\" %u \"%ls\"", wip, wov, wiqn, (unsigned)port, wev);
    wchar_t cmd[8192];
    swprintf(cmd, 8192, L"\"%ls\" %ls", exe, params);

    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    uint32_t pid = 0;
    if (CreateProcessW(exe, cmd, NULL, NULL, FALSE, DETACHED_PROCESS | CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        pid = (uint32_t)pi.dwProcessId;
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else if (GetLastError() == ERROR_ELEVATION_REQUIRED) {
        SHELLEXECUTEINFOW sei;
        memset(&sei, 0, sizeof(sei));
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = L"runas";
        sei.lpFile = exe;
        sei.lpParameters = params;
        sei.nShow = SW_HIDE;
        if (ShellExecuteExW(&sei) && sei.hProcess) {
            pid = (uint32_t)GetProcessId(sei.hProcess);
            CloseHandle(sei.hProcess);
        }
    }
    free(wip); free(wov); free(wiqn); free(wev);
    return pid;
}

int32_t bsw_is_pid_alive(uint32_t pid) {
    if (pid == 0) return 0;
    HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!h) return (GetLastError() == ERROR_ACCESS_DENIED) ? 1 : 0;
    DWORD w = WaitForSingleObject(h, 0);
    CloseHandle(h);
    return (w == WAIT_TIMEOUT) ? 1 : 0;
}

int32_t bsw_wait_pid(uint32_t pid, uint32_t timeout_ms) {
    if (pid == 0) return 0;
    HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!h) return 0;
    DWORD w = WaitForSingleObject(h, timeout_ms);
    CloseHandle(h);
    return (w == WAIT_OBJECT_0) ? 0 : -1;
}

int32_t bsw_find_running_games(const uint8_t *game_dir, size_t dir_len, uint8_t *out, size_t out_len) {
    if (!out || out_len < 2) return -1;
    wchar_t *wdir = utf8_to_wide_alloc(game_dir, dir_len);
    if (!wdir || !wdir[0]) { free(wdir); return -1; }
    size_t dlen = wcslen(wdir);

    JBuf jb;
    jb_init(&jb, out, out_len);
    jb_byte(&jb, '[');
    int first = 1;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe;
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                if (!hp) continue;
                wchar_t pbuf[2048] = {0};
                DWORD plen = 2048;
                if (QueryFullProcessImageNameW(hp, 0, pbuf, &plen) && plen >= dlen &&
                    _wcsnicmp(pbuf, wdir, dlen) == 0) {
                    if (!first) jb_byte(&jb, ',');
                    first = 0;
                    jb_str(&jb, "{\"pid\":");
                    jb_u64(&jb, (uint64_t)pe.th32ProcessID);
                    jb_str(&jb, ",\"exe\":");
                    jb_json_esc_wide(&jb, pbuf);
                    jb_byte(&jb, '}');
                }
                CloseHandle(hp);
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
    free(wdir);
    jb_byte(&jb, ']');
    return jb.overflow ? -1 : (int32_t)jb.pos;
}

typedef struct {
    DWORD pid;
    int sent;
} CloseCtx;

static BOOL CALLBACK enum_close_cb(HWND hwnd, LPARAM lp) {
    CloseCtx *ctx = (CloseCtx *)lp;
    DWORD wpid = 0;
    GetWindowThreadProcessId(hwnd, &wpid);
    if (wpid == ctx->pid && IsWindowVisible(hwnd)) {
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
        ctx->sent++;
    }
    return TRUE;
}

int32_t bsw_close_pid_graceful(uint32_t pid) {
    CloseCtx ctx = { pid, 0 };
    EnumWindows(enum_close_cb, (LPARAM)&ctx);
    return ctx.sent;
}

uint64_t bsw_create_event(const uint8_t *name, size_t name_len) {
    wchar_t *wn = utf8_to_wide_alloc(name, name_len);
    if (!wn) return 0;
    HANDLE h = CreateEventW(NULL, TRUE, FALSE, wn);
    free(wn);
    return h ? (uint64_t)(uintptr_t)h : 0;
}

int32_t bsw_open_and_signal_event(const uint8_t *name, size_t name_len) {
    wchar_t *wn = utf8_to_wide_alloc(name, name_len);
    if (!wn) return -1;
    HANDLE h = OpenEventW(EVENT_MODIFY_STATE, FALSE, wn);
    free(wn);
    if (!h) return -1;
    BOOL ok = SetEvent(h);
    CloseHandle(h);
    return ok ? 0 : -1;
}

int32_t bsw_event_is_signaled(uint64_t handle) {
    if (handle == 0) return 0;
    return (WaitForSingleObject((HANDLE)(uintptr_t)handle, 0) == WAIT_OBJECT_0) ? 1 : 0;
}

int32_t bsw_close_event(uint64_t handle) {
    if (handle == 0) return -1;
    return CloseHandle((HANDLE)(uintptr_t)handle) ? 0 : -1;
}

uint64_t bsw_sem_create(int32_t initial_count, int32_t max_count) {
    if (max_count <= 0) max_count = 1024;
    if (initial_count < 0) initial_count = 0;
    HANDLE h = CreateSemaphoreW(NULL, (LONG)initial_count, (LONG)max_count, NULL);
    return h ? (uint64_t)(uintptr_t)h : 0ULL;
}

void bsw_sem_post(uint64_t handle, int32_t count) {
    if (handle == 0 || count <= 0) return;
    ReleaseSemaphore((HANDLE)(uintptr_t)handle, (LONG)count, NULL);
}

int32_t bsw_sem_wait(uint64_t handle, uint32_t timeout_ms) {
    if (handle == 0) return -1;
    DWORD w = WaitForSingleObject((HANDLE)(uintptr_t)handle, timeout_ms);
    if (w == WAIT_OBJECT_0) return 1;
    if (w == WAIT_TIMEOUT) return 0;
    return -1;
}

void bsw_sem_close(uint64_t handle) {
    if (handle == 0) return;
    CloseHandle((HANDLE)(uintptr_t)handle);
}

static int run_hidden_capture(wchar_t *cmdline, uint8_t *out, size_t out_len, DWORD *exit_code_out) {
    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;
    HANDLE hRead = NULL, hWrite = NULL;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return -1;
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessW(NULL, cmdline, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CloseHandle(hWrite);
    if (!ok) {
        CloseHandle(hRead);
        return -1;
    }

    size_t pos = 0;
    DWORD rd = 0;
    uint8_t tmp[1024];
    while (ReadFile(hRead, tmp, sizeof(tmp), &rd, NULL) && rd > 0) {
        if (out && out_len > 0 && pos < out_len) {
            size_t room = out_len - pos;
            size_t copy = (rd < room) ? rd : room;
            memcpy(out + pos, tmp, copy);
            pos += copy;
        }
    }
    WaitForSingleObject(pi.hProcess, 60000);
    DWORD ec = 0;
    GetExitCodeProcess(pi.hProcess, &ec);
    if (exit_code_out) *exit_code_out = ec;
    CloseHandle(hRead);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)pos;
}

static volatile LONG g_tmp_seq = 0;

int32_t bsw_is_elevated(void) {
    return is_elevated_token();
}

int32_t bsw_relaunch_elevated(void) {
    wchar_t exe[MAX_PATH * 2];
    DWORD n = GetModuleFileNameW(NULL, exe, (DWORD)(sizeof(exe) / sizeof(exe[0])));
    if (n == 0 || n >= (DWORD)(sizeof(exe) / sizeof(exe[0]))) return -1;

    wchar_t dir[MAX_PATH * 2];
    wcscpy(dir, exe);
    wchar_t *slash = wcsrchr(dir, L'\\');
    if (slash) *slash = L'\0';

    const wchar_t *cmdline = GetCommandLineW();
    const wchar_t *args = L"";
    if (cmdline) {
        if (cmdline[0] == L'"') {
            const wchar_t *endq = wcschr(cmdline + 1, L'"');
            args = endq ? (endq + 1) : L"";
        } else {
            const wchar_t *sp = wcschr(cmdline, L' ');
            args = sp ? sp : L"";
        }
        while (*args == L' ') args++;
    }

    size_t cap = wcslen(args) + 32;
    wchar_t *params = (wchar_t *)calloc(cap, sizeof(wchar_t));
    if (!params) return -2;
    if (args[0] != L'\0') {
        swprintf(params, cap, L"%ls --uac-retry", args);
    } else {
        wcscpy(params, L"--uac-retry");
    }

    SHELLEXECUTEINFOW sei;
    memset(&sei, 0, sizeof(sei));
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOASYNC;
    sei.lpVerb = L"runas";
    sei.lpFile = exe;
    sei.lpParameters = params;
    sei.lpDirectory = (dir[0] != L'\0') ? dir : NULL;
    sei.nShow = SW_SHOWNORMAL;

    BOOL ok = ShellExecuteExW(&sei);
    DWORD err = ok ? 0 : GetLastError();
    free(params);
    if (!ok) {
        return (err == ERROR_CANCELLED) ? 1 : -3;
    }
    return 0;
}

void bsw_msgbox_error(const uint8_t *title, size_t title_len, const uint8_t *msg, size_t msg_len) {
    wchar_t *wt = utf8_to_wide_alloc(title, title_len);
    wchar_t *wm = utf8_to_wide_alloc(msg, msg_len);
    MessageBoxW(NULL, wm ? wm : L"Administrator privileges are required.", wt ? wt : L"LanHare", MB_OK | MB_ICONERROR);
    free(wt);
    free(wm);
}

int32_t bsw_run_ps_hidden(const uint8_t *script, size_t script_len, int32_t elevated, uint8_t *out, size_t out_len) {
    wchar_t tmpdir[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpdir);
    wchar_t path[MAX_PATH] = {0};
    wchar_t log_path[MAX_PATH] = {0};
    LONG seq = InterlockedIncrement(&g_tmp_seq);
    uint64_t tick = (uint64_t)GetTickCount64();
    DWORD my_pid = GetCurrentProcessId();
    swprintf(path, MAX_PATH, L"%lsbshare_%llu_%lu_%ld.ps1", tmpdir, (unsigned long long)tick, (unsigned long)my_pid, (long)seq);
    swprintf(log_path, MAX_PATH, L"%lsbshare_%llu_%lu_%ld.log", tmpdir, (unsigned long long)tick, (unsigned long)my_pid, (long)seq);

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
    if (hf == INVALID_HANDLE_VALUE) return -3;
    DWORD wr = 0;
    WriteFile(hf, script, (DWORD)script_len, &wr, NULL);
    CloseHandle(hf);

    wchar_t sysdir[MAX_PATH] = {0};
    wchar_t ps_exe[MAX_PATH + 64] = {0};
    if (GetSystemDirectoryW(sysdir, MAX_PATH) > 0) {
        swprintf(ps_exe, MAX_PATH + 64, L"%ls\\WindowsPowerShell\\v1.0\\powershell.exe", sysdir);
    } else {
        wcscpy(ps_exe, L"powershell.exe");
    }

    int32_t rc = -3;
    if (elevated && !is_elevated_token()) {
        wchar_t params[MAX_PATH + 80];
        swprintf(params, MAX_PATH + 80, L"-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"%ls\"", path);
        SHELLEXECUTEINFOW sei;
        memset(&sei, 0, sizeof(sei));
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = L"runas";
        sei.lpFile = ps_exe;
        sei.lpParameters = params;
        sei.nShow = SW_HIDE;
        if (ShellExecuteExW(&sei) && sei.hProcess) {
            DWORD w = WaitForSingleObject(sei.hProcess, 60000);
            DWORD ec = 1;
            if (w == WAIT_OBJECT_0) {
                GetExitCodeProcess(sei.hProcess, &ec);
                rc = (ec == 0) ? 0 : -1;
            } else {
                TerminateProcess(sei.hProcess, 1);
                WaitForSingleObject(sei.hProcess, 2000);
                rc = -2;
            }
            CloseHandle(sei.hProcess);
        } else {
            rc = -3;
        }
    } else if (elevated) {
        // Redirect stdout+stderr to a temp file (never blocks like a pipe) so failures expose exact diagnostics.
        SECURITY_ATTRIBUTES sa;
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = NULL;
        sa.bInheritHandle = TRUE;
        HANDLE hLog = CreateFileW(log_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);

        wchar_t cmd[MAX_PATH + 180];
        swprintf(cmd, MAX_PATH + 180, L"\"%ls\" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"%ls\"", ps_exe, path);
        STARTUPINFOW si;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        if (hLog != INVALID_HANDLE_VALUE) {
            si.dwFlags |= STARTF_USESTDHANDLES;
            si.hStdInput = NULL;
            si.hStdOutput = hLog;
            si.hStdError = hLog;
        }
        PROCESS_INFORMATION pi;
        memset(&pi, 0, sizeof(pi));
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, (hLog != INVALID_HANDLE_VALUE) ? TRUE : FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
        if (hLog != INVALID_HANDLE_VALUE) CloseHandle(hLog);
        if (ok) {
            DWORD w = WaitForSingleObject(pi.hProcess, 60000);
            DWORD ec = 1;
            if (w == WAIT_OBJECT_0) {
                GetExitCodeProcess(pi.hProcess, &ec);
                rc = (ec == 0) ? 0 : -1;
            } else {
                TerminateProcess(pi.hProcess, 1);
                WaitForSingleObject(pi.hProcess, 2000);
                rc = -2;
            }
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else {
            rc = -3;
        }
        if (out && out_len > 0) {
            HANDLE hRd = CreateFileW(log_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hRd != INVALID_HANDLE_VALUE) {
                DWORD got = 0;
                (void)ReadFile(hRd, out, (DWORD)out_len, &got, NULL);
                CloseHandle(hRd);
            }
        }
        DeleteFileW(log_path);
    } else {
        wchar_t cmd[MAX_PATH + 180];
        swprintf(cmd, MAX_PATH + 180, L"\"%ls\" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"%ls\"", ps_exe, path);
        DWORD ec = 1;
        int n = run_hidden_capture(cmd, out, out_len, &ec);
        rc = (n >= 0) ? (int32_t)n : -1;
    }
    DeleteFileW(path);
    return rc;
}

int32_t bsw_run_diskpart(const uint8_t *script, size_t script_len, uint8_t *err_out, size_t err_cap) {
    wchar_t tmpdir[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpdir);
    wchar_t path[MAX_PATH] = {0};
    LONG seq = InterlockedIncrement(&g_tmp_seq);
    swprintf(path, MAX_PATH, L"%lsbshare_dp_%llu_%lu_%ld.txt", tmpdir, (unsigned long long)GetTickCount64(), (unsigned long)GetCurrentProcessId(), (long)seq);
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
    if (hf == INVALID_HANDLE_VALUE) return -1;
    DWORD wr = 0;
    WriteFile(hf, script, (DWORD)script_len, &wr, NULL);
    CloseHandle(hf);

    wchar_t cmd[MAX_PATH + 64];
    swprintf(cmd, MAX_PATH + 64, L"diskpart.exe /s \"%ls\"", path);
    DWORD ec = 1;
    int n = run_hidden_capture(cmd, err_out, err_cap, &ec);
    DeleteFileW(path);
    if (ec == 0) return 0;
    return (n > 0) ? -(n + 1) : -1;
}

int32_t bsw_pick_folder(const uint8_t *title, size_t title_len, uint8_t *out, size_t out_len) {
    wchar_t *wtitle = utf8_to_wide_alloc(title, title_len);
    BROWSEINFOW bi;
    memset(&bi, 0, sizeof(bi));
    bi.lpszTitle = wtitle ? wtitle : L"Select Folder";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX;
    LPITEMIDLIST pidl = SHBrowseForFolderW(&bi);
    free(wtitle);
    if (!pidl) return 0;
    wchar_t path[MAX_PATH] = {0};
    BOOL ok = SHGetPathFromIDListW(pidl, path);
    CoTaskMemFree(pidl);
    if (!ok || !path[0]) return 0;
    return wide_to_utf8_buf(path, out, out_len);
}

int32_t bsw_pick_file_in_dir(
    const uint8_t *title, size_t title_len,
    const uint8_t *filter_ext, size_t ext_len,
    const uint8_t *init_dir, size_t dir_len,
    uint8_t *out, size_t out_len
) {
    wchar_t *wtitle = utf8_to_wide_alloc(title, title_len);
    wchar_t *wext = utf8_to_wide_alloc(filter_ext, ext_len);
    wchar_t *winit = (init_dir && dir_len > 0) ? utf8_to_wide_alloc(init_dir, dir_len) : NULL;
    if (winit) {
        size_t wlen = wcslen(winit);
        for (size_t i = 0; i < wlen; i++) {
            if (winit[i] == L'/') winit[i] = L'\\';
        }
        while (wlen > 3 && winit[wlen - 1] == L'\\') {
            winit[--wlen] = L'\0';
        }
        DWORD attr = GetFileAttributesW(winit);
        if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            free(winit);
            winit = NULL;
        }
    }

    // Use modern IFileOpenDialog with SetFolder() so Windows ALWAYS opens in the game's
    // root folder instead of overriding lpstrInitialDir with the process's last-visited MRU.
    HRESULT hr_co = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    IFileOpenDialog *dlg = NULL;
    HRESULT hr_dlg = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&dlg);
    if (SUCCEEDED(hr_dlg) && dlg) {
        int32_t res_len = 0;
        DWORD opts = 0;
        if (SUCCEEDED(IFileOpenDialog_GetOptions(dlg, &opts))) {
            IFileOpenDialog_SetOptions(dlg, opts | FOS_FILEMUSTEXIST | FOS_PATHMUSTEXIST | FOS_FORCEFILESYSTEM | FOS_NOCHANGEDIR);
        }
        IFileOpenDialog_SetTitle(dlg, wtitle ? wtitle : L"Select File");

        wchar_t spec_label[128];
        if (wext && wext[0]) {
            swprintf(spec_label, 128, L"Files (%ls)", wext);
            COMDLG_FILTERSPEC specs[2] = {
                { spec_label, wext },
                { L"All Files (*.*)", L"*.*" },
            };
            IFileOpenDialog_SetFileTypes(dlg, 2, specs);
            IFileOpenDialog_SetFileTypeIndex(dlg, 1);
        } else {
            COMDLG_FILTERSPEC specs[1] = {
                { L"All Files (*.*)", L"*.*" },
            };
            IFileOpenDialog_SetFileTypes(dlg, 1, specs);
            IFileOpenDialog_SetFileTypeIndex(dlg, 1);
        }

        if (winit && winit[0]) {
            IShellItem *psi = NULL;
            if (SUCCEEDED(SHCreateItemFromParsingName(winit, NULL, &IID_IShellItem, (void **)&psi)) && psi) {
                IFileOpenDialog_SetFolder(dlg, psi);
                IShellItem_Release(psi);
            }
        }

        if (SUCCEEDED(IFileOpenDialog_Show(dlg, GetActiveWindow()))) {
            IShellItem *item = NULL;
            if (SUCCEEDED(IFileOpenDialog_GetResult(dlg, &item)) && item) {
                PWSTR path = NULL;
                if (SUCCEEDED(IShellItem_GetDisplayName(item, SIGDN_FILESYSPATH, &path)) && path) {
                    res_len = wide_to_utf8_buf(path, out, out_len);
                    CoTaskMemFree(path);
                }
                IShellItem_Release(item);
            }
        }
        IFileOpenDialog_Release(dlg);
        if (hr_co == S_OK || hr_co == S_FALSE) CoUninitialize();
        free(wtitle);
        free(wext);
        free(winit);
        return res_len;
    }
    if (hr_co == S_OK || hr_co == S_FALSE) CoUninitialize();

    // Fallback to legacy GetOpenFileNameW only if COM dialog creation fails
    wchar_t filter[256];
    memset(filter, 0, sizeof(filter));
    if (wext && wext[0]) {
        wchar_t *p = filter;
        int n1 = swprintf(p, 120, L"Files (%ls)", wext);
        p += n1 + 1;
        int n2 = swprintf(p, 80, L"%ls", wext);
        p += n2 + 1;
        wcscpy(p, L"All Files (*.*)");
        p += wcslen(p) + 1;
        wcscpy(p, L"*.*");
    } else {
        wcscpy(filter, L"All Files (*.*)");
        wcscpy(filter + 16, L"*.*");
    }

    wchar_t fbuf[MAX_PATH] = {0};
    OPENFILENAMEW ofn;
    memset(&ofn, 0, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = fbuf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrInitialDir = winit;
    ofn.lpstrTitle = wtitle ? wtitle : L"Select File";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    BOOL ok = GetOpenFileNameW(&ofn);
    free(wtitle);
    free(wext);
    free(winit);
    if (!ok) return 0;
    return wide_to_utf8_buf(fbuf, out, out_len);
}

int32_t bsw_pick_file(const uint8_t *title, size_t title_len, const uint8_t *filter_ext, size_t ext_len, uint8_t *out, size_t out_len) {
    return bsw_pick_file_in_dir(title, title_len, filter_ext, ext_len, NULL, 0, out, out_len);
}

int32_t bsw_notify_drive_change(int32_t added, const uint8_t *root_path, size_t len) {
    wchar_t *wr = utf8_to_wide_alloc(root_path, len);
    if (!wr) return -1;
    SHChangeNotify(added ? SHCNE_DRIVEADD : SHCNE_DRIVEREMOVED, SHCNF_PATHW, wr, NULL);
    free(wr);
    return 0;
}

int32_t bsw_notify_assoc_changed(void) {
    // Avoid SHCNE_ASSOCCHANGED: it forces Explorer to synchronously re-probe every drive/icon
    // and can deadlock the shell while an iSCSI disk is mounting or tearing down.
    return 0;
}

extern void *ui_win_hwnd_for_host(uint64_t host);

extern uint32_t blood_win_set_titlebar(
    void *hwnd,
    float height_pt,
    uint32_t flags,
    const float *client_rects_xywh,
    uint32_t rect_count
);

extern uint32_t blood_win_set_window_icon(
    void *hwnd,
    const uint8_t *rgba,
    uint32_t w,
    uint32_t h
);

static int hare_point_in_poly(float px, float py) {
    static const float vx[16] = {
        7.0f, 13.0f, 4.0f, 12.0f, 24.0f, 18.0f, 28.0f, 26.0f,
        33.0f, 37.0f, 31.0f, 25.0f, 20.0f, 11.0f, 6.0f, 2.0f
    };
    static const float vy[16] = {
        29.0f, 21.0f, 22.0f, 14.0f, 13.0f, 4.0f, 11.0f, 1.0f,
        13.0f, 18.0f, 22.0f, 21.0f, 27.0f, 30.0f, 34.0f, 34.0f
    };
    int inside = 0;
    for (int i = 0, j = 15; i < 16; j = i++) {
        if (((vy[i] > py) != (vy[j] > py)) &&
            (px < (vx[j] - vx[i]) * (py - vy[i]) / (vy[j] - vy[i]) + vx[i])) {
            inside = !inside;
        }
    }
    return inside;
}

int32_t bsw_set_lanhare_icon(uint64_t host_handle) {
    if (host_handle == 0) return 0;
    void *hwnd = ui_win_hwnd_for_host(host_handle);
    if (!hwnd) return 0;
    const uint32_t sz = 64u;
    uint8_t rgba[64u * 64u * 4u];
    // Original LanHare obsidian rounded-square badge + exact lavender SVG hare silhouette
    for (uint32_t y = 0; y < sz; y++) {
        for (uint32_t x = 0; x < sz; x++) {
            float bg_a = 0.0f;
            float r_acc = 0.0f, g_acc = 0.0f, b_acc = 0.0f;
            for (int sy = 0; sy < 4; sy++) {
                for (int sx = 0; sx < 4; sx++) {
                    float fx = (float)x + ((float)sx + 0.5f) * 0.25f;
                    float fy = (float)y + ((float)sy + 0.5f) * 0.25f;
                    // Rounded rect radius 14px in 64x64
                    float dx = (fx < 14.0f) ? (14.0f - fx) : ((fx > 50.0f) ? (fx - 50.0f) : 0.0f);
                    float dy = (fy < 14.0f) ? (14.0f - fy) : ((fy > 50.0f) ? (fy - 50.0f) : 0.0f);
                    if (dx * dx + dy * dy <= 14.0f * 14.0f) {
                        bg_a += 1.0f;
                        // Map inner [6..58] -> SVG [0..40]
                        float ux = (fx - 6.0f) * (40.0f / 52.0f);
                        float uy = (fy - 6.0f) * (40.0f / 52.0f);
                        float ex = ux - 31.0f;
                        float ey = uy - 16.0f;
                        int in_hare = hare_point_in_poly(ux, uy) && (ex * ex + ey * ey > 1.25f * 1.25f);
                        if (in_hare) {
                            r_acc += 255.0f; g_acc += 94.0f; b_acc += 108.0f; // #FF5E6C
                        } else {
                            r_acc += 24.0f; g_acc += 21.0f; b_acc += 24.0f;    // #181518
                        }
                    }
                }
            }
            size_t idx = ((size_t)y * sz + x) * 4u;
            if (bg_a > 0.0f) {
                rgba[idx + 0u] = (uint8_t)(r_acc / bg_a);
                rgba[idx + 1u] = (uint8_t)(g_acc / bg_a);
                rgba[idx + 2u] = (uint8_t)(b_acc / bg_a);
                rgba[idx + 3u] = (uint8_t)((bg_a / 16.0f) * 255.0f);
            } else {
                rgba[idx + 0u] = rgba[idx + 1u] = rgba[idx + 2u] = rgba[idx + 3u] = 0u;
            }
        }
    }
    return (int32_t)blood_win_set_window_icon(hwnd, rgba, sz, sz);
}

static WNDPROC g_orig_wndproc = NULL;
static HWND    g_subclassed_hwnd = NULL;

static LRESULT CALLBACK lanhare_titlebar_cursor_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_SETCURSOR && (HWND)wp == hwnd && LOWORD(lp) == HTCAPTION) {
        SetCursor(LoadCursorW(NULL, IDC_SIZEALL));
        return TRUE;
    }
    return g_orig_wndproc ? CallWindowProcW(g_orig_wndproc, hwnd, msg, wp, lp) : DefWindowProcW(hwnd, msg, wp, lp);
}

static void install_drag_cursor_subclass(HWND hwnd) {
    if (!hwnd || g_subclassed_hwnd == hwnd) return;
    WNDPROC prev = (WNDPROC)SetWindowLongPtrW(hwnd, GWLP_WNDPROC, (LONG_PTR)lanhare_titlebar_cursor_proc);
    if (prev && prev != lanhare_titlebar_cursor_proc) {
        g_orig_wndproc = prev;
        g_subclassed_hwnd = hwnd;
    }
}

int32_t bsw_set_unified_titlebar(
    uint64_t host_handle,
    float height_pt,
    float win_w_pt,
    float left_x,
    float left_w,
    float right_x,
    float right_w
) {
    if (host_handle == 0 || height_pt < 0.0f) return 0;
    void *hwnd = ui_win_hwnd_for_host(host_handle);
    if (!hwnd) return 0;
    install_drag_cursor_subclass((HWND)hwnd);
    float rects[8];
    uint32_t n = 0;
    // Left HTCLIENT exclusion covers brand + all nav tabs (full navbar height 0..height_pt)
    if (left_w > 1.0f) {
        rects[n * 4u + 0u] = left_x;
        rects[n * 4u + 1u] = 0.0f;
        rects[n * 4u + 2u] = left_w;
        rects[n * 4u + 3u] = height_pt;
        n++;
    }
    // Right HTCLIENT exclusion covers status pills + Refresh through right edge
    // (shell_win.c still evaluates HTMINBUTTON / HTMAXBUTTON / HTCLOSE before titlebar_rects)
    if (right_w > 1.0f && right_x < win_w_pt) {
        float rw = (right_x + right_w > win_w_pt) ? (win_w_pt - right_x) : right_w;
        rects[n * 4u + 0u] = right_x;
        rects[n * 4u + 1u] = 0.0f;
        rects[n * 4u + 2u] = rw;
        rects[n * 4u + 3u] = height_pt;
        n++;
    }
    // Only the open middle gap [left_x + left_w .. right_x] remains HTCAPTION for window dragging!
    return (int32_t)blood_win_set_titlebar(hwnd, height_pt, 0u, n > 0u ? rects : NULL, n);
}

// =============================================================================
// Time & Sleep
// =============================================================================

uint64_t bsw_now_ms(void) {
    return (uint64_t)GetTickCount64();
}

int32_t bsw_local_time_hms(uint8_t *out, size_t out_len) {
    if (!out || out_len < 8) return -1;
    SYSTEMTIME st;
    GetLocalTime(&st);
    char buf[16];
    int n = snprintf(buf, sizeof(buf), "%02u:%02u:%02u", (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond);
    if (n <= 0 || (size_t)n > out_len) return -1;
    memcpy(out, buf, (size_t)n);
    return (int32_t)n;
}

void bsw_sleep_ms(uint32_t ms) {
    Sleep(ms);
}
