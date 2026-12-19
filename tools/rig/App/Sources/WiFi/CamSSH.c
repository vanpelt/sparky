// From RemoteCam (RemingtonWilcox/RemoteCam, app/CamRemote.iOS/Sources/CamSSH.c), MIT License,
// Copyright (c) 2026 Remington Wilcox. Changed for Rig: login falls back to SSH password auth when
// the camera doesn't offer keyboard-interactive (sony-alpha-python logs in either way), and
// cam_discover sweeps every network the phone is on instead of only the hotspot's addresses.

#include "Bridging.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <libssh2.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static const int RemotePort = 64321; // only Sony's cameras answer here, which tells them from other devices
static const int CommandPort = 15740;

static int g_socket = -1;
static LIBSSH2_SESSION *g_session;
static LIBSSH2_CHANNEL *g_channels[2];
static const char *g_password;

static int connect_to(const char *host, int port, int timeout_ms)
{
    struct sockaddr_in address = {0};
    address.sin_len = sizeof address;
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &address.sin_addr) != 1) return -1;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on); // a dropped link must be an error, not a crash
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    if (connect(fd, (struct sockaddr *)&address, sizeof address) != 0) {
        struct pollfd p = {fd, POLLOUT, 0};
        int failure = 0;
        socklen_t size = sizeof failure;
        if (errno != EINPROGRESS || poll(&p, 1, timeout_ms) <= 0 ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &failure, &size) != 0 || failure != 0) {
            close(fd);
            return -1;
        }
    }
    fcntl(fd, F_SETFL, flags);
    return fd;
}

static long now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

// Every other address on each network the phone is on: Wi-Fi (en*) and its own hotspot
// (bridge*). Networks bigger than a /23 are cut down to the /24 around the phone.
static char g_swept[256]; // which networks the last sweep covered, for the log

// Networks off the phone's own that a camera was last seen on (/24s, network order). Home
// networks split into VLANs route between them, and a camera can sit on the other one.
enum { MaxExtra = 4 };
static uint32_t g_extra[MaxExtra];
static int g_extra_count;
static pthread_mutex_t g_extra_lock = PTHREAD_MUTEX_INITIALIZER; // the Sony and the Pocket look at once

void cam_also_sweep(const char *host)
{
    struct in_addr address;
    if (!host || inet_pton(AF_INET, host, &address) != 1) return;
    uint32_t net = ntohl(address.s_addr) & 0xFFFFFF00u;
    pthread_mutex_lock(&g_extra_lock);
    int known = 0;
    for (int k = 0; k < g_extra_count; k++) known |= g_extra[k] == net;
    if (!known) {
        if (g_extra_count == MaxExtra) {
            memmove(g_extra, g_extra + 1, sizeof g_extra[0] * (MaxExtra - 1));
            g_extra_count--;
        }
        g_extra[g_extra_count++] = net;
    }
    pthread_mutex_unlock(&g_extra_lock);
}

static int neighbours(uint32_t *hosts, int max)
{
    g_swept[0] = 0;
    uint32_t own[8];
    int owned = 0;
    struct ifaddrs *list;
    if (getifaddrs(&list) != 0) return 0;
    int count = 0;
    for (struct ifaddrs *i = list; i; i = i->ifa_next) {
        if (!i->ifa_addr || !i->ifa_netmask || i->ifa_addr->sa_family != AF_INET) continue;
        if (!(i->ifa_flags & IFF_UP) || (i->ifa_flags & IFF_LOOPBACK)) continue;
        if (strncmp(i->ifa_name, "en", 2) != 0 && strncmp(i->ifa_name, "bridge", 6) != 0) continue;
        uint32_t self = ntohl(((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr);
        uint32_t mask = ntohl(((struct sockaddr_in *)i->ifa_netmask)->sin_addr.s_addr);
        if (mask < 0xFFFFFE00u) mask = 0xFFFFFF00u;
        uint32_t net = self & mask, last = net | ~mask;
        char text[INET_ADDRSTRLEN], line[64];
        struct in_addr me = {htonl(self)};
        inet_ntop(AF_INET, &me, text, sizeof text);
        snprintf(line, sizeof line, "%s%s %s/%d", g_swept[0] ? ", " : "", i->ifa_name, text, 32 - __builtin_ctz(mask));
        if (strlen(g_swept) + strlen(line) < sizeof g_swept) strcat(g_swept, line);
        if (owned < 8) own[owned++] = self & 0xFFFFFF00u;
        for (uint32_t host = net + 1; host < last && count < max; host++) {
            if (host != self) hosts[count++] = host;
        }
    }
    freeifaddrs(list);
    // Only when the phone has a network: no Wi-Fi, no route to the others either.
    uint32_t extra[MaxExtra];
    pthread_mutex_lock(&g_extra_lock);
    int extras = g_extra_count;
    memcpy(extra, g_extra, sizeof extra);
    pthread_mutex_unlock(&g_extra_lock);
    for (int k = 0; k < extras && owned > 0; k++) {
        int mine = 0;
        for (int j = 0; j < owned; j++) mine |= own[j] == extra[k];
        if (mine) continue;
        char text[INET_ADDRSTRLEN], line[64];
        struct in_addr net = {htonl(extra[k])};
        inet_ntop(AF_INET, &net, text, sizeof text);
        snprintf(line, sizeof line, ", %s/24", text);
        if (strlen(g_swept) + strlen(line) < sizeof g_swept) strcat(g_swept, line);
        for (uint32_t host = extra[k] + 1; host < extra[k] + 255 && count < max; host++) hosts[count++] = host;
    }
    return count;
}

// Tries `port` on every host at once, in batches small enough for iOS's file limit.
// Returns how many answered; their addresses go in `open`.
static int sweep(const uint32_t *hosts, int count, int port, int timeout_ms, uint32_t *open, int max_open)
{
    enum { Batch = 96 };
    int found = 0;
    for (int start = 0; start < count && found < max_open; start += Batch) {
        int n = count - start < Batch ? count - start : Batch;
        struct pollfd polls[Batch];
        uint32_t which[Batch];
        int waiting = 0;
        for (int k = 0; k < n; k++) {
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            if (fd < 0) continue;
            int on = 1;
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
            fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
            struct sockaddr_in address = {0};
            address.sin_len = sizeof address;
            address.sin_family = AF_INET;
            address.sin_port = htons(port);
            address.sin_addr.s_addr = htonl(hosts[start + k]);
            if (connect(fd, (struct sockaddr *)&address, sizeof address) == 0) {
                if (found < max_open) open[found++] = hosts[start + k];
                close(fd);
            } else if (errno == EINPROGRESS) {
                polls[waiting] = (struct pollfd){fd, POLLOUT, 0};
                which[waiting++] = hosts[start + k];
            } else {
                close(fd);
            }
        }
        long deadline = now_ms() + timeout_ms;
        int pending = waiting;
        while (pending > 0) {
            long left = deadline - now_ms();
            if (left <= 0 || poll(polls, waiting, (int)left) <= 0) break;
            for (int k = 0; k < waiting; k++) {
                if (polls[k].fd < 0 || !polls[k].revents) continue;
                int failure = 0;
                socklen_t size = sizeof failure;
                if (getsockopt(polls[k].fd, SOL_SOCKET, SO_ERROR, &failure, &size) == 0 && failure == 0 &&
                    found < max_open) {
                    open[found++] = which[k];
                }
                close(polls[k].fd);
                polls[k].fd = -1; // poll skips negative descriptors
                pending--;
            }
        }
        for (int k = 0; k < waiting; k++) {
            if (polls[k].fd >= 0) close(polls[k].fd);
        }
    }
    return found;
}

// True if the SSH server at `host` greets like a Sony camera (sony-alpha-python's test:
// OpenSSH with an "Ubuntu-p<digits>" suffix).
static int sony_banner(uint32_t host, char *banner, int cap)
{
    char text[INET_ADDRSTRLEN];
    struct in_addr address = {htonl(host)};
    inet_ntop(AF_INET, &address, text, sizeof text);
    int fd = connect_to(text, 22, 1000);
    if (fd < 0) return 0;
    struct pollfd p = {fd, POLLIN, 0};
    ssize_t n = poll(&p, 1, 1500) > 0 ? recv(fd, banner, cap - 1, 0) : -1;
    close(fd);
    if (n <= 0) return 0;
    banner[n] = 0;
    char *end = strpbrk(banner, "\r\n");
    if (end) *end = 0;
    return strncmp(banner, "SSH-2.0-OpenSSH", 15) == 0 && strstr(banner, "Ubuntu-p") != NULL;
}

int cam_discover(char *out, int cap)
{
    static uint32_t hosts[2048];
    uint32_t open[16];
    char text[INET_ADDRSTRLEN];
    out[0] = 0;
    int count = neighbours(hosts, 2048);
    if (count == 0) return 0;

    // Sony's own port first; then anything with SSH whose greeting looks like a Sony's.
    int found = sweep(hosts, count, RemotePort, 600, open, 16);
    if (found == 0) {
        uint32_t ssh[16];
        int candidates = sweep(hosts, count, 22, 600, ssh, 16);
        for (int k = 0; k < candidates; k++) {
            char banner[256];
            if (sony_banner(ssh[k], banner, sizeof banner)) open[found++] = ssh[k];
        }
    }
    for (int k = 0; k < found; k++) {
        struct in_addr address = {htonl(open[k])};
        inet_ntop(AF_INET, &address, text, sizeof text);
        if ((int)(strlen(out) + strlen(text) + 2) > cap) break;
        if (k > 0) strcat(out, ",");
        strcat(out, text);
    }
    return found;
}

int cam_is_sony(const char *host)
{
    struct in_addr address;
    if (inet_pton(AF_INET, host, &address) != 1) return 0;
    uint32_t one = ntohl(address.s_addr), open;
    char banner[256];
    return sweep(&one, 1, RemotePort, 1000, &open, 1) == 1 || sony_banner(one, banner, sizeof banner);
}

// Every host on the phone's networks with `port` open, comma-separated (the Pocket's DUML port
// 7001 once it has joined the network in station mode).
int cam_find_port(int port, char *out, int cap)
{
    static uint32_t hosts[2048];
    uint32_t open[16];
    char text[INET_ADDRSTRLEN];
    out[0] = 0;
    int count = neighbours(hosts, 2048);
    int found = count == 0 ? 0 : sweep(hosts, count, port, 700, open, 16);
    for (int k = 0; k < found; k++) {
        struct in_addr address = {htonl(open[k])};
        inet_ntop(AF_INET, &address, text, sizeof text);
        if ((int)(strlen(out) + strlen(text) + 2) > cap) break;
        if (k > 0) strcat(out, ",");
        strcat(out, text);
    }
    return found;
}

// A plain TCP connection, or -1.
int cam_tcp_open(const char *host, int port, int timeout_ms)
{
    return connect_to(host, port, timeout_ms);
}

const char *cam_swept(void)
{
    return g_swept;
}

int cam_ssh_open(const char *host, int timeout_ms)
{
    int fd = connect_to(host, 22, timeout_ms);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

static void answer_prompts(const char *name, int name_len, const char *instruction, int instruction_len,
                           int prompts, const LIBSSH2_USERAUTH_KBDINT_PROMPT *asked,
                           LIBSSH2_USERAUTH_KBDINT_RESPONSE *answers, void **abstract)
{
    for (int i = 0; i < prompts; i++) {
        answers[i].text = strdup(g_password);
        answers[i].length = (unsigned int)strlen(g_password);
    }
}

static int give_up(int code)
{
    cam_ssh_close();
    return code;
}

int cam_ssh_hello(const char *host, char *found, int found_cap)
{
    g_socket = connect_to(host, 22, 5000);
    if (g_socket < 0) return CAM_UNREACHABLE;
    libssh2_init(0);
    g_session = libssh2_session_init();
    if (!g_session) return give_up(CAM_FAILED);
    libssh2_session_set_timeout(g_session, 15000);
    if (libssh2_session_handshake(g_session, g_socket) != 0) return give_up(CAM_FAILED);

    // The camera's own key says which camera this is, before any password is sent.
    const unsigned char *key = (const unsigned char *)libssh2_hostkey_hash(g_session, LIBSSH2_HOSTKEY_HASH_SHA256);
    if (!key || found_cap < 65) return give_up(CAM_FAILED);
    for (int i = 0; i < 32; i++) snprintf(found + i * 2, 3, "%02x", key[i]);
    return 0;
}

int cam_ssh_login(const char *user, const char *password)
{
    const char *methods = libssh2_userauth_list(g_session, user, (unsigned int)strlen(user));
    int login = -1;
    if (!methods || strstr(methods, "keyboard-interactive")) {
        g_password = password;
        login = libssh2_userauth_keyboard_interactive(g_session, user, answer_prompts);
        g_password = NULL;
    }
    if (login != 0 && methods && strstr(methods, "password")) {
        login = libssh2_userauth_password(g_session, user, password);
    }
    if (login != 0) return give_up(CAM_BAD_LOGIN);

    for (int i = 0; i < 2; i++) {
        g_channels[i] = libssh2_channel_direct_tcpip_ex(g_session, "localhost", CommandPort, "127.0.0.1", 0);
        if (!g_channels[i]) return give_up(CAM_FAILED);
    }
    libssh2_session_set_blocking(g_session, 0);
    return 0;
}

static void wait_for_socket(int timeout_ms)
{
    int directions = libssh2_session_block_directions(g_session);
    // Always wake for incoming data: with no events at all, poll sleeps the whole timeout, and
    // a live view frame spans several SSH packets (that held live view to about 3 frames a second).
    struct pollfd p = {g_socket, POLLIN, 0};
    if (directions & LIBSSH2_SESSION_BLOCK_OUTBOUND) p.events |= POLLOUT;
    poll(&p, 1, timeout_ms);
}

int cam_ssh_read(int channel, void *buffer, int size, int timeout_ms)
{
    int waited = 0; // counted, not read off the clock, so time paused by iOS doesn't count as the camera being silent
    int got = 0;
    while (got < size) {
        ssize_t n = libssh2_channel_read(g_channels[channel], (char *)buffer + got, size - got);
        if (n > 0) {
            got += (int)n;
            waited = 0;
        } else if (n == LIBSSH2_ERROR_EAGAIN || n == 0) {
            if (n == 0 && libssh2_channel_eof(g_channels[channel])) return -1;
            if (waited > timeout_ms) return -1;
            wait_for_socket(100);
            waited += 100;
        } else {
            return -1;
        }
    }
    return got;
}

int cam_ssh_read_some(int channel, void *buffer, int size)
{
    ssize_t n = libssh2_channel_read(g_channels[channel], buffer, size);
    return n == LIBSSH2_ERROR_EAGAIN ? 0 : (int)n;
}

int cam_ssh_write(int channel, const void *buffer, int size)
{
    int waited = 0;
    int sent = 0;
    while (sent < size) {
        ssize_t n = libssh2_channel_write(g_channels[channel], (const char *)buffer + sent, size - sent);
        if (n >= 0) {
            sent += (int)n;
        } else if (n == LIBSSH2_ERROR_EAGAIN) {
            if (waited > 15000) return -1;
            wait_for_socket(100);
            waited += 100;
        } else {
            return -1;
        }
    }
    return sent;
}

void cam_ssh_close(void)
{
    if (g_session) libssh2_session_set_blocking(g_session, 1);
    for (int i = 0; i < 2; i++) {
        if (g_channels[i]) libssh2_channel_free(g_channels[i]);
        g_channels[i] = NULL;
    }
    if (g_session) {
        libssh2_session_disconnect(g_session, "bye");
        libssh2_session_free(g_session);
        g_session = NULL;
    }
    if (g_socket >= 0) close(g_socket);
    g_socket = -1;
}
