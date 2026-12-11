#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <limits.h>
#include <ctype.h>

#include "params.h"
#include "proxy.h"
#include "packets.h"
#include "error.h"
#include "conev.h"

#ifndef _WIN32
    #include <arpa/inet.h>
    #include <unistd.h>
    #include <netdb.h>
    #include <fcntl.h>
    #include <netinet/in.h>
    #include <netinet/tcp.h>
    #include <sys/socket.h>
    #include <sys/resource.h>
    #include <sys/select.h>
    #include <ifaddrs.h>
    
    #define DAEMON
#else
    #include <ws2tcpip.h>
    #include "win_service.h"
    #define close(fd) closesocket(fd)
#endif

#define VERSION "17.3"

ASSERT(sizeof(struct in_addr) == 4)
ASSERT(sizeof(struct in6_addr) == 16)


struct packet fake_tls = { 
    sizeof(tls_data), tls_data, 0,
},
fake_http = { 
    sizeof(http_data), http_data, 0,
},
fake_udp = { 
    sizeof(udp_data), udp_data, 0,
};


struct params params = {
    .await_int = 10,
    
    .ipv6 = 1,
    .resolve = 1,
    .udp = 1,
    .max_open = 512,
    .bfsize = 16384,
    .baddr = {
        .in6 = { .sin6_family = AF_INET6 }
    },
    .laddr = {
        .in = { .sin_family = AF_INET }
    },
    .debug = 0
};


static const char help_text[] = {
    "    -i, --ip, <ip>            Listening IP, default 0.0.0.0\n"
    "    -p, --port <num>          Listening port, default 1080\n"
    #ifdef DAEMON
    "    -D, --daemon              Daemonize\n"
    "    -w, --pidfile <filename>  Write PID to file\n"
    #endif
    #ifdef __linux__
    "    -E, --transparent         Transparent proxy mode\n"
    #endif
    "    -c, --max-conn <count>    Connection count limit, default 512\n"
    "    -C, --connect-to <addr>   Outbound TCP or SOCKS5 proxy\n"
    "                             socks5://[-@]host:port\n"
    "                             -@ reads one user:password line from stdin\n"
    "    -N, --no-domain           Deny domain resolving\n"
    "    -U, --no-udp              Deny UDP association\n"
    "    -I  --conn-ip <ip>        Connection binded IP, default ::\n"
    "    -b, --buf-size <size>     Buffer size, default 16384\n"
    "    -x, --debug <level>       Print logs, 0, 1 or 2\n"
    "    -g, --def-ttl <num>       TTL for all outgoing connections\n"
    // desync options
    #ifdef TCP_FASTOPEN_CONNECT
    "    -F, --tfo                 Enable TCP Fast Open\n"
    #endif
    #ifdef TIMEOUT_SUPPORT
    "    -T, --tcp-timeout <s[:b]> Set TCP_USER_TIMEOUT option\n"
    #endif
    "    -W, --tls-timeout <s:c:b> Set TLS timeout\n"
    "    -A, --auto <t,r,s,n,c>    Try desync params after this option\n"
    "                              Detect: torst,redirect,ssl_err,none,conn\n"
    "    -L, --auto-mode <s,o,n>   Mode: swop,onreconn,noreconn\n"
    "    -y, --cache-file <path|-> Dump cache to file or stdout\n"
    "    -u, --cache-ttl <sec>     Lifetime of cached desync params for IP\n"
    "    -K, --proto <t,h,u,i>     Protocol whitelist: tls,http,udp,ipv4\n"
    "    -H, --hosts <file|:str>   Hosts whitelist, filename or :string\n"
    "    -j, --ipset <file|:str>   IP whitelist\n"
    "    -V, --pf <port[-portr]>   Ports range whitelist\n"
    "    -R, --round <num[-numr]>  Number of request to which desync will be applied\n"
    "    -s, --split <pos_t>       Position format: offset[:repeats:skip][+flag1[flag2]]\n"
    "                              Flags: +s - SNI offset, +h - HTTP host offset, +n - null\n"
    "                              Additional flags: +e - end, +m - middle\n"
    "    -d, --disorder <pos_t>    Split and send reverse order\n"
    "    -o, --oob <pos_t>         Split and send as OOB data\n"
    "    -q, --disoob <pos_t>      Split and send reverse order as OOB data\n"
    #ifdef FAKE_SUPPORT
    "    -f, --fake <pos_t>        Split and send fake packet\n"
    #ifdef __linux__
    "    -S, --md5sig              Add MD5 Signature option for fake packets\n"
    #endif
    "    -n, --fake-sni <str>      Change SNI in fake\n"
    "                              Replaced: ? - rand let, # - rand num, * - rand let/num\n"
    #endif
    "    -t, --ttl <num>           TTL of fake packets, default 8\n"
    "    -O, --fake-offset <pos_t> Fake data start offset\n"
    "    -l, --fake-data <f|:str>  Set custom fake packet\n"
    "    -Q, --fake-tls-mod <flag> Modify fake TLS CH: rand,orig,msize=<int>\n"
    "    -e, --oob-data <char>     Set custom OOB data\n"
    "    -M, --mod-http <h,d,r>    Modify HTTP: hcsmix,dcsmix,rmspace\n"
    "    -r, --tlsrec <pos_t>      Make TLS record at position\n"
    "    -m, --tlsminor <ver>      Change minor version of TLS\n"
    "    -a, --udp-fake <count>    UDP fakes count, default 0\n"
    #ifdef __linux__
    "    -Y, --drop-sack           Drop packets with SACK extension\n"
    #endif
};


const struct option options[] = {
    #ifdef DAEMON
    {"daemon",        0, 0, 'D'},
    {"pidfile",       1, 0, 'w'},
    #endif
    {"no-domain",     0, 0, 'N'},
    {"no-ipv6",       0, 0, 'X'},
    {"no-udp",        0, 0, 'U'},
    {"help",          0, 0, 'h'},
    {"version",       0, 0, 'v'},
    {"ip",            1, 0, 'i'},
    {"port",          1, 0, 'p'},
    #ifdef __linux__
    {"transparent",   0, 0, 'E'},
    #endif
    {"conn-ip",       1, 0, 'I'},
    {"buf-size",      1, 0, 'b'},
    {"max-conn",      1, 0, 'c'},
    {"debug",         1, 0, 'x'},
    
    #ifdef TCP_FASTOPEN_CONNECT
    {"tfo",           0, 0, 'F'},
    #endif
    {"auto",          1, 0, 'A'},
    {"auto-mode",     1, 0, 'L'},
    {"cache-ttl",     1, 0, 'u'},
    #ifdef TIMEOUT_SUPPORT
    {"tcp-timeout",   1, 0, 'T'},
    #endif
    {"tls-timeout",   1, 0, 'W'},
    {"copy",          1, 0, 'B'},
    {"cache-file",    1, 0, 'y'},
    {"proto",         1, 0, 'K'},
    {"hosts",         1, 0, 'H'},
    {"pf",            1, 0, 'V'},
    {"round",         1, 0, 'R'},
    {"split",         1, 0, 's'},
    {"disorder",      1, 0, 'd'},
    {"oob",           1, 0, 'o'},
    {"disoob",        1, 0, 'q'},
    #ifdef FAKE_SUPPORT
    {"fake",          1, 0, 'f'},
    #ifdef __linux__
    {"md5sig",        0, 0, 'S'},
    #endif
    {"fake-sni",      1, 0, 'n'},
    #endif
    {"ttl",           1, 0, 't'},
    {"fake-data",     1, 0, 'l'},
    {"fake-offset",   1, 0, 'O'},
    {"fake-tls-mod",  1, 0, 'Q'},
    {"oob-data",      1, 0, 'e'},
    {"mod-http",      1, 0, 'M'},
    {"tlsrec",        1, 0, 'r'},
    {"tlsminor",      1, 0, 'm'},
    {"udp-fake",      1, 0, 'a'},
    {"def-ttl",       1, 0, 'g'},
    {"wait-send",     0, 0, 'Z'}, //
    {"await-int",     1, 0, 'z'}, //
    #ifdef __linux__
    {"drop-sack",     0, 0, 'Y'},
    {"protect-path",  1, 0, 'P'}, //
    #endif
    {"ipset",         1, 0, 'j'},
    {"connect-to",    1, 0, 'C'}, //
    {"rst",           0, 0, '0'}, //
    {"comment",       1, 0, '#'}, //
    {"cache-merge",   1, 0, '/'},
    {0}
};
    

ssize_t parse_cform(char *buffer, size_t blen, 
        const char *str, size_t slen)
{
    static char esca[] = {
        'r','\r','n','\n','t','\t','\\','\\',
        'f','\f','b','\b','v','\v','a','\a', 0
    };
    size_t i = 0, p = 0;
    for (; p < slen && i < blen; ++p, ++i) {
        if (str[p] != '\\') {
            buffer[i] = str[p];
            continue;
        }
        p++;
        char *e = esca;
        for (; *e; e += 2) {
            if (*e == str[p]) {
                buffer[i] = *(e + 1);
                break;
            }
        }
        if (*e) {
            continue;
        }
        int n = 0;
        if (sscanf(&str[p], "x%2hhx%n", (uint8_t *)&buffer[i], &n) == 1
              || sscanf(&str[p], "%3hho%n", (uint8_t *)&buffer[i], &n) == 1) {
            p += (n - 1);
            continue;
        }
        i--; p--;
    }
    return i;
}


char *data_from_str(const char *str, ssize_t *size)
{
    ssize_t len = strlen(str);
    if (len == 0) {
        return 0;
    }
    char *d = malloc(len);
    if (!d) {
        return 0;
    }
    ssize_t i = parse_cform(d, len, str, len);
    
    char *m = len != i ? realloc(d, i) : 0;
    if (i == 0) {
        return 0;
    }
    *size = i;
    return m ? m : d;
}


char *ftob(const char *str, ssize_t *sl)
{
    if (*str == ':') {
        return data_from_str(str + 1, sl);
    }
    char *buffer = 0;
    long size;
    
    FILE *file = fopen(str, "rb");
    if (!file) {
        return 0;
    }
    do {
        if (fseek(file, 0, SEEK_END)) {
            break;
        }
        size = ftell(file);
        if (size <= 0) {
            break;
        }
        if (fseek(file, 0, SEEK_SET)) {
            break;
        }
        if (!(buffer = malloc(size))) {
            break;
        }
        size_t rs = fread(buffer, 1, size, file);
        if (rs != (size_t )size) {
            free(buffer);
            buffer = 0;
        }
    } while (0);
    if (buffer) {
        *sl = size;
    }
    fclose(file);
    return buffer;
}


static inline int lower_char(char *cl)
{
    char c = *cl;
    if (c < 'A') {
        if (c > '9' || c < '-')
            return -1;
    }
    else if (c < 'a') {
        if (c > 'Z') 
            return -1;
        *cl = c + 32;
    }
    else if (c > 'z') 
        return -1;
    return 0;
}


int parse_hosts(struct mphdr *hdr, char *buffer, size_t size)
{
    size_t num = 0;
    bool drop = 0;
    char *end = buffer + size;
    char *e = buffer, *s = buffer;
    
    for (; e <= end; e++) {
        if (e != end && *e != ' ' && *e != '\n' && *e != '\r') {
            if (lower_char(e)) {
                drop = 1;
            }
            continue;
        }
        if (s == e) {
            s++;
            continue;
        }
        if (!drop) {
            if (!mem_add(hdr, s, e - s, sizeof(struct elem))) {
                return -1;
            }
        } 
        else {
            LOG(LOG_E, "invalid host: num: %zd \"%.*s\"\n", num + 1, ((int )(e - s)), s);
            drop = 0;
        }
        num++;
        s = e + 1;
    }
    LOG(LOG_S, "hosts count: %zd\n", hdr->count);
    return 0;
}


static int parse_ip(char *out, char *str, size_t size)
{
    long bits = 0;
    char *sep = memchr(str, '/', size);
    if (sep) {
        bits = strtol(sep + 1, 0, 10);
        if (bits <= 0) {
            return 0;
        }
        *sep = 0;
    }
    int len = sizeof(struct in_addr);
    
    if (inet_pton(AF_INET, str, out) <= 0) {
        if (inet_pton(AF_INET6, str, out) <= 0) {
            return 0;
        }
        else len = sizeof(struct in6_addr);
    }
    if (!bits || bits > len * 8) bits = len * 8;
    return (int )bits;
}


int parse_ipset(struct mphdr *hdr, char *buffer, size_t size)
{
    size_t num = 0;
    char *end = buffer + size;
    char *e = buffer, *s = buffer;
    
    for (; e <= end; e++) {
        if (e != end && *e != ' ' && *e != '\n' && *e != '\r') {
            continue;
        }
        if (s == e) {
            s++;
            continue;
        }
        char ip[e - s + 1];
        ip[e - s] = 0;
        memcpy(ip, s, e - s);
        
        num++;
        s = e + 1;
        
        char ip_stack[sizeof(struct in6_addr)];
        int bits = parse_ip(ip_stack, ip, sizeof(ip));
        if (bits <= 0) {
            LOG(LOG_E, "invalid ip: num: %zd\n", num);
            continue;
        }
        int len = bits / 8 + (bits % 8 ? 1 : 0);
        char *ip_raw = malloc(len);
        memcpy(ip_raw, ip_stack, len);
        
        struct elem *elem = mem_add(hdr, ip_raw, bits, sizeof(struct elem));
        if (!elem) {
            free(ip_raw);
            return -1;
        }
    }
    LOG(LOG_S, "ip count: %zd\n", hdr->count);
    return 0;
}


static int get_addr_ifname(const char *name, union sockaddr_u *addr)
{
    int err = -1, prefer_family = addr->sa.sa_family;

    #ifndef _WIN32
    struct ifaddrs *ifap, *ifa;
    
    if (getifaddrs(&ifap) || !ifap) {
        uniperror("getifaddrs");
        return -1;
    }
    for (ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (strcmp(ifa->ifa_name, name)) {
            continue;
        }
        if (!err && prefer_family
                 && prefer_family != ifa->ifa_addr->sa_family) {
            continue;
        }
        memcpy(addr, ifa->ifa_addr, SA_SIZE(ifa->ifa_addr));
        err = 0;
    }
    freeifaddrs(ifap);
    
    if (err && prefer_family == AF_INET6) {
        char *e = 0;
        addr->in6.sin6_scope_id = strtol(name, &e, 10);
        if (!*e) {
            err = 0;
        }
    }
    #endif
    return err;
}


int get_addr(const char *str, union sockaddr_u *addr)
{
    uint16_t port = addr->in.sin_port;
    const char *s = str, *p = s, *e = strchr(str, 0);
    
    if (*str == '[') {
        if (!(e = strchr(str, ']'))) {
            return -1;
        }
        s++; p = e + 1;
    }
    p = strchr(p, ':');
    if (p && isdigit(p[1])) {
        const char *end = 0;
        long val = strtol(p + 1, (char **)&end, 0);
        if (val <= 0 || val > 0xffff || *end)
            return -1;
        else
            port = htons(val);
        if (e > p) e = p;
    }
    const char *scope = strchr(s, '%');
    if (scope) { 
        p = e; 
        if (e > scope) e = scope;
    }
    if (e != s) {
        char str_ip[(e - s) + 1];
        memcpy(str_ip, s, e - s);
        str_ip[e - s] = 0;
        
        struct addrinfo hints = {0}, *res = 0;
        
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_family = AF_UNSPEC;
        hints.ai_flags = AI_NUMERICHOST;
        
        if (getaddrinfo(str_ip, 0, &hints, &res) || !res) {
            return -1;
        }
        memcpy(addr, res->ai_addr, SA_SIZE(res->ai_addr));
        freeaddrinfo(res);
    }
    if (scope) {
        char str_scope[p - scope];
        memcpy(str_scope, scope + 1, p - scope - 1);
        str_scope[p - scope - 1] = 0;
        
        if (get_addr_ifname(str_scope, addr)) {
            return -1;
        }
    }
    addr->in.sin_port = port;
    return 0;
}


int get_addr_scheme(const char *str, union sockaddr_u *addr)
{
    const char *schemes[] = {
        "socks4://", "socks5://", "socks://", "ss://", 
        "http://", "sni://", "tcp://", 
    #ifdef __linux__
        "red://", 
    #endif
    0 };
    const int scheme_int[] = {
        MODE_SOCKS4, MODE_SOCKS5, MODE_SOCKS, MODE_SHADOWSOCKS, 
        MODE_HTTP, MODE_RAWTLS, MODE_TCP, MODE_TRANSPARENT
    };
    int mode = 0;
    for (size_t i = 0; schemes[i]; i++) {
        int s_len = strlen(schemes[i]);
        if (!strncmp(str, schemes[i], s_len)) {
            mode = scheme_int[i];
            str += s_len;
            break;
        }
    }
    if (get_addr(str, addr)) {
        return -1;
    }
    return mode;
}


int get_default_ttl(void)
{
    int orig_ttl = -1, fd;
    socklen_t tsize = sizeof(orig_ttl);
    
    if ((fd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        uniperror("socket");
        return -1;
    }
    if (getsockopt(fd, IPPROTO_IP, IP_TTL,
             (char *)&orig_ttl, &tsize) < 0) {
        uniperror("getsockopt IP_TTL");
    }
    close(fd);
    return orig_ttl;
}


bool ipv6_support(void)
{
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) {
        return 0;
    }
    close(fd);
    return 1;
}


int parse_offset(struct part *part, const char *str)
{
    char *end = 0;
    long val = strtol(str, &end, 0);
    
    while (*end == ':') {
        long rs = strtol(end + 1, &end, 0);
        if (rs < 0 || rs > INT_MAX) {
            return -1;
        }
        if (!part->r) {
            if (!rs) 
                return -1;
            part->r = rs;
        }
        else {
            part->s = rs;
            break;
        }
    }
    if (*end == '+') {
        switch (*(end + 1)) {
            case 's':
                part->flag = OFFSET_SNI;
                break;
            case 'h': 
                part->flag = OFFSET_HOST;
                break;
            case 'n':
                break;
            default:
                return -1;
        }
        switch (*(end + 2)) {
            case 'e':
                part->flag |= OFFSET_END;
                break;
            case 'm':
                part->flag |= OFFSET_MID;
                break;
            case 'r': //
                part->flag |= OFFSET_RAND;
                break;
            case 's': //
                part->flag |= OFFSET_START;
        }
    }
    else if (*end) {
        return -1;
    }
    part->pos = val;
    return 0;
}


void *add(void **root, int *n, size_t ss)
{
    char *p = realloc(*root, ss * (*n + 1));
    if (!p) {
        uniperror("realloc");
        return 0;
    }
    *root = p;
    p = (p + ((*n) * ss));
    memset(p, 0, ss);
    *n = *n + 1;
    return p;
}


static struct desync_params *add_group(struct desync_params *prev)
{
    struct desync_params *dp = calloc(1, sizeof(*prev));
    if (!dp) {
        return 0;
    }
    if (prev) {
        dp->prev = prev;
        prev->next = dp;
    }
    dp->id = params.dp_n;
    dp->bit = 1ULL << dp->id;
    dp->str = "";
    
    params.dp_n++;
    params.dp_full_mask |= dp->bit;
    return dp;
}


#ifdef DAEMON
int init_pid_file(const char *fname)
{
    int pid_fd = open(fname, O_RDWR | O_CREAT, 0640);
    if (pid_fd < 0) {
        return -1;
    }
    struct flock fl = { 
        .l_whence = SEEK_CUR,
        .l_type = F_WRLCK
    };
    if (fcntl(pid_fd, F_SETLK, &fl) < 0) {
        close(pid_fd);
        return -1;
    }
    char pid_str[21];
    snprintf(pid_str, sizeof(pid_str), "%d", getpid());
    
    if (write(pid_fd, pid_str, strlen(pid_str)) < 0) {
        close(pid_fd);
        return -1;
    }
    return pid_fd;
}
#endif


void clear_params(char *line, char **argv)
{

    #ifdef _WIN32
    WSACleanup();
    #endif
    #ifdef DAEMON
    if (params.pid_fd > 0) {
        close(params.pid_fd);
    }
    if (params.pid_file) {
        unlink(params.pid_file);
    }
    #endif
    if (line) {
        free(line);
        free(argv);
    }
    if (params.mempool) {
        mem_destroy(params.mempool);
        params.mempool = 0;
    }
    for (int i = 0; i < params.need_free_n; i++) {
        free(params.need_free[i]);
    }
    params.need_free_n = 0;
    
    struct desync_params *dp = params.dp;
    while (dp) {
        free(dp->parts);
        free(dp->tlsrec);
        free(dp->fake_data.data);
        free(dp->fake_sni_list);
        mem_destroy(dp->hosts);
        mem_destroy(dp->ipset);
        
        struct desync_params *t = dp;
        dp = dp->next;
        memset(t, 0, sizeof(*t));
        free(t);
    }
    params.dp = 0;
}


/* Read exactly one line so later -@ arguments can use the same stream. */
static int read_out_credentials(struct desync_params *dp)
{
    enum { timeout_ms = 30000 };
    char line[512]; /* Two 255-byte fields, a colon and an optional CR. */
    size_t len = 0;
    #ifdef _WIN32
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD type = GetFileType(input), start = GetTickCount();
    if (type != FILE_TYPE_PIPE && type != FILE_TYPE_DISK) {
        return -1;
    }
    #else
    struct timespec start;
    if (clock_gettime(CLOCK_MONOTONIC, &start)) {
        return -1;
    }
    #endif
    for (;;) {
        char ch;
        #ifdef _WIN32
        if (GetTickCount() - start >= timeout_ms) {
            return -1;
        }
        DWORD count;
        if (type == FILE_TYPE_PIPE) {
            if (!PeekNamedPipe(input, NULL, 0, NULL, &count, NULL)) {
                if (GetLastError() == ERROR_BROKEN_PIPE) {
                    break;
                }
                return -1;
            }
            if (!count) {
                Sleep(10);
                continue;
            }
        }
        if (!ReadFile(input, &ch, 1, &count, NULL)) {
            if (GetLastError() == ERROR_BROKEN_PIPE) {
                break;
            }
            return -1;
        }
        #else
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now)) {
            return -1;
        }
        long remaining = timeout_ms - (now.tv_sec - start.tv_sec) * 1000
            - (now.tv_nsec - start.tv_nsec) / 1000000;
        if (remaining <= 0) {
            return -1;
        }
        struct timeval timeout = { remaining / 1000, remaining % 1000 * 1000 };
        fd_set readable;
        FD_ZERO(&readable);
        FD_SET(STDIN_FILENO, &readable);
        int ready = select(STDIN_FILENO + 1, &readable, NULL, NULL, &timeout);
        if (ready < 0 && errno == EINTR) {
            continue;
        }
        if (ready <= 0) {
            return -1;
        }
        ssize_t count = read(STDIN_FILENO, &ch, 1);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return -1;
        }
        #endif
        if (!count || ch == '\n') {
            break;
        }
        if (!ch || len == sizeof(line)) {
            return -1;
        }
        line[len++] = ch;
    }
    if (len && line[len - 1] == '\r') {
        len--;
    }
    const char *colon = memchr(line, ':', len);
    if (!colon) {
        return -1;
    }
    size_t user_len = colon - line;
    size_t pass_len = len - user_len - 1;
    if (!user_len || user_len > sizeof(dp->out_user)
            || !pass_len || pass_len > sizeof(dp->out_pass)) {
        return -1;
    }
    memcpy(dp->out_user, line, user_len);
    memcpy(dp->out_pass, colon + 1, pass_len);
    dp->out_user_len = user_len;
    dp->out_pass_len = pass_len;
    return 0;
}


struct out_credentials {
    const char *option;
    struct out_credentials *next;
    char user[255], pass[255];
    uint8_t user_len, pass_len;
};


static int parse_args(int argc, char **argv, struct out_credentials **credentials)
{
    int optc = sizeof(options)/sizeof(*options);
    for (int i = 0, e = optc; i < e; i++)
        optc += options[i].has_arg;
        
    char opt[optc + 1];
    opt[optc] = 0;
    
    for (int i = 0, o = 0; o < optc; i++, o++) {
        opt[o] = options[i].val;
        for (int c = options[i].has_arg; c; c--) {
            o++;
            opt[o] = ':';
        }
    }
    //
    if (!params.laddr.in.sin_port) {
        params.laddr.in.sin_port = htons(1080);
    }
    if (!ipv6_support()) {
        params.baddr.sa.sa_family = AF_INET;
    }
    int rez;
    int invalid = 0;
    
    long val = 0;
    char *end = 0;
    bool all_limited = 1;
    
    int curr_optind = 1;
    
    params.mempool = mem_pool(MF_EXTRA, CMP_BITS);
    if (!params.mempool) {
        uniperror("mem_pool");
        return -1;
    }
    
    struct desync_params *dp = add_group(0);
    if (!dp) {
        return -1;
    }
    params.dp = dp;
    
    while (!invalid && (rez = getopt_long(
             argc, argv, opt, options, 0)) != -1) {
        switch (rez) {
        
        case 'N':
            params.resolve = 0;
            break;
        case 'X':
            params.ipv6 = 0;
            break;
        case 'U':
            params.udp = 0;
            break;
        #ifdef __linux__
        case 'E':
            params.mode = MODE_TRANSPARENT;
            break;
        #endif
        
        #ifdef DAEMON
        case 'D':
            params.daemonize = 1;
            break;
            
        case 'w':
            params.pid_file = optarg;
            break;
        #endif
        case 'h':
            printf(help_text);
            return 1;
        case 'v':
            printf("%s\n", VERSION);
            return 1;
        
        case 'i':;
            int mode = get_addr_scheme(optarg, &params.laddr);
            if (mode < 0)
                invalid = 1;
            else
                params.mode |= mode;
            break;
            
        case 'p':
            val = strtol(optarg, &end, 0);
            if (val <= 0 || val > 0xffff || *end)
                invalid = 1;
            else
                params.laddr.in.sin_port = htons(val);
            break;
            
        case 'I':
            if (get_addr(optarg, &dp->baddr) < 0)
                invalid = 1;
            else
                dp->bind = 1;
            break;
            
        case 'b':
            val = strtol(optarg, &end, 0);
            if (val <= 0 || val > INT_MAX/4 || *end)
                invalid = 1;
            else
                params.bfsize = val;
            break;
            
        case 'c':
            val = strtol(optarg, &end, 0);
            if (val <= 0 || val >= (0xffff/2) || *end) 
                invalid = 1;
            else
                params.max_open = val;
            break;
           
        case 'x': //
            params.debug = strtol(optarg, 0, 0);
            if (params.debug < 0)
                invalid = 1;
            break;
            
        case 'y':
            dp->cache_file = optarg;
            if (!strcmp(dp->cache_file, "-")) {
                break;
            }
            FILE *file = fopen(dp->cache_file, "r");
            if (!file)
                perror("fopen");
            else {
                load_cache(params.mempool, file, dp);
                fclose(file);
                LOG(LOG_S, "cache ip count: %zd\n", params.mempool->count);
            }
            break;
            
        // desync options
        
        case 'F':
            params.tfo = 1;
            break;
            
        case 'L':
            end = optarg;
            while (end && !invalid) {
                switch (*end) {
                    case 'o':
                        dp->auto_level |= AUTO_ONRECONN;
                        break;
                    case 's': 
                        dp->auto_level |= AUTO_SORT;
                        break;
                    case 'n': 
                        dp->auto_level |= AUTO_NORECONN;
                        break;
                    default:
                        invalid = 1;
                        continue;
                }
                end = strchr(end, ',');
                if (end) end++;
            }
            break;
            
        case 'A':
            if (optind < curr_optind) {
                optind = curr_optind;
                continue;
            }
            if (!(dp->hosts || dp->proto || dp->pf[0] || dp->detect || dp->ipset)) {
                all_limited = 0;
            }
            dp = add_group(dp);
            if (!dp) {
                return -1;
            }
            end = optarg;
            while (end && !invalid) {
                switch (*end) {
                    case 't': 
                        dp->detect |= DETECT_TORST;
                        break;
                    case 'r': 
                        dp->detect |= DETECT_HTTP_LOCAT;
                        break;
                    case 's': 
                        dp->detect |= DETECT_TLS_ERR;
                        break;
                    case 'c':
                        dp->detect |= DETECT_CONNECT;
                        break;
                    case 'n': 
                        break;
                    case 'p':
                        if ((end = strchr(end, '='))) {
                            float f = strtof(end + 1, &end);
                            if (*end) invalid = 1;
                            else dp->prev->pri = (int )f;
                        }
                        break;
                    default:
                        invalid = 1;
                        continue;
                }
                end = strchr(end, ',');
                if (end) end++;
            }
            if (dp->detect) {
                params.auto_reconnect = 1;
            }
            dp->_optind = optind;
            break;
            
        case 'B':
            if (optind < curr_optind) {
                continue;
            }
            if (*optarg == 'i') {
                dp->pf[0] = htons(1);
                continue;
            }
            val = strtol(optarg, &end, 0);
            struct desync_params *itdp = params.dp;
            
            while (itdp && itdp->id != val - 1) {
                itdp = itdp->next;
            }
            if (!itdp) 
                invalid = 1;
            else {
                curr_optind = optind;
                optind = itdp->_optind;
            }
            break;
        
        case '#':
            dp->str = optarg;
            break;
            
        case 'u':
            val = strtol(optarg, &end, 0);
            if (val <= 0 || *end) 
                invalid = 1;
            else {
                dp->cache_ttl = val;
            }
            break;
        
        case '/':
            val = strtol(optarg, &end, 0);
            if (val < 0 || val > 32 || *end) 
                invalid = 1;
            else 
                params.cache_pre = 32 - val;
            break;
            
        case 'T':;
            float f = strtof(optarg, &end);
            params.timeout = (f * 1000);
            if (*end == ':')
                params.tcp_to_bytes_lim = strtof(end + 1, &end);
            if (*end)
                invalid = 1;
            break;
            
        case 'W':
            f = strtof(optarg, &end);
            params.tls_timeout = (f * 1000);
            if (*end == ':') 
                params.tls_to_count_lim = strtof(end + 1, &end);
            if (*end == ':')
                params.tls_to_bytes_lim = strtof(end + 1, &end);
            if (*end)
                invalid = 1;
            break;
            
        case 'K':
            end = optarg;
            while (end && !invalid) {
                switch (*end) {
                    case 't': 
                        dp->proto |= IS_TCP | IS_HTTPS;
                        break;
                    case 'h': 
                        dp->proto |= IS_TCP | IS_HTTP;
                        break;
                    case 'u': 
                        dp->proto |= IS_UDP;
                        break;
                    case 'i': 
                        dp->proto |= IS_IPV4;
                        break;
                    default:
                        invalid = 1;
                        continue;
                }
                end = strchr(end, ',');
                if (end) end++;
            }
            break;
            
        case 'H':
            if (!dp->hosts && 
                    !(dp->hosts = mem_pool(MF_STATIC, CMP_HOST))) {
                return -1;
            }
            ssize_t size = 0;
            char *data = ftob(optarg, &size);
            if (!data) {
                uniperror("read/parse");
                invalid = 1;
                continue;
            }
            char **d = add((void *)&params.need_free, &params.need_free_n, sizeof(data));
            if (!d) {
                return -1;
            }
            *d = data;
            if (parse_hosts(dp->hosts, data, size)) {
                uniperror("parse_hosts");
                return -1;
            }
            break;
            
        case 'j':
            data = ftob(optarg, &size);
            if (!data) {
                uniperror("read/parse");
                invalid = 1;
                continue;
            }
            if (!dp->ipset 
                    && !(dp->ipset = mem_pool(0, CMP_BITS))) {
                return -1;
            }
            if (parse_ipset(dp->ipset, data, size)) {
                uniperror("parse_ipset");
                invalid = 1;
            }
            free(data);
            break;
            
        case 's':
        case 'd':
        case 'o':
        case 'q':
        case 'f':
            ;
            struct part *part = add((void *)&dp->parts,
                &dp->parts_n, sizeof(struct part));
            if (!part) {
                return -1;
            }
            if (parse_offset(part, optarg)) {
                invalid = 1;
                break;
            }
            switch (rez) {
                case 's': part->m = DESYNC_SPLIT;
                    break;
                case 'd': part->m = DESYNC_DISORDER;
                    break;
                case 'o': part->m = DESYNC_OOB;
                    break;
                case 'q': part->m = DESYNC_DISOOB;
                    break;
                case 'f': part->m = DESYNC_FAKE;
            }
            break;
            
        case 't':
            val = strtol(optarg, &end, 0);
            if (val <= 0 || val > 255 || *end) 
                invalid = 1;
            else
                dp->ttl = val;
            break;
            
        case 'S':
            dp->md5sig = 1;
            break;
            
        case 'O':
            if (parse_offset(&dp->fake_offset, optarg)) {
                invalid = 1;
                break;
            } else dp->fake_offset.m = 1;
            break;
            
        case 'Q':
            end = optarg;
            while (end && !invalid) {
                switch (*end) {
                    case 'r': 
                        dp->fake_mod |= FM_RAND;
                        break;
                    case 'o': 
                        dp->fake_mod |= FM_ORIG;
                        break;
                    case 'm': 
                        if ((end = strchr(end, '='))) {
                            val = strtol(end + 1, &end, 0);
                            if (!(val > INT_MAX || (*end && *end != ','))) {
                                dp->fake_tls_size = val;
                                break;
                            }
                        }
                        __attribute__((fallthrough));
                    default:
                        invalid = 1;
                        continue;
                }
                end = strchr(end, ',');
                if (end) end++;
            }
            break;
            
        case 'n':;
            const char **p = add((void *)&dp->fake_sni_list,
                    &dp->fake_sni_count, sizeof(optarg));
            if (!p) {
                invalid = 1;
                continue;
            }
            *p = optarg;
            break;
            
        case 'l':
            if (dp->fake_data.data) {
                continue;
            }
            dp->fake_data.data = ftob(optarg, &dp->fake_data.size);
            if (!dp->fake_data.data) {
                uniperror("read/parse");
                invalid = 1;
            }
            break;
            
        case 'e':
            val = parse_cform(dp->oob_char, 1, optarg, strlen(optarg));
            if (val != 1) {
                invalid = 1;
            }
            else dp->oob_char[1] = 1;
            break;
            
        case 'M':
            end = optarg;
            while (end && !invalid) {
                switch (*end) {
                    case 'r': 
                        dp->mod_http |= MH_SPACE;
                        break;
                    case 'h': 
                        dp->mod_http |= MH_HMIX;
                        break;
                    case 'd': 
                        dp->mod_http |= MH_DMIX;
                        break;
                    default:
                        invalid = 1;
                        continue;
                }
                end = strchr(end, ',');
                if (end) end++;
            }
            break;
            
        case 'r':
            part = add((void *)&dp->tlsrec,
                &dp->tlsrec_n, sizeof(struct part));
            if (!part) {
                return -1;
            }
            if (parse_offset(part, optarg)
                   || part->pos > 0xffff) {
                invalid = 1;
                break;
            }
            break;
            
        case 'm':
            val = strtol(optarg, &end, 0);
            if (val <= 0 || val > 255 || *end) 
                invalid = 1;
            else {
                dp->tlsminor = val;
                dp->tlsminor_set = 1;
            }
            break;
            
        case 'a':
            val = strtol(optarg, &end, 0);
            if (val < 0 || val > INT_MAX || *end)
                invalid = 1;
            else
                dp->udp_fake_count = val;
            break;
            
        case 'V':
            val = strtol(optarg, &end, 0);
            if (val <= 0 || val > USHRT_MAX)
                invalid = 1;
            else {
                dp->pf[0] = htons(val);
                if (*end == '-') {
                    val = strtol(end + 1, &end, 0);
                    if (val <= 0 || val > USHRT_MAX)
                        invalid = 1;
                }
                if (*end)
                    invalid = 1;
                else
                    dp->pf[1] = htons(val);
            }
            break;
            
        case 'R':
            val = strtol(optarg, &end, 0);
            if (val <= 0 || val > INT_MAX)
                invalid = 1;
            else {
                dp->rounds[0] = val;
                if (*end == '-') {
                    val = strtol(end + 1, &end, 0);
                    if (val <= 0 || val > INT_MAX)
                        invalid = 1;
                }
                if (*end)
                    invalid = 1;
                else
                    dp->rounds[1] = val;
            }
            break;
            
        case 'g':
            val = strtol(optarg, &end, 0);
            if (val <= 0 || val > 255 || *end)
                invalid = 1;
            else {
                params.def_ttl = val;
                params.custom_ttl = 1;
            }
            break;
            
        case 'Y':
            dp->drop_sack = 1;
            break;
        
        case 'Z':
            params.wait_send = 1;
            break;
        
        case 'z':
            params.await_int = atoi(optarg);
            break;
            
        case '0':
            dp->rst = 1;
            break;
            
        case 'C': {
            const char *addr = optarg;
            const char *at = strrchr(addr, '@');
            dp->out_user_len = 0;
            dp->out_pass_len = 0;
            if (at) {
                static const char prefix[] = "socks5://-@";
                if (strncmp(addr, prefix, sizeof(prefix) - 1)
                        || at != addr + sizeof(prefix) - 2 || !at[1]) {
                    invalid = 1;
                    break;
                }
                addr = at + 1;
            }
            memset(&dp->out_addr, 0, sizeof(dp->out_addr));
            int mode = get_addr_scheme(addr, &dp->out_addr);
            if (mode < 0 || (mode & OUT_SUPPORT) != mode || (at && mode)) {
                invalid = 1;
                break;
            }
            if (at) {
                /* -B may replay an option from an earlier group. */
                struct out_credentials *entry = *credentials;
                while (entry && entry->option != optarg) {
                    entry = entry->next;
                }
                if (entry) {
                    memcpy(dp->out_user, entry->user, entry->user_len);
                    memcpy(dp->out_pass, entry->pass, entry->pass_len);
                    dp->out_user_len = entry->user_len;
                    dp->out_pass_len = entry->pass_len;
                } else {
                    if (read_out_credentials(dp)) {
                        fprintf(stderr, "--connect-to: expected a user:password line on stdin within 30 seconds\n");
                        return -1;
                    }
                    entry = malloc(sizeof(*entry));
                    if (!entry) {
                        return -1;
                    }
                    memcpy(entry->user, dp->out_user, dp->out_user_len);
                    memcpy(entry->pass, dp->out_pass, dp->out_pass_len);
                    entry->user_len = dp->out_user_len;
                    entry->pass_len = dp->out_pass_len;
                    entry->option = optarg;
                    entry->next = *credentials;
                    *credentials = entry;
                }
            }
            dp->out_type = mode ? mode : MODE_SOCKS5;
            params.delay_conn = 1;
            break;
        }
        
        #ifdef __linux__
        case 'P':
            params.protect_path = optarg;
            break;
        #endif
        case 0:
            break;
            
        case '?':
            return -1;
            
        default: 
            printf("?: %c\n", rez);
            return -1;
        }
    }
    if (invalid) {
        if (rez == 'C') {
            fprintf(stderr, "invalid value for --connect-to\n");
        } else {
            fprintf(stderr, "invalid value: -%c %s\n", rez, optarg);
        }
        return -1;
    }
    if (all_limited) {
        dp = add_group(dp);
        if (!dp) {
            return -1;
        }
    }
    if ((size_t )params.dp_n > sizeof(dp->bit) * 8) {
        LOG(LOG_E, "too many groups!\n");
    }
    if (params.baddr.sa.sa_family != AF_INET6) {
        params.ipv6 = 0;
    }
    if (!params.mode) params.mode |= (MODE_SOCKS4 | MODE_SOCKS5);
    return 0;
}


void dump_all_cache(void)
{
    for (struct desync_params *dp = params.dp; dp; dp = dp->next) {
        LOG(LOG_S, "group: %d (%s), triggered: %d, pri: %d, calls: %d\n", dp->id, dp->str, dp->fail_count, dp->pri, dp->calls);
        if (dp->cache_file) {
            if (!strcmp(dp->cache_file, "-")) {
                dump_cache(params.mempool, stdout, dp);
            }
            else {
                FILE *f = fopen(dp->cache_file, "w");
                if (!f) {
                    perror("fopen");
                    return;
                }
                dump_cache(params.mempool, f, dp);
                fclose(f);
            }
        }
    }
}


int init(void)
{
    if (!params.def_ttl) {
        if ((params.def_ttl = get_default_ttl()) < 1) {
            return -1;
        }
    }
    srand((unsigned int)time(0));
    
    #ifdef DAEMON
    if (params.daemonize && daemon(0, 0) < 0) {
        return -1;
    }
    if (params.pid_file 
            && (params.pid_fd = init_pid_file(params.pid_file)) < 0) {
        return -1;
    }
    #endif
    
    #ifndef _WIN32
    struct rlimit r = { 0 };
    rlim_t mc = params.max_open * 3 + 10;
    
    if (getrlimit(RLIMIT_NOFILE, &r) < 0) {
        uniperror("getrlimit");
    }
    else if (r.rlim_cur < mc) {
        r.rlim_cur = r.rlim_max < mc ? r.rlim_max : mc;
        
        if (setrlimit(RLIMIT_NOFILE, &r) < 0) {
            uniperror("setrlimit");
        }
    }
    #endif
    return 0;
}


int main(int argc, char **argv) 
{
    #ifdef _WIN32
    WSADATA wsa;
    
    if (WSAStartup(MAKEWORD(2, 2), &wsa)) {
        uniperror("WSAStartup");
        return -1;
    }
    if (register_winsvc(argc, argv)) {
        return 0;
    }
    #endif
    
    const char *local_port = getenv("SS_LOCAL_PORT");
    if (local_port) {
        params.laddr.in.sin_port = htons(atoi(local_port));
        #ifdef __linux__
        if (!access("protect_path", F_OK)) {
            params.protect_path = "protect_path";
        }
        #endif
        params.mode |= MODE_SHADOWSOCKS;
    }
    char *cmd_line = 0;
    const char *env_options = getenv("SS_PLUGIN_OPTIONS");
    
    if (env_options) {
        cmd_line = calloc(strlen(env_options) + 1, 1);
        strcpy(cmd_line, env_options);
        
        argc = 1;
        argv = calloc(64, sizeof(char *));
        argv[0] = cmd_line;
        
        for (char *c = cmd_line; *c && argc < 64; c++) {
            if (*c == ' ') {
                *c = 0;
                continue;
            }
            if (c == cmd_line || !c[-1]) {
                argv[argc++] = c;
            }
        }
    }
    
    struct out_credentials *credentials = NULL;
    int status = parse_args(argc, argv, &credentials);
    while (credentials) {
        struct out_credentials *next = credentials->next;
        free(credentials);
        credentials = next;
    }
    if (status) {
        clear_params(cmd_line, argv);
        return status - 1;
    }
    LOG(LOG_S, "listen address: %s:%d\n", 
        straddr(params.laddr).s, ntohs(params.laddr.in.sin_port));
    
    if (init() < 0 || run(&params.laddr) < 0) {
        clear_params(cmd_line, argv);
        return -1;
    }
    dump_all_cache();
    clear_params(cmd_line, argv);
    return 0;
}
