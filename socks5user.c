#include "proxy.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <assert.h>

#include "params.h"
#include "conev.h"
#include "extend.h"
#include "error.h"
#include "packets.h"

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    
    #define close(fd) closesocket(fd)
    #define SHUT_RDWR SD_BOTH
#else
    #include <errno.h>
    #include <unistd.h>
    #include <fcntl.h>
    
    #include <sys/socket.h>
    #include <arpa/inet.h>
    #include <netinet/tcp.h>
    #include <netdb.h>

    #if defined(__linux__) && defined(__GLIBC__)
        extern int accept4(int, struct sockaddr *__restrict, socklen_t *__restrict, int);
    #endif
    #ifdef __linux__
        /* For SO_ORIGINAL_DST only (which is 0x50) */
        #include "linux/netfilter_ipv4.h"
        #ifndef IP6T_SO_ORIGINAL_DST
        #define IP6T_SO_ORIGINAL_DST SO_ORIGINAL_DST
        #endif
    #endif
#endif

static struct desync_params *add_group (void) {
	struct desync_params *dp = calloc (1, sizeof (*dp));
	if (!dp)
		return NULL;
	dp->id = 0;
	dp->bit = params.dp_full_mask;
	dp->str = "";
	return dp;
	}

int parse_offset (struct part *part, const char *str);
void *add (void **root, int *n, size_t ss);

int handle_s5_user (struct poolhd *pool, struct eval *val, struct buffer *buff, ssize_t n, union sockaddr_u *dst) {
	if (n < 2)
		return -1;
	ssize_t ul = (uint8_t) buff->data [1];
	if (n < 3 + ul)
		return -1;
	ssize_t pl = (uint8_t) buff->data [2 + ul];
	if (n != 3 + ul + pl)
		return -1;
	if (ul > 0) {
	    LOG (LOG_S, "username: %.*s\n", (int) ul, buff->data + 2);
	    struct desync_params *dp = add_group ();
	    if (!dp)
	    	return -1;
	    buff->data [2 + ul] = 0;
	    char *ctx = NULL;
	    for (char *ss = strtok_r (buff->data + 2, ",", &ctx); ss; ss = strtok_r (NULL, ",", &ctx)) {
	    	if (!*ss)
	    		continue;
	    	int kind = -1;
			switch (ss [0]) {
				case 'r': kind = 0; break;
				case 's': kind = DESYNC_SPLIT; break;
				case 'd': kind = DESYNC_DISORDER; break;
				case 'o': kind = DESYNC_OOB; break;
				case 'q': kind = DESYNC_DISOOB; break;
				case 'f': kind = DESYNC_FAKE; break;
				case 'R':
					val->retry_count = strtol (ss + 1, NULL, 10);
					continue;
				default:
					LOG (LOG_E, "invalid username: %.*s\n", (int) ul, buff->data + 2);
					break;
				}
			struct part *part = add ((void *) &dp->parts, &dp->parts_n, sizeof (struct part));
			if (kind < 0 || !part || parse_offset (part, ss + 1)) {
				free (dp->parts);
				free (dp);
				uint8_t a [2] = { 1, 255 };
				send (val->fd, (char *) a, sizeof (a), 0);
				return -1;
				}
			part->m = kind;
	    	}
		val->dp = dp;
		val->dp_own = 1;
		}
	val->flag = FLAG_S5;
    uint8_t a [2] = { 1, 0 };
    if (send (val->fd, (char *) a, sizeof (a), 0) < 0) {
        uniperror ("send");
        return -1;
    	}
	return 0;
	}
