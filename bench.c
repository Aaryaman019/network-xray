// Traffic generator for overhead.py.
//   bench server         answers both tests on port 8080
//   bench bulk SECONDS   sends data as fast as possible, prints bytes the server received per second
//   bench small SECONDS  sends a tiny message back and forth, prints round trips per second
//                        (worst case for nxray: almost no data, nearly all the work is per packet)
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static char buf[128 * 1024];

static double now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static void serve(int c)	// the first byte says which test it is: 'B' bulk, 'S' small
{
	long long total = read(c, buf, 64);
	ssize_t n;

	if (total <= 0)
		return;
	if (buf[0] == 'S') {
		do {
			if (write(c, buf, 64) != 64)
				return;
		} while (read(c, buf, 64) > 0);
		return;
	}
	while ((n = read(c, buf, sizeof(buf))) > 0)
		total += n;
	if (write(c, &total, sizeof(total)) < 0)
		perror("server");
}

int main(int argc, char **argv)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(8080) };
	int one = 1, s = socket(AF_INET, SOCK_STREAM, 0);
	double start, end;
	long long n = 0;

	if (argc < 2)
		return fprintf(stderr, "usage: bench server | bulk SECONDS | small SECONDS\n"), 2;
	signal(SIGPIPE, SIG_IGN);
	inet_pton(AF_INET, "10.0.2.2", &a.sin_addr);
	if (!strcmp(argv[1], "server")) {
		setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
		if (bind(s, (void *)&a, sizeof(a)) || listen(s, 8))
			return perror("server"), 1;
		for (;;) {
			int c = accept(s, NULL, NULL);
			if (c < 0)
				continue;
			setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
			serve(c);
			close(c);
		}
	}
	if (argc < 3 || connect(s, (void *)&a, sizeof(a)))
		return perror("client"), 1;
	setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	start = now();
	end = start + atof(argv[2]);
	if (!strcmp(argv[1], "bulk")) {
		memset(buf, 'B', sizeof(buf));
		while (now() < end)
			if (write(s, buf, sizeof(buf)) <= 0)
				return perror("client"), 1;
		shutdown(s, SHUT_WR);		// tell the server we are done, then ask how much arrived
		if (read(s, &n, sizeof(n)) != sizeof(n))
			return perror("client"), 1;
	} else {
		memset(buf, 'S', 64);
		while (now() < end) {
			if (write(s, buf, 64) != 64 || read(s, buf, 64) <= 0)
				return perror("client"), 1;
			n++;
		}
	}
	printf("%.0f\n", n / (now() - start));
	return 0;
}
