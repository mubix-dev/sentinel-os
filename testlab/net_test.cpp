#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

int main(int argc, char** argv) {
    const char* host = argc > 1 ? argv[1] : "1.1.1.1";
    int port = argc > 2 ? atoi(argv[2]) : 80;
    printf("net_test (pid %d): connecting to %s:%d every 2 s. Ctrl+C to stop.\n", getpid(), host, port);

    for (int n = 1;; n++) {
        char when[16];
        time_t t = time(nullptr);
        strftime(when, sizeof when, "%H:%M:%S", localtime(&t));

        int fd = socket(AF_INET, SOCK_STREAM, 0);
        timeval tv{3, 0};
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(static_cast<uint16_t>(port));
        inet_pton(AF_INET, host, &a.sin_addr);

        if (connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) < 0) {
            printf("[%s] #%d \033[1;31mBLOCKED / FAILED\033[0m: %s\n", when, n, strerror(errno));
        } else {
            const char* req = "HEAD / HTTP/1.0\r\nHost: example\r\n\r\n";
            if (write(fd, req, strlen(req)) < 0) {  }
            char buf[64] = {0};
            ssize_t r = read(fd, buf, sizeof buf - 1);
            if (r > 0) {
                char* eol = strpbrk(buf, "\r\n");
                if (eol) *eol = '\0';
                printf("[%s] #%d \033[1;32mOK\033[0m: %s\n", when, n, buf);
            } else {
                printf("[%s] #%d connected, no reply: %s\n", when, n, strerror(errno));
            }
        }
        fflush(stdout);
        sleep(2);
        close(fd);
    }
}
