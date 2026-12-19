#include "server.h"

#include <grp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstring>

#include "common.h"

namespace sentinel {

bool ControlServer::start(const std::string& path, Dispatcher dispatch) {
    path_ = path;
    dispatch_ = std::move(dispatch);

    listen_fd_ = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd_ < 0) return false;

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);
    unlink(path.c_str());
    if (bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0 || listen(listen_fd_, 16) < 0) {
        close(listen_fd_);
        listen_fd_ = -1;
        return false;
    }

    if (group* g = getgrnam("sentinel")) {
        if (chown(path.c_str(), 0, g->gr_gid) != 0) {  }
        chmod(path.c_str(), 0660);
    } else {
        chmod(path.c_str(), 0600);
    }

    running_ = true;
    thread_ = std::thread(&ControlServer::accept_loop, this);
    return true;
}

void ControlServer::stop() {
    running_ = false;
    if (thread_.joinable()) thread_.join();
    if (listen_fd_ >= 0) close(listen_fd_);
    listen_fd_ = -1;
    unlink(path_.c_str());
}

void ControlServer::accept_loop() {
    while (running_) {
        pollfd p{listen_fd_, POLLIN, 0};
        if (poll(&p, 1, 500) <= 0) continue;
        int client = accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
        if (client >= 0) std::thread(&ControlServer::serve_client, this, client).detach();
    }
}

void ControlServer::serve_client(int fd) {
    std::string line;
    char buf[512];
    while (line.size() < 4096 && line.find('\n') == std::string::npos) {
        pollfd p{fd, POLLIN, 0};
        if (poll(&p, 1, 2000) <= 0) break;
        ssize_t n = read(fd, buf, sizeof buf);
        if (n <= 0) break;
        line.append(buf, static_cast<size_t>(n));
    }
    line = line.substr(0, line.find('\n'));

    std::string reply = dispatch_(trim(line)) + "\n";
    size_t sent = 0;
    while (sent < reply.size()) {
        ssize_t n = write(fd, reply.data() + sent, reply.size() - sent);
        if (n <= 0) break;
        sent += static_cast<size_t>(n);
    }
    close(fd);
}

}
