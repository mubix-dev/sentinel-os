#pragma once

#include <atomic>
#include <functional>
#include <string>
#include <thread>

namespace sentinel {

class ControlServer {
public:
    using Dispatcher = std::function<std::string(const std::string& line)>;

    bool start(const std::string& path, Dispatcher dispatch);
    void stop();

private:
    void accept_loop();
    void serve_client(int fd);

    std::string path_;
    Dispatcher dispatch_;
    int listen_fd_ = -1;
    std::atomic<bool> running_{false};
    std::thread thread_;
};

}
