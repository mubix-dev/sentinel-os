#pragma once

#include <atomic>
#include <map>
#include <mutex>
#include <set>
#include <thread>

#include "../core/common.h"
#include "module.h"

namespace sentinel {

class Firewall : public Module {
public:
    const char* name() const override { return "fw"; }
    bool start() override;
    void stop() override;
    std::string status_json() override;
    std::string handle(const std::vector<std::string>& args) override;

private:
    struct Connection {
        std::string proto, local, remote, state;
        int pid = -1;
        unsigned local_port = 0;
        bool has_remote = true;
        std::string comm, exe;
        bool blocked = false;
    };

    bool setup_blocking();
    void remove_blocking();
    void loop();
    void scan();
    void enforce_block_list();
    bool on_block_list(int pid);
    void close_open_connections(const std::vector<Connection>& conns);
    void move_back(int pid);
    std::vector<int> blocked_pids();
    std::vector<Connection> read_connections();

    std::string cgroup_dir_;
    bool blocking_ready_ = false;
    std::atomic<bool> running_{false};
    std::thread thread_;

    std::mutex mu_;
    std::set<std::string> block_list_;
    std::map<int, std::string> origin_;
    std::vector<Connection> connections_;
};

}
