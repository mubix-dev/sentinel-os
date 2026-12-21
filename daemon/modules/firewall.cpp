#include "firewall.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <sstream>

namespace sentinel {

static const char* kModule = "fw";
static const char* kBlockFile = "/var/lib/sentinel/fw_block.txt";
static const std::string kCgroupRoot = "/sys/fs/cgroup";
static const std::string kCgroupName = "sentinel_blocked";

bool Firewall::start() {
    block_list_ = load_list(kBlockFile);
    blocking_ready_ = setup_blocking();

    running_ = true;
    thread_ = std::thread(&Firewall::loop, this);
    bus().info(kModule, std::string("Connection monitor started; app blocking ") +
                            (blocking_ready_ ? "ready" : "UNAVAILABLE") +
                            (block_list_.empty() ? "" : " (" + std::to_string(block_list_.size()) +
                                                            " apps on the block list)"));
    return true;
}

bool Firewall::setup_blocking() {
    if (!file_exists(kCgroupRoot + "/cgroup.controllers")) {
        bus().error(kModule, "cgroup v2 not mounted at " + kCgroupRoot + " - blocking disabled");
        return false;
    }
    cgroup_dir_ = kCgroupRoot + "/" + kCgroupName;
    if (mkdir(cgroup_dir_.c_str(), 0755) != 0 && errno != EEXIST) {
        bus().error(kModule, "cannot create " + cgroup_dir_ + ": " + strerror(errno));
        cgroup_dir_.clear();
        return false;
    }

    run_cmd({"nft", "delete", "table", "inet", "sentinel"});
    std::string out;
    int rc = run_cmd({"nft", "add", "table", "inet", "sentinel"}, &out);
    if (rc == 0)
        rc = run_cmd({"nft", "add", "chain", "inet", "sentinel", "out",
                      "{ type filter hook output priority 0 ; policy accept ; }"}, &out);
    if (rc == 0)
        rc = run_cmd({"nft", "add", "rule", "inet", "sentinel", "out", "socket", "cgroupv2", "level", "1",
                      "\"" + kCgroupName + "\"", "counter", "drop"}, &out);
    if (rc != 0) {
        bus().error(kModule, "nftables setup failed (is the nft package installed?): " + trim(out));
        run_cmd({"nft", "delete", "table", "inet", "sentinel"});
        return false;
    }
    return true;
}

void Firewall::stop() {
    running_ = false;
    if (thread_.joinable()) thread_.join();
    remove_blocking();
}

void Firewall::remove_blocking() {
    std::lock_guard<std::mutex> lock(mu_);
    for (int pid : blocked_pids()) move_back(pid);
    if (blocking_ready_) run_cmd({"nft", "delete", "table", "inet", "sentinel"});
    if (!cgroup_dir_.empty()) rmdir(cgroup_dir_.c_str());
    blocking_ready_ = false;
}

void Firewall::loop() {
    while (running_) {
        scan();
        for (int i = 0; i < 10 && running_; i++) usleep(100 * 1000);
    }
}

void Firewall::scan() {
    std::vector<Connection> conns = read_connections();

    std::lock_guard<std::mutex> lock(mu_);
    enforce_block_list();

    std::vector<int> blocked = blocked_pids();
    for (auto& c : conns) {
        if (c.pid <= 0) continue;
        c.comm = proc_comm(c.pid);
        c.exe = proc_exe(c.pid);
        c.blocked = std::find(blocked.begin(), blocked.end(), c.pid) != blocked.end();
    }
    close_open_connections(conns);
    conns.erase(std::remove_if(conns.begin(), conns.end(), [](const Connection& c) { return !c.has_remote; }),
                conns.end());
    connections_ = std::move(conns);
    g_counters.conns = connections_.size();
    g_counters.fw_blocked_apps = block_list_.size();

    for (auto it = origin_.begin(); it != origin_.end();)
        it = file_exists("/proc/" + std::to_string(it->first)) ? std::next(it) : origin_.erase(it);
}

bool Firewall::on_block_list(int pid) {
    std::string exe = proc_exe(pid);
    if (exe.empty()) return false;
    return block_list_.count(exe) || block_list_.count(proc_comm(pid)) || block_list_.count(basename_of(exe));
}

void Firewall::enforce_block_list() {
    if (!blocking_ready_) return;

    for (int pid : blocked_pids())
        if (!on_block_list(pid)) move_back(pid);

    if (block_list_.empty()) return;
    for (int pid : list_pids()) {
        if (is_protected_pid(pid) || !on_block_list(pid)) continue;
        std::string current = proc_cgroup(pid);
        if (current == "/" + kCgroupName) continue;
        if (write_file(cgroup_dir_ + "/cgroup.procs", std::to_string(pid))) {
            origin_[pid] = current;
            bus().warning(kModule, "Internet blocked for " + proc_comm(pid) + " (pid " + std::to_string(pid) + ")");
        }
    }
}

void Firewall::close_open_connections(const std::vector<Connection>& conns) {
    std::vector<std::string> cmd = {"ss", "-K", "-H", "-a", "-t", "-u"};
    size_t options = cmd.size();
    int tcp_count = 0;
    for (const auto& c : conns) {
        if (!c.blocked || c.state == "SYN_SENT") continue;
        if (!c.has_remote && c.local_port < 32768) continue;
        if (cmd.size() > options) cmd.push_back("or");
        if (c.has_remote)
            cmd.insert(cmd.end(), {"(", "src", c.local, "and", "dst", c.remote, ")"});
        else
            cmd.insert(cmd.end(), {"(", "sport", "=", ":" + std::to_string(c.local_port), "and", "dport", "=", ":0", ")"});
        if (starts_with(c.proto, "tcp")) tcp_count++;
    }
    if (cmd.size() == options) return;

    std::string out;
    int rc = run_cmd(cmd, &out);
    if (rc != 0)
        bus().error(kModule, "could not close open connections (is iproute2 installed?): " + trim(out));
    else if (tcp_count > 0 && !trim(out).empty())
        bus().info(kModule, "Closed " + std::to_string(tcp_count) + " open connections of blocked apps");
}

void Firewall::move_back(int pid) {
    auto it = origin_.find(pid);
    bool moved = it != origin_.end() && write_file(kCgroupRoot + it->second + "/cgroup.procs", std::to_string(pid));
    if (!moved) write_file(kCgroupRoot + "/cgroup.procs", std::to_string(pid));
    origin_.erase(pid);
}

std::vector<int> Firewall::blocked_pids() {
    std::vector<int> pids;
    if (cgroup_dir_.empty()) return pids;
    std::istringstream in(read_file(cgroup_dir_ + "/cgroup.procs"));
    std::string line;
    while (std::getline(in, line))
        if (int pid = std::atoi(line.c_str()); pid > 0) pids.push_back(pid);
    return pids;
}

static std::string decode_address(const std::string& hex, bool v6, bool& outside) {
    size_t colon = hex.find(':');
    std::string ip = hex.substr(0, colon);
    unsigned port = static_cast<unsigned>(strtoul(hex.substr(colon + 1).c_str(), nullptr, 16));
    char text[INET6_ADDRSTRLEN] = "?";

    if (!v6) {
        in_addr a{};
        a.s_addr = static_cast<uint32_t>(strtoul(ip.c_str(), nullptr, 16));
        inet_ntop(AF_INET, &a, text, sizeof text);
        outside = a.s_addr != 0 && (ntohl(a.s_addr) >> 24) != 127;
        return std::string(text) + ":" + std::to_string(port);
    }
    in6_addr a{};
    for (int i = 0; i < 4; i++) {
        uint32_t word = static_cast<uint32_t>(strtoul(ip.substr(i * 8, 8).c_str(), nullptr, 16));
        memcpy(&a.s6_addr[i * 4], &word, 4);
    }
    inet_ntop(AF_INET6, &a, text, sizeof text);
    bool loopback = IN6_IS_ADDR_LOOPBACK(&a) || (IN6_IS_ADDR_V4MAPPED(&a) && a.s6_addr[12] == 127);
    outside = !IN6_IS_ADDR_UNSPECIFIED(&a) && !loopback;
    return "[" + std::string(text) + "]:" + std::to_string(port);
}

std::vector<Firewall::Connection> Firewall::read_connections() {
    std::map<unsigned long, int> owner;
    for (int pid : list_pids()) {
        std::string fd_dir = "/proc/" + std::to_string(pid) + "/fd";
        DIR* d = opendir(fd_dir.c_str());
        if (!d) continue;
        while (dirent* e = readdir(d)) {
            char target[64];
            ssize_t n = readlink((fd_dir + "/" + e->d_name).c_str(), target, sizeof target - 1);
            if (n <= 0) continue;
            target[n] = '\0';
            if (strncmp(target, "socket:[", 8) == 0) owner.emplace(strtoul(target + 8, nullptr, 10), pid);
        }
        closedir(d);
    }

    static const char* tcp_states[] = {"?", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2",
                                       "TIME_WAIT", "CLOSE", "CLOSE_WAIT", "LAST_ACK", "LISTEN", "CLOSING"};
    std::vector<Connection> out;
    for (std::string proto : {"tcp", "tcp6", "udp", "udp6"}) {
        bool v6 = proto.back() == '6';
        bool tcp = starts_with(proto, "tcp");
        std::istringstream in(read_file("/proc/net/" + proto, 4 << 20));
        std::string line;
        std::getline(in, line);
        while (std::getline(in, line)) {
            std::istringstream ls(line);
            std::string sl, local, remote, st, queues, timer, retr, uid, timeout;
            unsigned long inode = 0;
            if (!(ls >> sl >> local >> remote >> st >> queues >> timer >> retr >> uid >> timeout >> inode)) continue;
            int state = static_cast<int>(strtol(st.c_str(), nullptr, 16));
            if (inode == 0 || (tcp && (state == 0x0A || state == 0x06))) continue;

            bool outside = false, unused = false;
            Connection c;
            c.remote = decode_address(remote, v6, outside);
            c.has_remote = remote.substr(remote.find(':') + 1) != "0000";
            if (!outside && (tcp || c.has_remote)) continue;
            c.local = decode_address(local, v6, unused);
            c.local_port = static_cast<unsigned>(strtoul(local.substr(local.find(':') + 1).c_str(), nullptr, 16));
            c.proto = proto;
            c.state = !tcp ? "CONNECTED" : (state >= 1 && state <= 11 ? tcp_states[state] : "?");
            c.pid = owner.count(inode) ? owner[inode] : -1;
            out.push_back(c);
        }
    }
    return out;
}

std::string Firewall::status_json() {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::string> blocked;
    for (const auto& b : block_list_) blocked.push_back(json_quote(b));
    return Json()
        .add("name", name())
        .add("running", running_.load())
        .add("blocking_ready", blocking_ready_)
        .raw("blocked", json_list(blocked))
        .add("connections", connections_.size())
        .str();
}

std::string Firewall::handle(const std::vector<std::string>& args) {
    std::string sub = args.size() > 1 ? args[1] : "";

    if (sub == "list" || sub == "status") return Json().add("ok", true).raw("fw", status_json()).str();

    if (sub == "conns") {
        std::lock_guard<std::mutex> lock(mu_);
        std::vector<std::string> list;
        for (const auto& c : connections_)
            list.push_back(Json()
                               .add("proto", c.proto)
                               .add("local", c.local)
                               .add("remote", c.remote)
                               .add("state", c.state)
                               .add("pid", c.pid)
                               .add("comm", c.comm)
                               .add("exe", c.exe)
                               .add("blocked", c.blocked)
                               .str());
        return Json().add("ok", true).raw("conns", json_list(list)).str();
    }

    if ((sub == "block" || sub == "unblock") && args.size() >= 3) {
        std::string target = args[2];
        for (size_t i = 3; i < args.size(); i++) target += " " + args[i];

        std::lock_guard<std::mutex> lock(mu_);
        if (sub == "block") {
            if (!blocking_ready_) return json_error("blocking unavailable (cgroup v2 / nftables setup failed)");
            block_list_.insert(target);
            bus().warning(kModule, "Added to block list: " + target);
        } else {
            block_list_.erase(target);
            bus().info(kModule, "Removed from block list: " + target + " (new connections allowed)");
        }
        save_list(kBlockFile, block_list_);
        enforce_block_list();
        return Json().add("ok", true).str();
    }
    return json_error("usage: fw conns | fw list | fw block <exe|name> | fw unblock <exe|name>");
}

}
