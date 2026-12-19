#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstring>
#include <memory>

#include "core/common.h"
#include "core/server.h"
#include "core/stats.h"
#include "modules/firewall.h"
#include "modules/usb_guardian.h"

using namespace sentinel;

static std::atomic<bool> g_running{true};
static void on_stop_signal(int) { g_running = false; }

static void daemonize() {
    if (fork() > 0) exit(0);
    setsid();
    if (fork() > 0) exit(0);
    umask(027);
    if (chdir("/") != 0) {  }
    int fd = open("/dev/null", O_RDWR);
    dup2(fd, STDIN_FILENO);
    dup2(fd, STDOUT_FILENO);
    dup2(fd, STDERR_FILENO);
    if (fd > 2) close(fd);
}

static std::string dispatch(const std::string& line, StatsPublisher& stats, const std::vector<Module*>& modules) {
    std::vector<std::string> args = split_ws(line);
    std::string cmd = args.empty() ? "status" : args[0];

    if (cmd == "status") {
        SharedStats s = stats.snapshot();
        std::vector<std::string> mods;
        for (Module* m : modules) mods.push_back(m->status_json());
        return Json()
            .add("ok", true)
            .add("pid", getpid())
            .add("cpu", s.cpu_pct)
            .add("mem", s.mem_pct)
            .add("alerts_open", s.alerts_open)
            .add("usb_pending", s.usb_pending)
            .add("fw_blocked_apps", s.fw_blocked_apps)
            .add("conns", s.conns)
            .add("uptime_s", (now_ms() - s.start_ms) / 1000)
            .raw("modules", json_list(mods))
            .str();
    }
    if (cmd == "events") {
        uint64_t since = args.size() > 1 ? std::strtoull(args[1].c_str(), nullptr, 10) : 0;
        std::vector<std::string> list;
        for (const auto& e : bus().recent(since)) list.push_back(e.to_json());
        return Json().add("ok", true).raw("events", json_list(list)).str();
    }
    if (cmd == "alerts") {
        std::vector<std::string> list;
        for (const auto& a : alerts().list()) list.push_back(a.to_json());
        return Json().add("ok", true).raw("alerts", json_list(list)).str();
    }
    if (cmd == "alert" && args.size() == 3) {
        return alerts().act(std::strtoull(args[1].c_str(), nullptr, 10), args[2]);
    }
    for (Module* m : modules)
        if (cmd == m->name()) return m->handle(args);

    return json_error("unknown command '" + cmd +
                      "'. Commands: status | events [since] | alerts | alert <id> <approve|block|allow> | "
                      "usb list|approve|block | fw conns|list|block|unblock");
}

int main(int argc, char** argv) {
    std::string socket_path = "/run/sentinel.sock";
    bool foreground = false, use_usb = true, use_fw = true, usb_block = true;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "-f") foreground = true;
        else if (a == "-s" && i + 1 < argc) socket_path = argv[++i];
        else if (a == "--no-usb") use_usb = false;
        else if (a == "--no-fw") use_fw = false;
        else if (a == "--usb-monitor-only") usb_block = false;
        else {
            fprintf(stderr, "usage: sentineld [-f] [-s socket] [--no-usb] [--no-fw] [--usb-monitor-only]\n");
            return 2;
        }
    }
    if (geteuid() != 0) {
        fprintf(stderr, "sentineld must run as root (USB authorization, cgroups and nftables need it)\n");
        return 1;
    }

    if (!foreground) daemonize();
    struct sigaction sa {};
    sa.sa_handler = on_stop_signal;
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    signal(SIGPIPE, SIG_IGN);

    mkdir("/var/lib/sentinel", 0750);
    mkdir("/var/log/sentinel", 0755);
    open_log("/var/log/sentinel/events.log", foreground);
    save_file("/run/sentineld.pid", std::to_string(getpid()) + "\n");

    std::atomic<bool> logger_stop{false};
    std::thread logger([&logger_stop] {
        Event e;
        while (true) {
            if (bus().pop(e, 300)) {
                bus().remember(e);
                log_event(e);
            } else if (logger_stop) {
                break;
            }
        }
    });
    bus().info("core", "SentinelOS starting (pid " + std::to_string(getpid()) + ")");

    StatsPublisher stats;
    if (!stats.open()) bus().error("core", "shared memory / semaphore setup failed");

    std::vector<std::unique_ptr<Module>> all;
    if (use_usb) all.push_back(std::make_unique<UsbGuardian>(usb_block));
    if (use_fw) all.push_back(std::make_unique<Firewall>());
    std::vector<Module*> running;
    for (auto& m : all) {
        if (m->start()) running.push_back(m.get());
        else bus().error("core", std::string("module ") + m->name() + " failed to start");
    }

    ControlServer server;
    bool server_ok = server.start(socket_path, [&](const std::string& line) { return dispatch(line, stats, running); });
    if (server_ok) bus().info("core", "Control socket ready at " + socket_path);
    else bus().error("core", "cannot open control socket " + socket_path + ": " + strerror(errno));

    while (g_running) {
        stats.update();
        for (int i = 0; i < 10 && g_running; i++) usleep(100 * 1000);
    }

    bus().info("core", "Shutting down: restoring USB policy, removing firewall rules");
    server.stop();
    for (auto it = running.rbegin(); it != running.rend(); ++it) (*it)->stop();
    stats.close();
    logger_stop = true;
    logger.join();
    unlink("/run/sentineld.pid");
    return 0;
}
