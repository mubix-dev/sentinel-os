#include "common.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <cmath>
#include <cstdlib>
#include <ctime>
#include <sstream>

namespace sentinel {

Counters g_counters;

std::string json_escape(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof buf, "\\u%04x", c);
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out;
}

std::string json_quote(const std::string& s) { return "\"" + json_escape(s) + "\""; }

std::string json_list(const std::vector<std::string>& items) {
    std::string out = "[";
    for (size_t i = 0; i < items.size(); i++) out += (i ? "," : "") + items[i];
    return out + "]";
}

Json& Json::raw(const std::string& key, const std::string& json) {
    if (!body_.empty()) body_ += ",";
    body_ += json_quote(key) + ":" + json;
    return *this;
}

std::string Json::format_number(double v) {
    if (!std::isfinite(v)) return "null";
    char buf[32];
    snprintf(buf, sizeof buf, "%.2f", v);
    return buf;
}

std::string json_error(const std::string& message) { return Json().add("ok", false).add("error", message).str(); }

EventBus& bus() {
    static EventBus instance;
    return instance;
}

std::string Event::to_json() const {
    return Json().add("id", id).add("ts", ts).add("module", module).add("level", level).add("text", text).str();
}

void EventBus::publish(const std::string& module, const std::string& level, const std::string& text) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        queue_.push_back(Event{next_id_++, now_ms(), module, level, text});
        if (queue_.size() > 5000) queue_.pop_front();
    }
    cv_.notify_one();
}

bool EventBus::pop(Event& out, int timeout_ms) {
    std::unique_lock<std::mutex> lock(mu_);
    if (!cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), [this] { return !queue_.empty(); }))
        return false;
    out = queue_.front();
    queue_.pop_front();
    return true;
}

void EventBus::remember(const Event& e) {
    std::lock_guard<std::mutex> lock(history_mu_);
    history_.push_back(e);
    if (history_.size() > 1000) history_.pop_front();
}

std::vector<Event> EventBus::recent(uint64_t since_id) {
    std::lock_guard<std::mutex> lock(history_mu_);
    std::vector<Event> out;
    for (const auto& e : history_)
        if (e.id > since_id) out.push_back(e);
    if (out.size() > 200) out.erase(out.begin(), out.end() - 200);
    return out;
}

AlertStore& alerts() {
    static AlertStore instance;
    return instance;
}

std::string Alert::to_json() const {
    return Json()
        .add("id", id)
        .add("ts", ts)
        .add("module", module)
        .add("kind", kind)
        .add("name", name)
        .add("detail", detail)
        .add("state", state)
        .add("key", key)
        .str();
}

uint64_t AlertStore::add(Alert a) {
    std::lock_guard<std::mutex> lock(mu_);
    a.id = next_id_++;
    a.ts = now_ms();
    alerts_.push_back(a);
    if (alerts_.size() > 300) alerts_.erase(alerts_.begin());
    return a.id;
}

std::vector<Alert> AlertStore::list() {
    std::lock_guard<std::mutex> lock(mu_);
    return alerts_;
}

bool AlertStore::get(uint64_t id, Alert& out) {
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& a : alerts_)
        if (a.id == id) { out = a; return true; }
    return false;
}

void AlertStore::set_state(uint64_t id, const std::string& state) {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto& a : alerts_)
        if (a.id == id) a.state = state;
}

size_t AlertStore::open_count() {
    std::lock_guard<std::mutex> lock(mu_);
    size_t n = 0;
    for (const auto& a : alerts_)
        if (a.state == "pending") n++;
    return n;
}

void AlertStore::register_handler(const std::string& module, AlertHandler fn) {
    std::lock_guard<std::mutex> lock(mu_);
    handlers_[module] = std::move(fn);
}

std::string AlertStore::act(uint64_t id, const std::string& action) {
    Alert alert;
    AlertHandler handler;
    {
        std::lock_guard<std::mutex> lock(mu_);
        bool found = false;
        for (const auto& a : alerts_)
            if (a.id == id) { alert = a; found = true; }
        if (!found) return json_error("no such alert");
        if (!handlers_.count(alert.module)) return json_error("no handler for " + alert.module);
        handler = handlers_[alert.module];
    }
    std::string reply = handler(alert, action);
    set_state(id, alert.state);
    return reply;
}

int64_t now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

std::vector<std::string> split_ws(const std::string& s) {
    std::vector<std::string> out;
    std::istringstream in(s);
    std::string word;
    while (in >> word) out.push_back(word);
    return out;
}

std::string basename_of(const std::string& path) {
    size_t i = path.find_last_of('/');
    return i == std::string::npos ? path : path.substr(i + 1);
}

bool starts_with(const std::string& s, const std::string& prefix) { return s.compare(0, prefix.size(), prefix) == 0; }

std::string read_file(const std::string& path, size_t max) {
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    std::string out;
    char buf[4096];
    ssize_t n;
    while (out.size() < max && (n = read(fd, buf, sizeof buf)) > 0) out.append(buf, static_cast<size_t>(n));
    close(fd);
    if (out.size() > max) out.resize(max);
    return out;
}

static bool write_all(int fd, const std::string& data) {
    if (fd < 0) return false;
    ssize_t n = write(fd, data.data(), data.size());
    close(fd);
    return n == static_cast<ssize_t>(data.size());
}

bool write_file(const std::string& path, const std::string& data) {
    return write_all(open(path.c_str(), O_WRONLY | O_CLOEXEC), data);
}

bool save_file(const std::string& path, const std::string& data) {
    return write_all(open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0640), data);
}

bool file_exists(const std::string& path) { return access(path.c_str(), F_OK) == 0; }

std::set<std::string> load_list(const std::string& path) {
    std::set<std::string> items;
    std::istringstream in(read_file(path));
    std::string line;
    while (std::getline(in, line))
        if (!trim(line).empty()) items.insert(trim(line));
    return items;
}

void save_list(const std::string& path, const std::set<std::string>& items) {
    std::string all;
    for (const auto& s : items) all += s + "\n";
    save_file(path, all);
}

std::string proc_comm(int pid) { return trim(read_file("/proc/" + std::to_string(pid) + "/comm", 256)); }

std::string proc_exe(int pid) {
    char buf[4096];
    std::string link = "/proc/" + std::to_string(pid) + "/exe";
    ssize_t n = readlink(link.c_str(), buf, sizeof buf - 1);
    if (n <= 0) return "";
    std::string s(buf, static_cast<size_t>(n));
    const std::string deleted = " (deleted)";
    if (s.size() > deleted.size() && s.compare(s.size() - deleted.size(), deleted.size(), deleted) == 0)
        s.resize(s.size() - deleted.size());
    return s;
}

std::string proc_cgroup(int pid) {
    std::istringstream in(read_file("/proc/" + std::to_string(pid) + "/cgroup", 4096));
    std::string line;
    while (std::getline(in, line))
        if (starts_with(line, "0::")) return trim(line.substr(3));
    return "";
}

std::vector<int> list_pids() {
    std::vector<int> pids;
    DIR* d = opendir("/proc");
    if (!d) return pids;
    while (dirent* e = readdir(d)) {
        char* end = nullptr;
        long pid = std::strtol(e->d_name, &end, 10);
        if (*end == '\0' && pid > 0) pids.push_back(static_cast<int>(pid));
    }
    closedir(d);
    return pids;
}

bool is_protected_pid(int pid) {
    if (pid <= 1 || pid == getpid()) return true;
    static const std::set<std::string> names = {
        "systemd", "sentineld", "Xorg", "Xwayland", "gnome-shell", "sshd", "dbus-daemon", "dbus-broker",
        "pipewire", "wireplumber", "gdm", "login", "polkitd", "systemd-journal", "systemd-logind",
        "systemd-udevd", "systemd-resolve", "NetworkManager"};
    return names.count(proc_comm(pid)) > 0;
}

int run_cmd(const std::vector<std::string>& argv, std::string* output) {
    if (argv.empty()) return -1;
    int pipefd[2] = {-1, -1};
    if (output && pipe(pipefd) < 0) return -1;

    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int out_fd = output ? pipefd[1] : open("/dev/null", O_WRONLY);
        if (out_fd >= 0) {
            dup2(out_fd, STDOUT_FILENO);
            dup2(out_fd, STDERR_FILENO);
        }
        if (output) close(pipefd[0]);
        std::vector<char*> args;
        for (const auto& a : argv) args.push_back(const_cast<char*>(a.c_str()));
        args.push_back(nullptr);
        execvp(args[0], args.data());
        _exit(127);
    }
    if (output) {
        close(pipefd[1]);
        char buf[1024];
        ssize_t n;
        while ((n = read(pipefd[0], buf, sizeof buf)) > 0) output->append(buf, static_cast<size_t>(n));
        close(pipefd[0]);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static std::mutex g_log_mu;
static FILE* g_log_fp = nullptr;
static bool g_log_echo = false;

void open_log(const std::string& path, bool echo_to_terminal) {
    std::lock_guard<std::mutex> lock(g_log_mu);
    g_log_fp = fopen(path.c_str(), "a");
    g_log_echo = echo_to_terminal;
}

void log_event(const Event& e) {
    time_t t = static_cast<time_t>(e.ts / 1000);
    struct tm local;
    localtime_r(&t, &local);
    char when[32];
    strftime(when, sizeof when, "%Y-%m-%d %H:%M:%S", &local);

    std::string level = e.level;
    for (auto& c : level) c = static_cast<char>(toupper(static_cast<unsigned char>(c)));
    std::string line = std::string(when) + " [" + e.module + "] " + level + " " + e.text;

    std::lock_guard<std::mutex> lock(g_log_mu);
    if (g_log_fp) {
        fprintf(g_log_fp, "%s\n", line.c_str());
        fflush(g_log_fp);
    }
    if (g_log_echo) {
        const char* color = "\033[0m";
        if (e.level == "critical" || e.level == "error") color = "\033[1;31m";
        else if (e.level == "warning") color = "\033[1;33m";
        fprintf(stderr, "%s%s\033[0m\n", color, line.c_str());
    }
}

}
