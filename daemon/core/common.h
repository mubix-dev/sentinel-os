#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <type_traits>
#include <vector>

namespace sentinel {

struct Counters {
    std::atomic<uint64_t> usb_pending{0};
    std::atomic<uint64_t> fw_blocked_apps{0};
    std::atomic<uint64_t> conns{0};
};
extern Counters g_counters;

std::string json_escape(const std::string& s);
std::string json_quote(const std::string& s);
std::string json_list(const std::vector<std::string>& items);

class Json {
public:
    template <typename T>
    Json& add(const std::string& key, const T& value) {
        if constexpr (std::is_same_v<T, bool>)
            return raw(key, value ? "true" : "false");
        else if constexpr (std::is_integral_v<T>)
            return raw(key, std::to_string(value));
        else if constexpr (std::is_floating_point_v<T>)
            return raw(key, format_number(value));
        else
            return raw(key, json_quote(value));
    }
    Json& raw(const std::string& key, const std::string& json);
    std::string str() const { return "{" + body_ + "}"; }

private:
    static std::string format_number(double v);
    std::string body_;
};

std::string json_error(const std::string& message);

struct Event {
    uint64_t id = 0;
    int64_t ts = 0;
    std::string module;
    std::string level;
    std::string text;
    std::string to_json() const;
};

class EventBus {
public:
    void publish(const std::string& module, const std::string& level, const std::string& text);
    void info(const std::string& m, const std::string& t) { publish(m, "info", t); }
    void warning(const std::string& m, const std::string& t) { publish(m, "warning", t); }
    void critical(const std::string& m, const std::string& t) { publish(m, "critical", t); }
    void error(const std::string& m, const std::string& t) { publish(m, "error", t); }

    bool pop(Event& out, int timeout_ms);
    void remember(const Event& e);
    std::vector<Event> recent(uint64_t since_id);

private:
    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<Event> queue_;
    uint64_t next_id_ = 1;

    std::mutex history_mu_;
    std::deque<Event> history_;
};
EventBus& bus();

struct Alert {
    uint64_t id = 0;
    int64_t ts = 0;
    std::string module;
    std::string kind;
    std::string name;
    std::string detail;
    std::string state;
    std::string key;
    std::string to_json() const;
};

using AlertHandler = std::function<std::string(Alert& alert, const std::string& action)>;

class AlertStore {
public:
    uint64_t add(Alert a);
    std::vector<Alert> list();
    bool get(uint64_t id, Alert& out);
    void set_state(uint64_t id, const std::string& state);
    size_t open_count();
    void register_handler(const std::string& module, AlertHandler fn);
    std::string act(uint64_t id, const std::string& action);

private:
    std::mutex mu_;
    std::vector<Alert> alerts_;
    std::map<std::string, AlertHandler> handlers_;
    uint64_t next_id_ = 1;
};
AlertStore& alerts();

int64_t now_ms();
std::string trim(const std::string& s);
std::vector<std::string> split_ws(const std::string& s);
std::string basename_of(const std::string& path);
bool starts_with(const std::string& s, const std::string& prefix);

std::string read_file(const std::string& path, size_t max = 1 << 20);
bool write_file(const std::string& path, const std::string& data);
bool save_file(const std::string& path, const std::string& data);
bool file_exists(const std::string& path);
std::set<std::string> load_list(const std::string& path);
void save_list(const std::string& path, const std::set<std::string>& items);

std::string proc_comm(int pid);
std::string proc_exe(int pid);
std::string proc_cgroup(int pid);
std::vector<int> list_pids();
bool is_protected_pid(int pid);

int run_cmd(const std::vector<std::string>& argv, std::string* output = nullptr);

void open_log(const std::string& path, bool echo_to_terminal);
void log_event(const Event& e);

}
