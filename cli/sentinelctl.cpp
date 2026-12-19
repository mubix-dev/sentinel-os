#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

static std::string g_socket = "/run/sentinel.sock";

static bool request(const std::string& cmd, std::string& reply) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, g_socket.c_str(), sizeof(addr.sun_path) - 1);
    if (fd < 0 || connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0) {
        perror(("connect " + g_socket).c_str());
        fprintf(stderr, "Is sentineld running? Are you root or in group 'sentinel'?\n");
        if (fd >= 0) close(fd);
        return false;
    }
    std::string line = cmd + "\n";
    if (write(fd, line.data(), line.size()) < 0) { close(fd); return false; }
    reply.clear();
    char buf[8192];
    ssize_t n;
    while ((n = read(fd, buf, sizeof buf)) > 0) reply.append(buf, static_cast<size_t>(n));
    close(fd);
    return true;
}

static void pretty_print(const std::string& s) {
    int depth = 0;
    bool in_string = false, escaped = false;
    auto newline = [&] {
        putchar('\n');
        for (int i = 0; i < depth; i++) fputs("  ", stdout);
    };
    for (size_t i = 0; i < s.size(); i++) {
        char c = s[i];
        if (in_string) {
            putchar(c);
            if (escaped) escaped = false;
            else if (c == '\\') escaped = true;
            else if (c == '"') in_string = false;
            continue;
        }
        switch (c) {
            case '"': in_string = true; putchar(c); break;
            case '{': case '[':
                putchar(c);
                if (i + 1 < s.size() && (s[i + 1] == '}' || s[i + 1] == ']')) { putchar(s[++i]); break; }
                depth++; newline(); break;
            case '}': case ']': depth--; newline(); putchar(c); break;
            case ',': putchar(c); newline(); break;
            case ':': fputs(": ", stdout); break;
            case '\n': break;
            default: putchar(c);
        }
    }
    putchar('\n');
}

static std::string read_string(const std::string& s, size_t& pos) {
    std::string out;
    for (pos++; pos < s.size() && s[pos] != '"'; pos++) {
        if (s[pos] == '\\' && pos + 1 < s.size()) {
            char e = s[++pos];
            out += e == 'n' ? '\n' : e == 't' ? '\t' : e;
        } else {
            out += s[pos];
        }
    }
    pos++;
    return out;
}

static std::vector<std::map<std::string, std::string>> parse_events(const std::string& reply) {
    std::vector<std::map<std::string, std::string>> events;
    size_t pos = reply.find("\"events\":[");
    if (pos == std::string::npos) return events;
    pos += 10;
    while (pos < reply.size() && reply[pos] == '{') {
        std::map<std::string, std::string> ev;
        pos++;
        while (pos < reply.size() && reply[pos] != '}') {
            std::string key = read_string(reply, pos);
            pos++;
            if (reply[pos] == '"') {
                ev[key] = read_string(reply, pos);
            } else {
                size_t end = reply.find_first_of(",}", pos);
                ev[key] = reply.substr(pos, end - pos);
                pos = end;
            }
            if (reply[pos] == ',') pos++;
        }
        pos++;
        if (pos < reply.size() && reply[pos] == ',') pos++;
        events.push_back(ev);
    }
    return events;
}

static int watch() {
    std::string reply;
    if (!request("events 0", reply)) return 1;
    unsigned long long since = 0;
    for (auto& ev : parse_events(reply)) since = std::strtoull(ev["id"].c_str(), nullptr, 10);
    printf("Following SentinelOS events (Ctrl+C to stop)...\n");

    while (true) {
        if (!request("events " + std::to_string(since), reply)) return 1;
        for (auto& ev : parse_events(reply)) {
            const std::string& level = ev["level"];
            const char* color = (level == "critical" || level == "error") ? "\033[1;31m"
                                : level == "warning"                      ? "\033[1;33m"
                                                                          : "\033[0m";
            printf("%s[%s] %s\033[0m\n", color, ev["module"].c_str(), ev["text"].c_str());
            since = std::strtoull(ev["id"].c_str(), nullptr, 10);
        }
        fflush(stdout);
        sleep(1);
    }
}

int main(int argc, char** argv) {
    if (const char* env = getenv("SENTINEL_SOCK")) g_socket = env;

    std::string cmd;
    for (int i = 1; i < argc; i++) cmd += (i > 1 ? " " : "") + std::string(argv[i]);
    if (cmd.empty()) cmd = "status";

    if (cmd == "-h" || cmd == "--help" || cmd == "help") {
        puts("sentinelctl status | alerts | alert <id> <approve|block|allow> | events | watch\n"
             "            usb list | usb approve <port> | usb block <port>\n"
             "            fw conns | fw list | fw block <exe|name> | fw unblock <exe|name>");
        return 0;
    }
    if (cmd == "watch") return watch();

    std::string reply;
    if (!request(cmd, reply)) return 1;
    pretty_print(reply);
    return reply.find("\"ok\":false") == std::string::npos ? 0 : 1;
}
