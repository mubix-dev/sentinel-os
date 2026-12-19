#include "usb_guardian.h"

#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/netlink.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <deque>

namespace sentinel {

static const char* kModule = "usb";
static const char* kAllowFile = "/var/lib/sentinel/usb_allow.txt";
static const char* kUsbDevices = "/sys/bus/usb/devices";
static const size_t kBadUsbKeys = 20;
static const double kBadUsbMaxGapMs = 15;

static std::string attr(const std::string& dir, const std::string& name) {
    return trim(read_file(dir + "/" + name, 512));
}

static bool set_authorized(const std::string& syspath, bool on) {
    return write_file(syspath + "/authorized", on ? "1" : "0");
}

std::string UsbGuardian::Device::label() const {
    return (product.empty() ? std::string("USB device") : product) + " (" + vid + ":" + pid + ")";
}

std::string UsbGuardian::Device::allow_key() const { return vid + ":" + pid + ":" + serial; }

UsbGuardian::Device UsbGuardian::read_device(const std::string& syspath) {
    Device d;
    d.id = basename_of(syspath);
    d.syspath = syspath;
    d.vid = attr(syspath, "idVendor");
    d.pid = attr(syspath, "idProduct");
    d.serial = attr(syspath, "serial");
    d.manufacturer = attr(syspath, "manufacturer");
    d.product = attr(syspath, "product");
    d.ts = now_ms();
    return d;
}

bool UsbGuardian::start() {
    allowlist_ = load_list(kAllowFile);
    load_existing_devices();
    if (block_new_) block_new_devices();

    netlink_fd_ = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    sockaddr_nl addr{};
    addr.nl_family = AF_NETLINK;
    addr.nl_groups = 1;
    if (netlink_fd_ < 0 || bind(netlink_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0) {
        bus().error(kModule, std::string("netlink socket failed: ") + strerror(errno));
        if (netlink_fd_ >= 0) close(netlink_fd_);
        netlink_fd_ = -1;
        restore_hub_defaults();
        return false;
    }

    alerts().register_handler(kModule, [this](Alert& a, const std::string& act) { return on_alert_action(a, act); });
    running_ = true;
    thread_ = std::thread(&UsbGuardian::uevent_loop, this);

    bus().info(kModule, std::to_string(devices_.size()) + " existing USB devices trusted; " +
                            (saved_defaults_.empty()
                                 ? std::string("new devices NOT blocked (monitor only)")
                                 : "new devices blocked until approved on " +
                                       std::to_string(saved_defaults_.size()) + " root hubs"));
    return true;
}

void UsbGuardian::load_existing_devices() {
    DIR* dir = opendir(kUsbDevices);
    if (!dir) return;
    while (dirent* e = readdir(dir)) {
        std::string name = e->d_name;
        if (name[0] == '.' || name.find(':') != std::string::npos) continue;
        std::string path = std::string(kUsbDevices) + "/" + name;
        if (!file_exists(path + "/idVendor")) continue;
        char real[PATH_MAX];
        Device d = read_device(realpath(path.c_str(), real) ? real : path);
        d.state = attr(d.syspath, "authorized") == "0" ? "blocked" : "trusted";
        devices_[d.id] = d;
    }
    closedir(dir);
}

void UsbGuardian::block_new_devices() {
    for (const auto& [id, d] : devices_) {
        if (!starts_with(id, "usb")) continue;
        std::string file = d.syspath + "/authorized_default";
        std::string old = attr(d.syspath, "authorized_default");
        if (!old.empty() && write_file(file, "0")) saved_defaults_[file] = old;
    }
}

void UsbGuardian::restore_hub_defaults() {
    for (const auto& [file, old] : saved_defaults_) write_file(file, old);
    saved_defaults_.clear();
}

void UsbGuardian::stop() {
    running_ = false;
    if (thread_.joinable()) thread_.join();

    std::vector<std::thread> threads;
    {
        std::lock_guard<std::mutex> lock(mu_);
        threads.swap(keyboard_threads_);
    }
    for (auto& t : threads)
        if (t.joinable()) t.join();

    if (netlink_fd_ >= 0) close(netlink_fd_);
    netlink_fd_ = -1;
    restore_hub_defaults();
}

void UsbGuardian::uevent_loop() {
    char buf[16384];
    while (running_) {
        pollfd p{netlink_fd_, POLLIN, 0};
        if (poll(&p, 1, 500) <= 0) continue;
        ssize_t len = recv(netlink_fd_, buf, sizeof buf, 0);
        if (len <= 0) continue;

        std::map<std::string, std::string> ev;
        for (ssize_t i = 0; i < len;) {
            size_t n = strnlen(buf + i, static_cast<size_t>(len - i));
            std::string field(buf + i, n);
            size_t eq = field.find('=');
            if (eq != std::string::npos) ev[field.substr(0, eq)] = field.substr(eq + 1);
            i += static_cast<ssize_t>(n) + 1;
        }

        if (ev["SUBSYSTEM"] == "usb" && ev["DEVTYPE"] == "usb_device") {
            if (ev["ACTION"] == "add") on_usb_added("/sys" + ev["DEVPATH"]);
            if (ev["ACTION"] == "remove") on_usb_removed(basename_of(ev["DEVPATH"]));
        } else if (ev["SUBSYSTEM"] == "input" && ev["ACTION"] == "add" && starts_with(ev["DEVNAME"], "input/event")) {
            auto kb = std::make_shared<Keyboard>();
            kb->devnode = "/dev/" + ev["DEVNAME"];
            kb->syspath = "/sys" + ev["DEVPATH"];
            std::lock_guard<std::mutex> lock(mu_);
            keyboards_[kb->devnode] = kb;
            keyboard_threads_.emplace_back(&UsbGuardian::watch_keyboard, this, kb);
        }
    }
}

void UsbGuardian::on_usb_added(const std::string& syspath) {
    usleep(150 * 1000);
    Device d = read_device(syspath);
    bool authorized = attr(syspath, "authorized") != "0";

    std::lock_guard<std::mutex> lock(mu_);
    if (allowlist_.count(d.allow_key())) {
        if (!authorized) set_authorized(syspath, true);
        d.state = "approved";
        bus().info(kModule, "Known device " + d.label() + " on port " + d.id + " allowed automatically");
    } else if (!authorized) {
        d.state = "pending";
        Alert a;
        a.module = kModule;
        a.kind = "usb_device";
        a.name = d.label();
        a.detail = "New USB device on port " + d.id + (d.manufacturer.empty() ? "" : ", maker " + d.manufacturer) +
                   (d.serial.empty() ? "" : ", serial " + d.serial) + ". Blocked until you approve it.";
        a.state = "pending";
        a.key = d.id;
        d.alert_id = alerts().add(a);
        bus().warning(kModule, "NEW USB DEVICE BLOCKED: " + d.label() + " on port " + d.id + " - approve or block");
    } else {
        d.state = "trusted";
        bus().info(kModule, "USB device " + d.label() + " connected on port " + d.id + " (blocking is off)");
    }
    devices_[d.id] = d;
    update_counter();
}

void UsbGuardian::on_usb_removed(const std::string& id) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = devices_.find(id);
    if (it == devices_.end()) return;
    it->second.state = "removed";
    Alert a;
    if (alerts().get(it->second.alert_id, a) && a.state == "pending") alerts().set_state(a.id, "removed");
    bus().info(kModule, "USB device on port " + id + " removed");
    update_counter();
}

std::string UsbGuardian::approve_or_block(Device& d, bool approve) {
    if (approve) {
        if (!set_authorized(d.syspath, true)) return json_error("could not write " + d.syspath + "/authorized");
        allowlist_.insert(d.allow_key());
        save_list(kAllowFile, allowlist_);
        d.state = "approved";
        bus().info(kModule, "Approved " + d.label() + " - drivers can now use it");
    } else {
        set_authorized(d.syspath, false);
        d.state = "blocked";
        bus().warning(kModule, "Blocked " + d.label());
    }
    update_counter();
    return Json().add("ok", true).add("state", d.state).str();
}

std::string UsbGuardian::on_alert_action(Alert& a, const std::string& action) {
    bool yes = action == "approve" || action == "allow";
    bool no = action == "block";
    if (!yes && !no) return json_error("use approve, allow or block");

    std::lock_guard<std::mutex> lock(mu_);
    if (a.kind == "usb_device") {
        auto it = devices_.find(a.key);
        if (it == devices_.end() || it->second.state == "removed") return json_error("device is no longer connected");
        std::string reply = approve_or_block(it->second, yes);
        a.state = it->second.state;
        return reply;
    }

    auto it = keyboards_.find(a.key);
    if (it == keyboards_.end()) return json_error("keyboard not found");
    Keyboard& kb = *it->second;
    if (yes) {
        kb.trusted = true;
        std::lock_guard<std::mutex> kb_lock(kb.mu);
        if (kb.fd >= 0) ioctl(kb.fd, EVIOCGRAB, 0);
        kb.grabbed = false;
        a.state = "allowed";
        bus().info(kModule, "Keyboard '" + kb.name + "' trusted by the user");
    } else {
        a.state = "blocked";
    }
    return Json().add("ok", true).add("state", a.state).str();
}

void UsbGuardian::update_counter() {
    uint64_t n = 0;
    for (const auto& [id, d] : devices_)
        if (d.state == "pending" || d.state == "blocked") n++;
    g_counters.usb_pending = n;
}

void UsbGuardian::watch_keyboard(std::shared_ptr<Keyboard> kb) {
    int fd = -1;
    for (int i = 0; i < 40 && running_ && fd < 0; i++) {
        fd = open(kb->devnode.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) usleep(50 * 1000);
    }
    if (fd < 0) return;

    constexpr size_t kBits = 8 * sizeof(unsigned long);
    unsigned long keys[KEY_MAX / kBits + 1] = {0};
    auto has = [&](int k) { return (keys[k / kBits] >> (k % kBits)) & 1UL; };
    if (ioctl(fd, EVIOCGBIT(EV_KEY, sizeof keys), keys) < 0 || !has(KEY_A) || !has(KEY_Z) || !has(KEY_SPACE)) {
        close(fd);
        return;
    }

    char name[256] = "unknown keyboard";
    ioctl(fd, EVIOCGNAME(sizeof name), name);
    kb->name = name;
    {
        std::lock_guard<std::mutex> lock(kb->mu);
        kb->fd = fd;
    }
    kb->is_keyboard = true;
    bus().info(kModule, "Watching new keyboard '" + kb->name + "' (" + kb->devnode + ") for keystroke injection");

    std::deque<int64_t> presses;
    bool reported = false;
    while (running_) {
        pollfd p{fd, POLLIN, 0};
        int r = poll(&p, 1, 500);
        if (r < 0 || (r > 0 && (p.revents & (POLLERR | POLLHUP | POLLNVAL)))) break;
        if (r == 0) continue;

        input_event events[64];
        ssize_t n = read(fd, events, sizeof events);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
        if (n < 0) break;

        for (size_t i = 0; i < static_cast<size_t>(n) / sizeof(input_event); i++) {
            if (events[i].type != EV_KEY || events[i].value != 1) continue;
            if (kb->trusted || reported) continue;

            presses.push_back(int64_t(events[i].input_event_sec) * 1000000 + events[i].input_event_usec);
            if (presses.size() > kBadUsbKeys) presses.pop_front();
            if (presses.size() < kBadUsbKeys) continue;

            double avg_gap_ms = double(presses.back() - presses.front()) / double(kBadUsbKeys - 1) / 1000.0;
            if (avg_gap_ms < kBadUsbMaxGapMs) {
                reported = true;
                cut_off_keyboard(*kb, avg_gap_ms);
            }
        }
    }

    {
        std::lock_guard<std::mutex> lock(kb->mu);
        close(fd);
        kb->fd = -1;
    }
    bus().info(kModule, "Keyboard '" + kb->name + "' removed");
}

void UsbGuardian::cut_off_keyboard(Keyboard& kb, double avg_gap_ms) {
    {
        std::lock_guard<std::mutex> lock(kb.mu);
        if (kb.fd >= 0 && ioctl(kb.fd, EVIOCGRAB, 1) == 0) kb.grabbed = true;
    }

    bool deauthorized = false;
    char real[PATH_MAX];
    if (realpath(kb.syspath.c_str(), real)) {
        std::string p = real;
        while (p.size() > 5 && !deauthorized) {
            p = p.substr(0, p.find_last_of('/'));
            if (file_exists(p + "/idVendor") && file_exists(p + "/authorized")) deauthorized = set_authorized(p, false);
        }
    }

    char detail[512];
    snprintf(detail, sizeof detail,
             "%zu keystrokes with an average gap of %.1f ms (human typing is ~100 ms). Keyboard input %s%s.",
             kBadUsbKeys, avg_gap_ms, kb.grabbed ? "blocked (EVIOCGRAB)" : "could NOT be blocked",
             deauthorized ? " and USB port deauthorized" : "");

    Alert a;
    a.module = kModule;
    a.kind = "badusb";
    a.name = kb.name;
    a.detail = detail;
    a.state = "blocked";
    a.key = kb.devnode;
    alerts().add(a);
    bus().critical(kModule, "BADUSB KEYSTROKE INJECTION from '" + kb.name + "': " + detail);
}

std::string UsbGuardian::status_json() {
    std::lock_guard<std::mutex> lock(mu_);

    std::vector<std::string> devices;
    for (const auto& [id, d] : devices_)
        devices.push_back(Json()
                              .add("id", d.id)
                              .add("vid", d.vid)
                              .add("pid", d.pid)
                              .add("product", d.product)
                              .add("manufacturer", d.manufacturer)
                              .add("serial", d.serial)
                              .add("state", d.state)
                              .add("alert_id", d.alert_id)
                              .add("ts", d.ts)
                              .str());

    std::vector<std::string> keyboards;
    for (const auto& [node, kb] : keyboards_) {
        if (!kb->is_keyboard) continue;
        std::lock_guard<std::mutex> kb_lock(kb->mu);
        keyboards.push_back(Json()
                                .add("devnode", kb->devnode)
                                .add("name", kb->name)
                                .add("connected", kb->fd >= 0)
                                .add("grabbed", kb->grabbed.load())
                                .add("trusted", kb->trusted.load())
                                .str());
    }

    return Json()
        .add("name", name())
        .add("running", running_.load())
        .add("blocking_new", !saved_defaults_.empty())
        .raw("devices", json_list(devices))
        .raw("keyboards", json_list(keyboards))
        .str();
}

std::string UsbGuardian::handle(const std::vector<std::string>& args) {
    std::string sub = args.size() > 1 ? args[1] : "";

    if (sub == "list" || sub == "status") return Json().add("ok", true).raw("usb", status_json()).str();

    if ((sub == "approve" || sub == "block") && args.size() >= 3) {
        uint64_t alert_id = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            auto it = devices_.find(args[2]);
            if (it == devices_.end()) return json_error("unknown device port " + args[2]);
            alert_id = it->second.alert_id;
            if (!alert_id) return approve_or_block(it->second, sub == "approve");
        }
        return alerts().act(alert_id, sub);
    }
    return json_error("usage: usb list | usb approve <port> | usb block <port>");
}

}
