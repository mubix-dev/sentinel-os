#pragma once

#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <thread>

#include "../core/common.h"
#include "module.h"

namespace sentinel {

class UsbGuardian : public Module {
public:
    explicit UsbGuardian(bool block_new_devices) : block_new_(block_new_devices) {}

    const char* name() const override { return "usb"; }
    bool start() override;
    void stop() override;
    std::string status_json() override;
    std::string handle(const std::vector<std::string>& args) override;

private:
    struct Device {
        std::string id;
        std::string syspath;
        std::string vid, pid, serial, manufacturer, product;
        std::string state;
        int64_t ts = 0;
        uint64_t alert_id = 0;

        std::string label() const;
        std::string allow_key() const;
    };

    struct Keyboard {
        std::string devnode;
        std::string syspath;
        std::string name;
        std::mutex mu;
        int fd = -1;
        std::atomic<bool> is_keyboard{false}, grabbed{false}, trusted{false};
    };

    static Device read_device(const std::string& syspath);

    void load_existing_devices();
    void block_new_devices();
    void restore_hub_defaults();
    void uevent_loop();
    void on_usb_added(const std::string& syspath);
    void on_usb_removed(const std::string& id);
    std::string on_alert_action(Alert& alert, const std::string& action);
    std::string approve_or_block(Device& d, bool approve);
    void update_counter();
    void watch_keyboard(std::shared_ptr<Keyboard> kb);
    void cut_off_keyboard(Keyboard& kb, double avg_gap_ms);

    const bool block_new_;
    int netlink_fd_ = -1;
    std::atomic<bool> running_{false};
    std::thread thread_;

    std::mutex mu_;
    std::map<std::string, std::string> saved_defaults_;
    std::map<std::string, Device> devices_;
    std::set<std::string> allowlist_;
    std::map<std::string, std::shared_ptr<Keyboard>> keyboards_;
    std::vector<std::thread> keyboard_threads_;
};

}
