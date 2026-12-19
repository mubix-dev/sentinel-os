#pragma once

#include <semaphore.h>

#include <cstdint>

namespace sentinel {

constexpr const char* kShmName = "/sentinel_stats";
constexpr const char* kSemName = "/sentinel_sem";

struct SharedStats {
    uint64_t seq;
    uint64_t version;
    uint64_t daemon_pid;
    int64_t updated_ms;
    double cpu_pct;
    double mem_pct;
    uint64_t mem_total_kb;
    uint64_t mem_avail_kb;
    uint64_t alerts_open;
    uint64_t usb_pending;
    uint64_t fw_blocked_apps;
    uint64_t conns;
    int64_t start_ms;
};
static_assert(sizeof(SharedStats) == 104, "SharedStats layout must stay 104 bytes");

class StatsPublisher {
public:
    bool open();
    void update();
    SharedStats snapshot();
    void close();

private:
    double sample_cpu();

    SharedStats* shm_ = nullptr;
    sem_t* sem_ = nullptr;
    uint64_t prev_total_ = 0, prev_idle_ = 0;
    int64_t start_ms_ = 0;
};

}
