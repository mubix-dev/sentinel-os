#include "stats.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cstring>
#include <sstream>

#include "common.h"

namespace sentinel {

bool StatsPublisher::open() {
    start_ms_ = now_ms();

    int fd = shm_open(kShmName, O_CREAT | O_RDWR, 0644);
    if (fd < 0) return false;
    fchmod(fd, 0644);
    if (ftruncate(fd, sizeof(SharedStats)) < 0) { ::close(fd); return false; }
    void* p = mmap(nullptr, sizeof(SharedStats), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    ::close(fd);
    if (p == MAP_FAILED) return false;
    shm_ = static_cast<SharedStats*>(p);
    memset(shm_, 0, sizeof(SharedStats));

    sem_ = sem_open(kSemName, O_CREAT, 0600, 1);
    if (sem_ == SEM_FAILED) {
        sem_ = nullptr;
        return false;
    }
    return true;
}

double StatsPublisher::sample_cpu() {
    std::istringstream in(read_file("/proc/stat", 4096));
    std::string label;
    uint64_t value, total = 0, idle = 0;
    in >> label;
    for (int i = 0; i < 10 && (in >> value); i++) {
        total += value;
        if (i == 3 || i == 4) idle += value;
    }
    double cpu = 0;
    if (prev_total_ && total > prev_total_)
        cpu = 100.0 * (1.0 - double(idle - prev_idle_) / double(total - prev_total_));
    prev_total_ = total;
    prev_idle_ = idle;
    return cpu;
}

void StatsPublisher::update() {
    if (!shm_ || !sem_) return;

    double cpu = sample_cpu();
    uint64_t mem_total = 0, mem_avail = 0;
    std::istringstream mem(read_file("/proc/meminfo", 8192));
    std::string key, unit;
    uint64_t value;
    while (mem >> key >> value >> unit) {
        if (key == "MemTotal:") mem_total = value;
        if (key == "MemAvailable:") mem_avail = value;
    }

    sem_wait(sem_);
    shm_->seq++;
    std::atomic_thread_fence(std::memory_order_release);

    shm_->version = 2;
    shm_->daemon_pid = static_cast<uint64_t>(getpid());
    shm_->updated_ms = now_ms();
    shm_->cpu_pct = cpu;
    shm_->mem_total_kb = mem_total;
    shm_->mem_avail_kb = mem_avail;
    shm_->mem_pct = mem_total ? 100.0 * double(mem_total - mem_avail) / double(mem_total) : 0;
    shm_->alerts_open = alerts().open_count();
    shm_->usb_pending = g_counters.usb_pending.load();
    shm_->fw_blocked_apps = g_counters.fw_blocked_apps.load();
    shm_->conns = g_counters.conns.load();
    shm_->start_ms = start_ms_;

    std::atomic_thread_fence(std::memory_order_release);
    shm_->seq++;
    sem_post(sem_);
}

SharedStats StatsPublisher::snapshot() {
    SharedStats s{};
    if (!shm_ || !sem_) return s;
    sem_wait(sem_);
    s = *shm_;
    sem_post(sem_);
    return s;
}

void StatsPublisher::close() {
    if (shm_) munmap(shm_, sizeof(SharedStats));
    if (sem_) sem_close(sem_);
    shm_unlink(kShmName);
    sem_unlink(kSemName);
    shm_ = nullptr;
    sem_ = nullptr;
}

}
