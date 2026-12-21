# SentinelOS: Linux USB & Network Guard

CSC322 Operating Systems semester project. SentinelOS is one root daemon (`sentineld`, C++17) that protects a Linux machine at the OS level, with a CLI (`sentinelctl`) and a live web dashboard.

| Module | What it does | Kernel interfaces |
| --- | --- | --- |
| USB Guardian | New USB devices stay disabled until you approve them; a keyboard that types faster than a human (BadUSB) is cut off | netlink uevents, sysfs `authorized`, evdev, `EVIOCGRAB` |
| Per-App Firewall | Shows which process talks to which internet address; blocks internet for the apps you pick and closes their open connections | `/proc/net/*`, `/proc/<pid>/fd`, cgroup v2, nftables |

## Architecture

```
Web dashboard (api/static)             sentinelctl (CLI)
          | HTTP, every 1 s                   |
   FastAPI bridge (api/app.py)                |
          | reads shared memory               | Unix socket
          | + Unix socket                     |
   +------+-----------------------------------+------------+
   | sentineld (root)                                      |
   |  core: event bus (mutex + condvar), control socket,   |
   |        shared-memory stats + named semaphore, alerts  |
   |  modules (own threads): USB Guardian | Firewall       |
   +-------------------------------------------------------+
          | netlink + sysfs + evdev    | /proc/net + cgroup + nft
                        Linux kernel
```

The dashboard and CLI never touch the kernel. They only read the daemon's shared-memory stats and send commands over its socket.

## Code tour (read in this order)

```
daemon/main.cpp                  start-up story: options, daemonize, logger, modules, socket, stats loop
daemon/core/common.*             event bus, alerts, JSON helper, file + /proc helpers, run_cmd
daemon/core/stats.*              shared memory + semaphore
daemon/core/server.*             Unix socket server
daemon/modules/module.h          the interface both modules implement
daemon/modules/usb_guardian.*    Module 1: USB authorization + BadUSB detection
daemon/modules/firewall.*        Module 2: connection table + cgroup/nftables blocking
cli/sentinelctl.cpp              command-line client
api/app.py, api/static/          FastAPI bridge + one-page dashboard
testlab/                         badusb_sim (fake BadUSB keyboard), net_test (connects every 2 s)
scripts/                         install, start, report
```

Each module source file is split into numbered steps that match the module's description at the top of its header.

## Requirements

- Ubuntu 22.04 or 24.04 (VirtualBox VM recommended; **take a snapshot first**)
- Root access, kernel 5.x or newer, cgroup v2 (default on Ubuntu 22.04+)
- For the USB demo: VirtualBox Extension Pack, then *Settings > USB > USB 2.0/3.0 controller*

## Install and run

```bash
git clone https://github.com/<your-username>/sentinelos.git
cd sentinelos

sudo ./scripts/install.sh              # packages, build, group, Python venv

# terminal 1 - daemon in the foreground (Ctrl+C stops it and restores everything)
sudo ./scripts/start_daemon.sh

# terminal 2 - dashboard
sudo ./scripts/start_dashboard.sh      # open http://localhost:8080

# terminal 3 - CLI
sudo ./bin/sentinelctl status
sudo ./bin/sentinelctl watch           # live event stream
```

Run `make` to rebuild after code changes. `sentineld` without `-f` runs as a background daemon (double fork); stop it with `sudo kill $(cat /run/sentineld.pid)`.

## Demo script

### 1. Rogue USB device
Plug in a flash drive (VirtualBox: *Devices > USB > your drive*). The dashboard shows **New USB device** and the drive does not mount. Click **Approve** (or `sudo ./bin/sentinelctl usb approve <port>`) and it mounts. Approved devices are remembered in `/var/lib/sentinel/usb_allow.txt`.

### 2. BadUSB keystroke injection
Open an empty text editor, then in a terminal:
```bash
sudo ./bin/badusb_sim                  # virtual keyboard typing 200 letters at 3 ms per key
```
After about 20 letters the typing stops: SentinelOS grabbed the device (`EVIOCGRAB`) and raised a critical alert.

### 3. Blocking an app's internet
```bash
./bin/net_test                         # prints OK every 2 s
```
On the dashboard *Network* tab, click **Block internet** next to `net_test`. Its next connections print `BLOCKED / FAILED: Operation not permitted`, while Firefox keeps working. Click **Unblock** and it recovers.
Connections the app already had open are closed within about a second, so browsers lose internet too. Do not block the browser showing the dashboard: the block also covers `localhost`.

### Log report (text processing)
```bash
sudo ./scripts/report.sh               # events per module/level, blocked USB devices, BadUSB attacks, blocked apps
```

## CLI reference
```
sentinelctl status | alerts | events | watch
sentinelctl alert <id> approve|block|allow
sentinelctl usb list | usb approve <port> | usb block <port>
sentinelctl fw conns | fw list | fw block <exe-path|name> | fw unblock <exe-path|name>
```

## Where each lab topic is used

| Lab | Topic | In SentinelOS |
| --- | --- | --- |
| 01-02 | CLI, files | `/var/lib/sentinel` state, `/var/log/sentinel/events.log`, `/run/sentinel.sock` |
| 03 | Permissions, packages | socket `0660 root:sentinel`; `install.sh` uses `apt`, `groupadd`, `usermod` |
| 04 | Text processing, pipes | `scripts/report.sh` (`awk`, `grep`, `sort`, `uniq`, `cut`, `sed`) |
| 05 | Processes, C++ | daemon in C++17; `/proc/<pid>/comm,exe,cgroup,fd`; signals for clean shutdown |
| 06 | fork, exec, wait | double-fork daemon (`main.cpp`); `run_cmd()` = fork + execvp + waitpid for `nft` |
| 07 | Shared memory, message passing | `/dev/shm/sentinel_stats` read by Python (seqlock); commands over the Unix socket |
| 08 | Threads | one thread per module, logger thread, one thread per keyboard, socket client threads |
| 10 | Mutex, semaphores | event bus = producer-consumer with mutex + condition variable; named semaphore `/sentinel_sem` guards shared memory |
| 11-13 | Shell scripting | `install.sh`, `report.sh` (functions), start scripts |

## Safety

- Run only in a VM, and restore a clean snapshot before every demo.
- The firewall never moves protected system processes (systemd, Xorg, gnome-shell, sshd, NetworkManager, ...).
- Stopping the daemon restores `authorized_default` on USB hubs, moves blocked apps back to their cgroups and deletes the nftables table.
