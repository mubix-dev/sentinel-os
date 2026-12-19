CXX      ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -pthread
LDLIBS   := -pthread -lrt

DAEMON_SRC := daemon/main.cpp \
              daemon/core/common.cpp daemon/core/stats.cpp daemon/core/server.cpp \
              daemon/modules/usb_guardian.cpp daemon/modules/firewall.cpp
DAEMON_HDR := $(wildcard daemon/core/*.h daemon/modules/*.h)

BINS := bin/sentineld bin/sentinelctl bin/badusb_sim bin/net_test

all: $(BINS)

bin:
	mkdir -p bin

bin/sentineld: $(DAEMON_SRC) $(DAEMON_HDR) | bin
	$(CXX) $(CXXFLAGS) -o $@ $(DAEMON_SRC) $(LDLIBS)

bin/sentinelctl: cli/sentinelctl.cpp | bin
	$(CXX) $(CXXFLAGS) -o $@ $<

bin/badusb_sim: testlab/badusb_sim.cpp | bin
	$(CXX) $(CXXFLAGS) -o $@ $<

bin/net_test: testlab/net_test.cpp | bin
	$(CXX) $(CXXFLAGS) -o $@ $<

clean:
	rm -rf bin

.PHONY: all clean
