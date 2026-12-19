#pragma once

#include <string>
#include <vector>

namespace sentinel {

class Module {
public:
    virtual ~Module() = default;

    virtual const char* name() const = 0;
    virtual bool start() = 0;
    virtual void stop() = 0;
    virtual std::string status_json() = 0;

    virtual std::string handle(const std::vector<std::string>& args) = 0;
};

}
