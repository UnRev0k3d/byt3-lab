#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>

#include "common.h"
#include "params.h"

#ifndef _WIN32
#include <fstream>
#endif

static bool is_under_debugger() {
#ifdef _WIN32
    return IsDebuggerPresent() != 0;
#else
    std::ifstream st("/proc/self/status");
    std::string line;
    while (std::getline(st, line)) {
        if (line.rfind("TracerPid:", 0) == 0) return std::atoi(line.c_str() + 10) != 0;
    }
    return false;
#endif
}

class Stage {
public:
    virtual ~Stage() = default;
    virtual const char* label() const = 0;
    virtual uint32_t tag() const = 0;
    virtual std::string finalize() const = 0;
};

class DecoyStage final : public Stage {
public:
    const char* label() const override { return "decoy"; }
    uint32_t tag() const override { return 0xDEADBEEFu; }
    std::string finalize() const override { return "DEBUGGER_DETECTED_DECOY_PATH"; }
};

class PayloadStage final : public Stage {
public:
    const char* label() const override { return "payload"; }
    uint32_t tag() const override { return 0x51A6E005u; }
    std::string finalize() const override {
        volatile uint8_t key[PARAM_KEYLEN];
        PARAM_KEY_INIT
        uint8_t s[256];
        for (int i = 0; i < 256; ++i) s[i] = static_cast<uint8_t>(i);
        unsigned int j = 0;
        for (int i = 0; i < 256; ++i) {
            j = (j + s[i] + key[i % sizeof(key)]) & 0xFFu;
            uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
        }
        unsigned char out[sizeof(k_packed_payload)];
        uint32_t digest = 2166136261u;
        unsigned int i = 0;
        j = 0;
        for (size_t n = 0; n < sizeof(k_packed_payload); ++n) {
            i = (i + 1u) & 0xFFu;
            j = (j + s[i]) & 0xFFu;
            uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
            out[n] = static_cast<unsigned char>(k_packed_payload[n] ^ s[(s[i] + s[j]) & 0xFFu]);
        }
        /* The payload is used and wiped, never printed: find it by analysis. */
        for (size_t n = 0; n < sizeof(out); ++n) digest = (digest ^ out[n]) * 16777619u;
        volatile unsigned char *w = out;
        for (size_t n = 0; n < sizeof(out); ++n) w[n] = 0;
        char msg[40];
        std::snprintf(msg, sizeof(msg), "UNPACKED_OK sum=0x%08x", static_cast<unsigned int>(digest));
        return msg;
    }
};

__attribute__((noinline)) static std::string dispatch_stage(const Stage* obj) {
    volatile uint32_t t = obj->tag(); /* indirect virtual calls through the vtable */
    (void)t;
    return obj->finalize();
}

int main() {
    lab_banner();
    std::unique_ptr<Stage> stage;
    if (is_under_debugger()) stage = std::make_unique<DecoyStage>();
    else stage = std::make_unique<PayloadStage>();
    std::string res = dispatch_stage(stage.get());
    std::printf("[%s] %s\n", stage->label(), res.c_str());
    return 0;
}
