#pragma once
#include <cstdint>
#include <string>

struct PersistedSecurityState {
    std::string sourceId = "default-client"; 
    int failedLogins = 0;
    int invalidInputs = 0;
    int ioErrors = 0;
    std::int64_t lockoutUntilEpochSec = 0; 
};

bool loadAdaptiveStorage(const std::string& filePath,
                         const std::string& login,
                         PersistedSecurityState& outState);

bool saveAdaptiveStorage(const std::string& filePath,
                         const PersistedSecurityState& state);