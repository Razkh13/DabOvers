#include "dataAboutSession.h"
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <string>
#include <sys/stat.h>
#include <type_traits>
#include <exception>
#include <iostream>

namespace {
constexpr int kMaxCounter = 1000000;
constexpr std::size_t kMaxLoginLen = 64;
constexpr char kMagic[8] = {'D','A','B','O','V','S','T','1'};
constexpr std::uint32_t kFormatVersion = 1;
// Верхняя граница времени блокировки (2100-01-01) — защита от переполнения при подмене файла
constexpr std::int64_t kMaxLockoutEpochSec = 4102444800LL;

struct BinaryStateHeader {
    char magic[8];
    std::uint32_t version;
};
static_assert(std::is_trivially_copyable<BinaryStateHeader>::value, "header");

struct BinaryStateRecord {
    std::int64_t lockoutUntilEpochSec;
    std::int32_t failedLogins;
    std::int32_t invalidInputs;
    std::int32_t ioErrors;
    char login[kMaxLoginLen];
};
static_assert(std::is_trivially_copyable<BinaryStateRecord>::value, "record");

std::string normalizeSourceId(const std::string& raw, const std::string& fallback) {
    std::string clean;
    clean.reserve(raw.size());
    for (unsigned char ch : raw) {
        if (ch >= 0x20 && ch != 0x7F && ch != '[' && ch != ']') {
            clean.push_back(static_cast<char>(ch));
            if (clean.size() >= kMaxLoginLen - 1) {
                break;
            }
        }
    }
    if (!clean.empty()) {
        return clean;
    }

    if (fallback.empty()) {
        return "default-client";
    }
    return fallback.substr(0, kMaxLoginLen - 1);
}

// ФСТЭК № 21: ОЦЛ (атомарная замена и права 0600)
bool replaceFileSafely(const std::string& tmpPath, const std::string& targetPath) {
    ::chmod(tmpPath.c_str(), 0600); // только владелец

    if (std::rename(tmpPath.c_str(), targetPath.c_str()) == 0) {
        return true;
    }

    const std::string backupPath = targetPath + ".bak";
    std::remove(backupPath.c_str());
    const bool hadExisting = (std::rename(targetPath.c_str(), backupPath.c_str()) == 0);

    if (std::rename(tmpPath.c_str(), targetPath.c_str()) == 0) {
        if (hadExisting) {
            std::remove(backupPath.c_str());
        }

        return true;
    }
    if (hadExisting) {
        std::rename(backupPath.c_str(), targetPath.c_str());
    }
    std::remove(tmpPath.c_str());

    return false;
}

using StateMap = std::map<std::string, PersistedSecurityState>;

StateMap readAllStates(const std::string& filePath) {
    StateMap states;
    try {
        std::ifstream in(filePath, std::ios::binary);
        if (!in.is_open()) {
            return states;
        }

        BinaryStateHeader header{};
        if (!in.read(reinterpret_cast<char*>(&header), sizeof(header))) {
            return states;
        }
        if (std::memcmp(header.magic, kMagic, sizeof(kMagic)) != 0 ||
                                        header.version != kFormatVersion) {
            return states; 
        }

        BinaryStateRecord rec{};
        while (in.read(reinterpret_cast<char*>(&rec), sizeof(rec))) {
            rec.login[kMaxLoginLen - 1] = '\0';
            std::string login = normalizeSourceId(std::string(rec.login), "default-client");

            PersistedSecurityState st{};
            st.sourceId = login;
            st.failedLogins = std::clamp(static_cast<int>(rec.failedLogins), 0, kMaxCounter);
            st.invalidInputs = std::clamp(static_cast<int>(rec.invalidInputs), 0, kMaxCounter);
            st.ioErrors = std::clamp(static_cast<int>(rec.ioErrors), 0, kMaxCounter);
            st.lockoutUntilEpochSec = std::clamp<std::int64_t>(rec.lockoutUntilEpochSec, 0, kMaxLockoutEpochSec);

            states[login] = st;
        }
        return states;
    }
    catch (const std::exception& e) {
        std::cerr << "readAllStates: " << e.what() << std::endl;
        return states;
    }
}
} 

// ФСТЭК № 21: ОЦЛ (персистентность состояния)
bool loadAdaptiveStorage(const std::string& filePath, const std::string& login,
                                          PersistedSecurityState& outState) {
    try {
        outState = PersistedSecurityState{};
        outState.sourceId = normalizeSourceId(login, "default-client");

        std::ifstream in(filePath, std::ios::binary);
        if (!in.is_open()) {
            return true;
        }

        BinaryStateHeader header{};
        if (!in.read(reinterpret_cast<char*>(&header), sizeof(header))) {
            return true;
        }
        if (std::memcmp(header.magic, kMagic, sizeof(kMagic)) != 0 ||
                                    header.version != kFormatVersion) {
            return true;
        }

        BinaryStateRecord rec{};
        while (in.read(reinterpret_cast<char*>(&rec), sizeof(rec))) {
            rec.login[kMaxLoginLen - 1] = '\0';
            std::string recLogin = normalizeSourceId(std::string(rec.login), "default-client");
            if (recLogin == outState.sourceId) {
                outState.failedLogins   = std::clamp(static_cast<int>(rec.failedLogins), 0, kMaxCounter);
                outState.invalidInputs  = std::clamp(static_cast<int>(rec.invalidInputs), 0, kMaxCounter);
                outState.ioErrors       = std::clamp(static_cast<int>(rec.ioErrors), 0, kMaxCounter);
                outState.lockoutUntilEpochSec = std::clamp<std::int64_t>(rec.lockoutUntilEpochSec, 0, kMaxLockoutEpochSec);

                break;
            }
        }
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "loadAdaptiveStorage: " << e.what() << std::endl;
        outState = PersistedSecurityState{};
        return false;
    }
}

// ФСТЭК № 21: ОЦЛ (персистентность состояния)
bool saveAdaptiveStorage(const std::string& filePath, const PersistedSecurityState& state) {
    try {
        StateMap allStates = readAllStates(filePath);
        std::string login = normalizeSourceId(state.sourceId, "default-client");

        PersistedSecurityState clean = state;
        clean.sourceId = login;
        clean.failedLogins = std::clamp(clean.failedLogins, 0, kMaxCounter);
        clean.invalidInputs = std::clamp(clean.invalidInputs, 0, kMaxCounter);
        clean.ioErrors = std::clamp(clean.ioErrors, 0, kMaxCounter);
        clean.lockoutUntilEpochSec = std::clamp<std::int64_t>(clean.lockoutUntilEpochSec, 0, kMaxLockoutEpochSec);

        allStates[login] = clean;

        const std::string tmpPath = filePath + ".tmp";
        {
            std::ofstream out(tmpPath, std::ios::binary | std::ios::trunc);
            if (!out.is_open()) {
                return false;
            }

            BinaryStateHeader header{};
            std::memcpy(header.magic, kMagic, sizeof(kMagic));
            header.version = kFormatVersion;
            out.write(reinterpret_cast<const char*>(&header), sizeof(header));

            for (const auto& pair : allStates) {
                BinaryStateRecord rec{};
                std::strncpy(rec.login, pair.first.c_str(), sizeof(rec.login) - 1);
                rec.login[sizeof(rec.login) - 1] = '\0';
                rec.lockoutUntilEpochSec = std::clamp<std::int64_t>(pair.second.lockoutUntilEpochSec, 0, kMaxLockoutEpochSec);
                rec.failedLogins  = static_cast<std::int32_t>(std::clamp(pair.second.failedLogins, 0, kMaxCounter));
                rec.invalidInputs = static_cast<std::int32_t>(std::clamp(pair.second.invalidInputs, 0, kMaxCounter));
                rec.ioErrors      = static_cast<std::int32_t>(std::clamp(pair.second.ioErrors, 0, kMaxCounter));
                out.write(reinterpret_cast<const char*>(&rec), sizeof(rec));
            }

            out.flush();
            if (!out.good()) {
                out.close();
                std::remove(tmpPath.c_str());
                
                return false;
            }
        }

        return replaceFileSafely(tmpPath, filePath);
    }
    catch (const std::exception& e) {
        std::cerr << "saveAdaptiveStorage: " << e.what() << std::endl;
        return false;
    }
}