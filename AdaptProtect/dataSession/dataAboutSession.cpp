#include "dataAboutSession.h"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <map>

namespace {
constexpr int kMaxCounter = 1000000;

// Убирает управляющие символы и скобки: '[' и ']' — разделители секций в файле,
// их наличие в логине сломало бы парсинг состояния.
std::string normalizeSourceId(const std::string& raw, const std::string& fallback) 
{
    std::string clean;
    clean.reserve(raw.size());
    
    for (unsigned char ch : raw) {
        if (ch >= 0x20 && ch != 0x7F && ch != '[' && ch != ']') {
            clean.push_back(static_cast<char>(ch));
        }
    }

    if (!clean.empty()) {
        return clean;
    }
    
    if (fallback.empty()) {
        return "default-client";
    }
    
    return fallback;
}

// Безопасный парсинг: проверяет, что вся строка — целое число (без хвостов)
bool parseInt64Safe(const std::string& text, std::int64_t& outValue) {
    if (text.empty()) {
        return false;
    }

    char* endPtr = nullptr;
    errno = 0;
    const long long parsed = std::strtoll(text.c_str(), &endPtr, 10);
    if (errno != 0 || endPtr == text.c_str() || *endPtr != '\0') {
        return false;
    }
    outValue = static_cast<std::int64_t>(parsed);

    return true;
}

// Атомарная замена файла: сначала rename, если не вышло — через .bak.
// Защита от потери данных при сбое во время записи.
bool replaceFileSafely(const std::string& tmpPath, const std::string& targetPath) {
    if (std::rename(tmpPath.c_str(), targetPath.c_str()) == 0) {
        return true;
    }
    const std::string backupPath = targetPath + ".bak";
    std::remove(backupPath.c_str());
    const bool hadExistingTarget = (std::rename(targetPath.c_str(), backupPath.c_str()) == 0);
    if (std::rename(tmpPath.c_str(), targetPath.c_str()) == 0) {
        if (hadExistingTarget) {
            std::remove(backupPath.c_str());
        }
        return true;
    }

    if (hadExistingTarget) {
        std::rename(backupPath.c_str(), targetPath.c_str());
    }
    std::remove(tmpPath.c_str());
    return false;
}

// Формат файла — секции [login] с полями. Карта нужна, чтобы при сохранении
// одного логина не потерять состояния остальных.
using StateMap = std::map<std::string, PersistedSecurityState>;
StateMap readAllStates(const std::string& filePath) {
    StateMap states;
    std::ifstream in(filePath);
    if (!in.is_open()) {
        return states;
    }

    std::string currentSection;
    std::string line;
    PersistedSecurityState currentState;
    
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }

        if (line.empty() || line[0] == '#') {
            continue;
        }

        if (line.front() == '[' && line.back() == ']') {
            if (!currentSection.empty()) {
                states[currentSection] = currentState;
            }
            currentSection = line.substr(1, line.size() - 2);
            currentState = PersistedSecurityState{};
            currentState.sourceId = currentSection;

            continue;
        }

        if (!currentSection.empty()) {
            auto eqPos = line.find('=');
            if (eqPos != std::string::npos) {
                std::string key = line.substr(0, eqPos);
                std::string value = line.substr(eqPos + 1);
                std::int64_t num = 0;
                if (key == "failed_logins" && parseInt64Safe(value, num)) {
                    currentState.failedLogins = static_cast<int>(std::clamp<std::int64_t>(num, 0, kMaxCounter));
                } else if (key == "invalid_inputs" && parseInt64Safe(value, num)) {
                    currentState.invalidInputs = static_cast<int>(std::clamp<std::int64_t>(num, 0, kMaxCounter));
                } else if (key == "io_errors" && parseInt64Safe(value, num)) {
                    currentState.ioErrors = static_cast<int>(std::clamp<std::int64_t>(num, 0, kMaxCounter));
                } else if (key == "lockout_until" && parseInt64Safe(value, num)) {
                    currentState.lockoutUntilEpochSec = std::max<std::int64_t>(0, num);
                }
            }
        }
    }
    if (!currentSection.empty()) {
        states[currentSection] = currentState;
    }

    return states;
}
} 

// Загружает состояние защиты для конкретного логина.
// Если секции нет — возвращает пустое состояние (это не ошибка).
bool loadAdaptiveStorage(const std::string& filePath, const std::string& login, PersistedSecurityState& outState) {
    outState = PersistedSecurityState{};
    outState.sourceId = normalizeSourceId(login, "default-client");

    std::ifstream in(filePath);
    if (!in.is_open()) {
        return true; 
    }

    std::string currentSection;
    std::string line;

    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }

        if (line.empty() || line[0] == '#') {
            continue;
        }

        if (line.front() == '[' && line.back() == ']') {
            currentSection = line.substr(1, line.size() - 2);
            continue;
        }

        if (currentSection == outState.sourceId) {
            auto eqPos = line.find('=');
            if (eqPos != std::string::npos) {
                std::string key = line.substr(0, eqPos);
                std::string value = line.substr(eqPos + 1);
                std::int64_t num = 0;
                if (key == "failed_logins" && parseInt64Safe(value, num)) {
                    outState.failedLogins = static_cast<int>(std::clamp<std::int64_t>(num, 0, kMaxCounter));
                } else if (key == "invalid_inputs" && parseInt64Safe(value, num)) {
                    outState.invalidInputs = static_cast<int>(std::clamp<std::int64_t>(num, 0, kMaxCounter));
                } else if (key == "io_errors" && parseInt64Safe(value, num)) {
                    outState.ioErrors = static_cast<int>(std::clamp<std::int64_t>(num, 0, kMaxCounter));
                } else if (key == "lockout_until" && parseInt64Safe(value, num)) {
                    outState.lockoutUntilEpochSec = std::max<std::int64_t>(0, num);
                }
            }
        }
    }

    return true;
}

// Сохраняет состояние одного логина, сохраняя в файле секции всех остальных
bool saveAdaptiveStorage(const std::string& filePath, const PersistedSecurityState& state) {
    StateMap allStates = readAllStates(filePath);
    std::string login = normalizeSourceId(state.sourceId, "default-client");
    
    allStates[login] = state;
    allStates[login].sourceId = login;

    const std::string tmpPath = filePath + ".tmp";
    {
        std::ofstream out(tmpPath, std::ios::trunc);
        if (!out.is_open()) {
            return false;
        }

        out << "# Security State Database\n\n";
        for (const auto& pair : allStates) {
            const auto& id = pair.first;
            const auto& st = pair.second;
            out << "[" << id << "]\n";
            out << "failed_logins=" << std::clamp(st.failedLogins, 0, kMaxCounter) << "\n";
            out << "invalid_inputs=" << std::clamp(st.invalidInputs, 0, kMaxCounter) << "\n";
            out << "io_errors=" << std::clamp(st.ioErrors, 0, kMaxCounter) << "\n";
            out << "lockout_until=" << std::max<std::int64_t>(0, st.lockoutUntilEpochSec) << "\n\n";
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