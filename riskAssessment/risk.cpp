#include <chrono>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <sstream>
#include "risk.h"

namespace {
RiskLevel scoreToLevel(int score) noexcept {
    if (score <= 4) {
        return RiskLevel::Low;
    } else if (score <= 9) {
        return RiskLevel::Medium;
    } else if (score <= 15) {
        return RiskLevel::High;
    } else {
    return RiskLevel::Critical;
    }
}

const char* levelCode(RiskLevel level) noexcept {
    switch (level) {
        case RiskLevel::Low: {
            return "LOW";
        }

        case RiskLevel::Medium: {
            return "MEDIUM";
        }

        case RiskLevel::High: {
            return "HIGH";
        }

        case RiskLevel::Critical: {
            return "CRITICAL";
        }
    }

    return "UNKNOWN";
}

std::string currentTimestamp() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tmBuf{};
#if defined(_WIN32)
    localtime_s(&tmBuf, &t);
#else
    localtime_r(&t, &tmBuf);
#endif
    std::ostringstream oss;
    oss << std::put_time(&tmBuf, "%Y-%m-%d %H:%M:%S");

    return oss.str();
}
}

bool isValidRiskFactor(int value) noexcept {
    return value >= 1 && value <= 3;
}

// Risk = Probability × Vulnerability × Impact (ГОСТ Р ИСО/МЭК 27005)
bool evaluateRisk(int probability, int vulnerability, int impact, RiskAssessment& out) noexcept {
    if (!isValidRiskFactor(probability) || !isValidRiskFactor(vulnerability) || !isValidRiskFactor(impact)) {
        return false;
    }

    const int score = probability * vulnerability * impact;
    out.probability = probability;
    out.vulnerability = vulnerability;
    out.impact = impact;
    out.score = score;
    out.level = scoreToLevel(score);
    
    return true;
}

RiskAssessment evaluateAuthRisk(int failedAttempts, bool hasArgon2id, bool isAdminTarget, bool isRapid) noexcept {
    // P: 3+ попытки — повышенная вероятность, 5+ или быстрый ввод (бот) — максимальная
    int p = 1;
    if (failedAttempts >= 5) {
        p = 3;
    } else if (failedAttempts >= 3) {
        p = 2;
    }
    
    if (isRapid) {
        p = 3; 
    }

    // V: без Argon2id уязвимость выше
    int v = hasArgon2id ? 2 : 3;
    
    // I: атака на админа — максимальный ущерб, на юзера — минимальный
    int i = isAdminTarget ? 3 : 1;

    // Мало попыток + Argon2id + нет бота — уязвимость снижаем
    if (failedAttempts < 3 && hasArgon2id && !isRapid) {
        v = 1;
    }

    RiskAssessment assessment{};
    evaluateRisk(p, v, i, assessment);
    
    return assessment;
}

bool appendAdminRiskLog(const std::string& logFilePath, const std::string& contextTag, const RiskAssessment& assessment) {
    std::ofstream out(logFilePath, std::ios::app);
    if (!out.is_open()) {
        return false;
    }

    // В лог пишем и базовый, и адаптивный риск — видно вклад бонусов
    int baseRisk = assessment.probability * assessment.vulnerability * assessment.impact;

    out << currentTimestamp()
        << " | ctx=" << contextTag
        << " | P=" << assessment.probability
        << " V=" << assessment.vulnerability
        << " I=" << assessment.impact
        << " R_base=" << baseRisk
        << " R_adaptive=" << assessment.score
        << " level=" << levelCode(assessment.level)
        << "\n";

    return out.good();
}