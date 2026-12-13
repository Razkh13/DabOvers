#pragma once
#include <string>

enum class RiskLevel {
    Low,
    Medium,
    High,
    Critical
};

struct RiskAssessment {
    int probability = 1; 
    int vulnerability = 1; 
    int impact = 1; 
    int score = 1; 
    RiskLevel level = RiskLevel::Low;
};

bool isValidRiskFactor(int value) noexcept;
bool evaluateRisk(int probability, int vulnerability, int impact, RiskAssessment& out) noexcept;

RiskAssessment evaluateAuthRisk(int failedAttempts, bool hasArgon2id, bool isAdminTarget, bool isRapid) noexcept;

bool appendAdminRiskLog(const std::string& logFilePath, const std::string& contextTag, const RiskAssessment& assessment);