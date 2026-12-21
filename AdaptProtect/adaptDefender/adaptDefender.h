#pragma once
#include <string>
#include <chrono>
#include "dataAboutSession.h"
#include "riskAssessment/risk.h"

// ФСТЭК № 21: ИАФ.4 (логика мер реагирования)
enum class DefenseAction {
    None,
    ShortDelay,
    EscalatingDelay,
    AdditionalChallenge,
    TemporaryLockout
};

// Сигналы для аудита/адаптации (ориентир: ФСТЭК № 21, ОЦЛ / АНЗ)
enum class ThreatSignal {
    AuthFailed,    
    InvalidInput,   
    StorageIoError  
};

struct AdaptiveState {
    PersistedSecurityState persisted{};
    bool hasLastEvent = false;
    std::chrono::steady_clock::time_point lastEventTime{};
    std::chrono::steady_clock::time_point runtimeLockoutUntil{};
};

struct AdaptiveDecision {
    RiskAssessment baseRisk{};
    int adaptiveScore = 1;           
    RiskLevel adaptiveLevel = RiskLevel::Low;
    DefenseAction action = DefenseAction::None;
    int delaySeconds = 0;            
    bool requireExtraCheck = false;  
    bool isLockedOut = false;         
    int remainingLockSeconds = 0;  
};

void initAdaptiveFromPersisted(AdaptiveState& state, const PersistedSecurityState& persisted);
void initAdaptiveFromPersisted(AdaptiveState& state, const std::string& storagePath, const std::string& login);

AdaptiveDecision evaluateAdaptiveState(const AdaptiveState& state, bool hasArgon2id = true, bool isAdminTarget = false);

// ФСТЭК № 21: ИАФ.4 + фиксация события в журнале
AdaptiveDecision registerThreatSignal(AdaptiveState& state, ThreatSignal signal, bool hasArgon2id = true,
        const std::string& storagePath = "", const std::string& adminLogPath = "", bool isAdminTarget = false);
void recordSuccessfulLogin(AdaptiveState& state, const std::string& storagePath = "");