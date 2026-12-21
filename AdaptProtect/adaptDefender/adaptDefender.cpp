#include <algorithm>
#include <chrono>
#include <cstdint>
#include "adaptDefender.h"

namespace {
constexpr int kMaxCounter = 1000000;
constexpr int kRapidThresholdMs = 800; // Порог быстрого ввода (мс): отличает бота от человека

// Ограничение итогового балла риска диапазоном P*V*I (1..27)
int clampScore(int value) noexcept {
    return std::clamp(value, 1, 27); 
}

RiskLevel scoreToLevel(int score) noexcept {
    if (score <= 4) {
        return RiskLevel::Low;
    }
    if (score <= 9) {
        return RiskLevel::Medium;
    }
    if (score <= 15) {
        return RiskLevel::High;
    }

    return RiskLevel::Critical;
}

std::int64_t currentEpochSeconds() {
    const auto nowSys = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::seconds>(nowSys).count();
}

// steady_clock не сохраняется между перезапусками, поэтому для файла переводим в epoch-секунды
std::int64_t steadyToEpochSeconds(std::chrono::steady_clock::time_point lockUntil,
                                std::chrono::steady_clock::time_point nowSteady, std::int64_t nowEpoch) {
    if (lockUntil <= nowSteady) {
        return 0;
    }
    const auto remSec = std::chrono::duration_cast<std::chrono::seconds>(lockUntil - nowSteady).count();

    return nowEpoch + std::max<std::int64_t>(1, remSec);
}

std::chrono::steady_clock::time_point epochToSteady(std::int64_t lockEpoch,
                                std::chrono::steady_clock::time_point nowSteady, std::int64_t nowEpoch) {
    if (lockEpoch <= nowEpoch) {
        return std::chrono::steady_clock::time_point{};
    }
    const auto remSec = lockEpoch - nowEpoch;
    return nowSteady + std::chrono::seconds(remSec);
}

bool isRapidEvent(const AdaptiveState& state, std::chrono::steady_clock::time_point now) noexcept {
    if (!state.hasLastEvent) {
        return false;
    }
    const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(now - state.lastEventTime).count();
    return elapsedMs < kRapidThresholdMs;
}

const char* signalTag(ThreatSignal signal) noexcept {
    switch (signal) {
        case ThreatSignal::AuthFailed: {
            return "UBI_AUTH_FAILED";
        }

        case ThreatSignal::InvalidInput: {
            return "UBI_INVALID_INPUT";
        }

        case ThreatSignal::StorageIoError: {
            return "UBI_STORAGE_IO_ERROR";
        }
    }

    return "UBI_UNKNOWN";
}

// Фиксация события в журнале (ориентир: ФСТЭК № 21, ОЦЛ / АНЗ)
void writeAdminLog(const std::string& logPath, const char* tag, const AdaptiveDecision& decision) {
    if (logPath.empty()) {
        return;
    }
    RiskAssessment effective = decision.baseRisk;
    effective.score = decision.adaptiveScore;
    effective.level = decision.adaptiveLevel;
    appendAdminRiskLog(logPath, tag, effective);
}

// Сохранение состояния на диск (ориентир: ФСТЭК № 21, ОЦЛ)
bool persistStateIfRequested(AdaptiveState& state, const std::string& storagePath, std::chrono::steady_clock::time_point nowSteady) {
    if (storagePath.empty()) {
        return true;
    }
    const std::int64_t nowEpoch = currentEpochSeconds();
    state.persisted.lockoutUntilEpochSec = steadyToEpochSeconds(state.runtimeLockoutUntil, nowSteady, nowEpoch);

    if (!saveAdaptiveStorage(storagePath, state.persisted)) {
        state.persisted.ioErrors = std::min(kMaxCounter, state.persisted.ioErrors + 1);
        return false;
    }

    return true;
}

AdaptiveDecision buildDecision(AdaptiveState& state, bool hasArgon2id, bool checkRapidRate, bool isAdminTarget) {
    const auto nowSteady = std::chrono::steady_clock::now();
    const std::int64_t nowEpoch = currentEpochSeconds();

    // Восстановление блокировки после рестарта (ориентир: ФСТЭК № 21, ИАФ.4)
    if (state.persisted.lockoutUntilEpochSec > nowEpoch) {
        const auto persistedLockSteady = epochToSteady(state.persisted.lockoutUntilEpochSec, nowSteady, nowEpoch);
        if (persistedLockSteady > state.runtimeLockoutUntil) {
            state.runtimeLockoutUntil = persistedLockSteady;
        }
    } else if (state.runtimeLockoutUntil <= nowSteady) {
        state.persisted.lockoutUntilEpochSec = 0;
    }

    const bool isActuallyRapid = checkRapidRate && isRapidEvent(state, nowSteady);
    const RiskAssessment base = evaluateAuthRisk(state.persisted.failedLogins, hasArgon2id, isAdminTarget, isActuallyRapid);
    
    // Адаптивные бонусы к базовому риску P×V×I
    int bonus = 0;
    if (isActuallyRapid) {
        bonus += 4;
    }
    bonus += std::min(state.persisted.invalidInputs * 2, 6);
    bonus += std::min(state.persisted.ioErrors * 3, 9);
    
    const int adaptiveScore = clampScore(base.score + bonus);
    const RiskLevel adaptiveLevel = scoreToLevel(adaptiveScore);

    AdaptiveDecision decision{};
    decision.baseRisk = base;
    decision.adaptiveScore = adaptiveScore;
    decision.adaptiveLevel = adaptiveLevel;

    // Активная блокировка не позволяет продолжать перебор паролей
    if (nowSteady < state.runtimeLockoutUntil) {
        const auto remSec = std::chrono::duration_cast<std::chrono::seconds>(state.runtimeLockoutUntil - nowSteady).count();
        decision.isLockedOut = true;
        decision.remainingLockSeconds = std::max(1, static_cast<int>(remSec));
        decision.action = DefenseAction::TemporaryLockout;
        decision.delaySeconds = decision.remainingLockSeconds;
        decision.requireExtraCheck = false;

        return decision;
    }

    const bool forceLockout   = (state.persisted.failedLogins >= 5);
    const bool forceChallenge = (state.persisted.failedLogins == 4);
    const bool forceDelay     = (state.persisted.failedLogins == 3);

    // ФСТЭК № 21: ИАФ.4 — блокировка по 5-й попытке или критическому риску (админ — 15 мин, юзер — 3 мин)
    if (forceLockout || adaptiveScore >= 18) {
        int lockSeconds;

    if (isAdminTarget) {
     lockSeconds = 900;
    } else {
        lockSeconds = 180;
    }

        state.runtimeLockoutUntil = nowSteady + std::chrono::seconds(lockSeconds);
        state.persisted.lockoutUntilEpochSec = nowEpoch + lockSeconds;
        decision.isLockedOut = true;
        decision.remainingLockSeconds = lockSeconds;
        decision.action = DefenseAction::TemporaryLockout;
        decision.delaySeconds = lockSeconds;
        decision.requireExtraCheck = false;

        return decision;

    // ФСТЭК № 21: ИАФ.4 — эскалация защиты при росте числа ошибок
    } else if (forceChallenge || adaptiveScore >= 10) { 
        decision.action = DefenseAction::AdditionalChallenge;
        decision.delaySeconds = 10;
        decision.requireExtraCheck = true;

        return decision;
    } else if (forceDelay || adaptiveScore >= 5) {
        decision.action = DefenseAction::ShortDelay;
        decision.delaySeconds = 5;
        decision.requireExtraCheck = false;

        return decision;
    }

    decision.action = DefenseAction::None;
    decision.delaySeconds = 0;
    decision.requireExtraCheck = false;
    return decision;
}
}

void initAdaptiveFromPersisted(AdaptiveState& state, const PersistedSecurityState& persisted) {
    const auto nowSteady = std::chrono::steady_clock::now();
    const std::int64_t nowEpoch = currentEpochSeconds();

    state = AdaptiveState{};
    state.persisted = persisted;
    state.persisted.failedLogins = std::clamp(persisted.failedLogins, 0, kMaxCounter);
    state.persisted.invalidInputs = std::clamp(persisted.invalidInputs, 0, kMaxCounter);
    state.persisted.ioErrors = std::clamp(persisted.ioErrors, 0, kMaxCounter);
    state.runtimeLockoutUntil = epochToSteady(persisted.lockoutUntilEpochSec, nowSteady, nowEpoch);
}

void initAdaptiveFromPersisted(AdaptiveState& state, const std::string& storagePath, const std::string& login) {
    PersistedSecurityState persisted;
    loadAdaptiveStorage(storagePath, login, persisted);
    initAdaptiveFromPersisted(state, persisted);
}

AdaptiveDecision evaluateAdaptiveState(const AdaptiveState& state, bool hasArgon2id, bool isAdminTarget) {
    AdaptiveState copy = state;
    return buildDecision(copy, hasArgon2id, false, isAdminTarget);
}

AdaptiveDecision registerThreatSignal(AdaptiveState& state, ThreatSignal signal, bool hasArgon2id,
            const std::string& storagePath, const std::string& adminLogPath, bool isAdminTarget) {
    const auto nowSteady = std::chrono::steady_clock::now();
    
    switch (signal) {
        case ThreatSignal::AuthFailed: {
            state.persisted.failedLogins = std::min(kMaxCounter, state.persisted.failedLogins + 1);
            break;
        }
        
        case ThreatSignal::InvalidInput: {
            state.persisted.invalidInputs = std::min(kMaxCounter, state.persisted.invalidInputs + 1);
            break;
        }

        case ThreatSignal::StorageIoError: {
            state.persisted.ioErrors = std::min(kMaxCounter, state.persisted.ioErrors + 1);
            break;
        }
    }

    AdaptiveDecision decision = buildDecision(state, hasArgon2id, true, isAdminTarget);

    // Сбрасываем счетчики после выдачи блокировки, чтобы после её окончания попытки считались заново
    if (decision.isLockedOut) {
        state.persisted.failedLogins = 0;
        state.persisted.invalidInputs = 0;
        state.persisted.ioErrors = 0;
    }

    state.lastEventTime = nowSteady;
    state.hasLastEvent = true;

    persistStateIfRequested(state, storagePath, nowSteady);
    writeAdminLog(adminLogPath, signalTag(signal), decision);
    
    return decision;
}

void recordSuccessfulLogin(AdaptiveState& state, const std::string& storagePath) {
    const auto nowSteady = std::chrono::steady_clock::now();
    state.persisted.failedLogins = 0;
    state.persisted.invalidInputs = 0;
    state.persisted.ioErrors = 0;
    state.persisted.lockoutUntilEpochSec = 0;
    state.runtimeLockoutUntil = std::chrono::steady_clock::time_point{};
    
    state.hasLastEvent = false; 

    persistStateIfRequested(state, storagePath, nowSteady);
}