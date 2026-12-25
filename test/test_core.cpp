#include <QtTest/QtTest>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <chrono>
#include <string>
#include "riskAssessment/risk.h"
#include "AdaptProtect/adaptDefender/adaptDefender.h"
#include "AdaptProtect/dataSession/dataAboutSession.h"
#include "Database/crypto.h"
#include "Database/Database.h"

namespace {
std::int64_t nowEpoch() {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

AdaptiveState stateWithFailed(int failed) {
    AdaptiveState s{};
    s.persisted.sourceId = "test-user";
    s.persisted.failedLogins = failed;
    return s;
}
}

class TestCore : public QObject {
    Q_OBJECT
private slots:
    void risk_basic();
    void risk_auth();
    void risk_log_file();
    void adaptive_actions();
    void adaptive_lockout_persist();
    void adaptive_reset();
    void storage_roundtrip();
    void storage_clamp();
    void crypto_policy();
    void crypto_hash_verify();
};

void TestCore::risk_basic() {
    RiskAssessment r{};
    QVERIFY(evaluateRisk(1, 1, 1, r));
    QCOMPARE(r.score, 1);
    QCOMPARE(static_cast<int>(r.level), static_cast<int>(RiskLevel::Low));

    QVERIFY(evaluateRisk(3, 3, 3, r));
    QCOMPARE(r.score, 27);
    QCOMPARE(static_cast<int>(r.level), static_cast<int>(RiskLevel::Critical));

    QVERIFY(!evaluateRisk(0, 1, 1, r));
    QVERIFY(!evaluateRisk(4, 1, 1, r));
    QVERIFY(isValidRiskFactor(1));
    QVERIFY(!isValidRiskFactor(0));
}

void TestCore::risk_auth() {
    QCOMPARE(evaluateAuthRisk(0, true, false, false).score, 1);
    QCOMPARE(evaluateAuthRisk(5, true, true, false).score, 18);
    QCOMPARE(evaluateAuthRisk(0, true, false, true).score, 6);
}

void TestCore::risk_log_file() {
    const QString path = QDir::tempPath() + "/dabovers_risk_test.log";
    QFile::remove(path);

    RiskAssessment r{};
    QVERIFY(evaluateRisk(1, 2, 3, r));
    QVERIFY(appendAdminRiskLog(path.toStdString(), "TEST", r));

    QFile f(path);
    QVERIFY(f.open(QIODevice::ReadOnly | QIODevice::Text));
    const QString content = QString::fromUtf8(f.readAll());
    f.close();
    QFile::remove(path);

    QVERIFY(content.contains("ctx=TEST"));
    QVERIFY(content.contains("R_base=6"));
}

void TestCore::adaptive_actions() {
    AdaptiveState s0 = stateWithFailed(0);
    AdaptiveDecision d0 = registerThreatSignal(s0, ThreatSignal::AuthFailed, true, "", "", false);
    QCOMPARE(static_cast<int>(d0.action), static_cast<int>(DefenseAction::None));
    QCOMPARE(s0.persisted.failedLogins, 1);

    AdaptiveState s2 = stateWithFailed(2);
    AdaptiveDecision d2 = registerThreatSignal(s2, ThreatSignal::AuthFailed, true, "", "", false);
    QCOMPARE(static_cast<int>(d2.action), static_cast<int>(DefenseAction::ShortDelay));
    QCOMPARE(d2.delaySeconds, 5);

    AdaptiveState s3 = stateWithFailed(3);
    AdaptiveDecision d3 = registerThreatSignal(s3, ThreatSignal::AuthFailed, true, "", "", false);
    QCOMPARE(static_cast<int>(d3.action), static_cast<int>(DefenseAction::AdditionalChallenge));
    QVERIFY(d3.requireExtraCheck);

    AdaptiveState s4 = stateWithFailed(4);
    AdaptiveDecision d4 = registerThreatSignal(s4, ThreatSignal::AuthFailed, true, "", "", false);
    QVERIFY(d4.isLockedOut);
    QCOMPARE(d4.remainingLockSeconds, 180);
    QCOMPARE(s4.persisted.failedLogins, 0);

    AdaptiveState s4a = stateWithFailed(4);
    AdaptiveDecision d4a = registerThreatSignal(s4a, ThreatSignal::AuthFailed, true, "", "", true);
    QVERIFY(d4a.isLockedOut);
    QCOMPARE(d4a.remainingLockSeconds, 900);
}

void TestCore::adaptive_lockout_persist() {
    AdaptiveState st{};
    PersistedSecurityState p{};
    p.sourceId = "lock-user";
    p.lockoutUntilEpochSec = nowEpoch() + 60;

    initAdaptiveFromPersisted(st, p);
    AdaptiveDecision d = evaluateAdaptiveState(st, true, false);

    QVERIFY(d.isLockedOut);
    QVERIFY(d.remainingLockSeconds >= 50 && d.remainingLockSeconds <= 60);
}

void TestCore::adaptive_reset() {
    AdaptiveState s = stateWithFailed(5);
    s.persisted.invalidInputs = 2;
    s.persisted.ioErrors = 3;
    s.persisted.lockoutUntilEpochSec = nowEpoch() + 100;
    s.runtimeLockoutUntil = std::chrono::steady_clock::now() + std::chrono::seconds(100);

    recordSuccessfulLogin(s, "");

    QCOMPARE(s.persisted.failedLogins, 0);
    QCOMPARE(s.persisted.invalidInputs, 0);
    QCOMPARE(s.persisted.ioErrors, 0);
    QVERIFY(s.persisted.lockoutUntilEpochSec == 0);
    QVERIFY(!evaluateAdaptiveState(s, true, false).isLockedOut);
}

void TestCore::storage_roundtrip() {
    const QString path = QDir::tempPath() + "/dabovers_state_test.dat";
    QFile::remove(path);

    PersistedSecurityState a{};
    a.sourceId = "alice";
    a.failedLogins = 3;
    a.invalidInputs = 2;
    a.ioErrors = 1;
    a.lockoutUntilEpochSec = nowEpoch() + 120;

    QVERIFY(saveAdaptiveStorage(path.toStdString(), a));

    PersistedSecurityState b{};
    QVERIFY(loadAdaptiveStorage(path.toStdString(), "alice", b));
    QCOMPARE(QString::fromStdString(b.sourceId), QString("alice"));
    QCOMPARE(b.failedLogins, 3);
    QCOMPARE(b.invalidInputs, 2);
    QCOMPARE(b.ioErrors, 1);
    QVERIFY(b.lockoutUntilEpochSec == a.lockoutUntilEpochSec);

    PersistedSecurityState c{};
    c.sourceId = "bob";
    c.failedLogins = 7;
    QVERIFY(saveAdaptiveStorage(path.toStdString(), c));

    PersistedSecurityState b2{}, c2{};
    QVERIFY(loadAdaptiveStorage(path.toStdString(), "alice", b2));
    QVERIFY(loadAdaptiveStorage(path.toStdString(), "bob", c2));
    QCOMPARE(b2.failedLogins, 3);
    QCOMPARE(c2.failedLogins, 7);

    QFile::remove(path);
}

void TestCore::storage_clamp() {
    const QString path = QDir::tempPath() + "/dabovers_clamp_test.dat";
    QFile::remove(path);

    PersistedSecurityState x{};
    x.sourceId = "clamp";
    x.failedLogins = -5;
    x.invalidInputs = 2000000;
    x.ioErrors = -1;
    x.lockoutUntilEpochSec = -100;

    QVERIFY(saveAdaptiveStorage(path.toStdString(), x));

    PersistedSecurityState y{};
    QVERIFY(loadAdaptiveStorage(path.toStdString(), "clamp", y));
    QCOMPARE(y.failedLogins, 0);
    QCOMPARE(y.invalidInputs, 1000000);
    QCOMPARE(y.ioErrors, 0);
    QVERIFY(y.lockoutUntilEpochSec == 0);

    QFile::remove(path);
}

void TestCore::crypto_policy() {
    QVERIFY(!getLoginError("", false).empty());
    QVERIFY(!getLoginError("ab", false).empty());
    QVERIFY(getLoginError("user_1", false).empty());
    QVERIFY(!getLoginError("User_1", false).empty());
    QVERIFY(getLoginError("user-1", false).empty());

    QVERIFY(!getPasswordError("short", "user", false).empty());
    const std::string ok(15, 'a');
    QVERIFY(getPasswordError(ok.c_str(), "user", false).empty());

    const std::string badAdmin(20, 'a');
    QVERIFY(!getPasswordError(badAdmin.c_str(), "admin", true).empty());

    const std::string goodAdmin = "Abcdefghijklmnopqrst1!";
    QVERIFY(getPasswordError(goodAdmin.c_str(), "admin", true).empty());
    QVERIFY(!getPasswordError("containsuser12345", "user", false).empty());
}

void TestCore::crypto_hash_verify() {
    Data u{};
    QVERIFY(hashUserPassword("CorrectHorseBatteryStaple!123", u));
    QVERIFY(verifyUserPassword(u, "CorrectHorseBatteryStaple!123"));
    QVERIFY(!verifyUserPassword(u, "wrong-password"));
    QVERIFY(!hashUserPassword("", u));
}

int main(int argc, char *argv[]) {
    QCoreApplication app(argc, argv);
    TestCore tc;

    return QTest::qExec(&tc, argc, argv);
}
