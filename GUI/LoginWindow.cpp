#include "LoginWindow.h"
#include "Database/crypto.h"
#include "adminWindow.h"
#include <QVBoxLayout>
#include <QPushButton>
#include <QMessageBox>
#include <QScreen>
#include <QGuiApplication>
#include <QTimer>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QContextMenuEvent>
#include <QMenu>
#include <QAction>
#include <cstring>
#include <chrono>
#include <ctime>
#include <QFont>
#include <exception>
#include <QDebug>

namespace {
std::int64_t currentEpochSeconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

int remainingLockSeconds(std::int64_t lockUntilSec) {
    const auto nowMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    const std::int64_t lockUntilMs = lockUntilSec * 1000;
    if (lockUntilMs <= nowMs) {
        return 0;
    }

    return static_cast<int>((lockUntilMs - nowMs + 999) / 1000);
}

QString formatLockoutText(int remSec) {
    return QString("Слишком много попыток, попробуйте через %1 секунд.").arg(remSec);
}
}

// Запрет копирования/вырезания/выделения пароля при сохранении вставки
class SecurePasswordEdit : public QLineEdit {
public:
    explicit SecurePasswordEdit(QWidget* parent = nullptr) : QLineEdit(parent) {
        setEchoMode(QLineEdit::Password);
        setDragEnabled(false);
        setAcceptDrops(false);
    }

protected:
    void keyPressEvent(QKeyEvent *event) override {
        if (event->matches(QKeySequence::Copy) || event->matches(QKeySequence::Cut) || event->matches(QKeySequence::SelectAll)) {
            event->accept(); 
            return;
        }
        
        // Блокировка выделения комбинациями Shift+навигация
        if (event->modifiers() & Qt::ShiftModifier) {
            int key = event->key();
            if (key == Qt::Key_Left || key == Qt::Key_Right || key == Qt::Key_Home || key == Qt::Key_End || key == Qt::Key_Up || key == Qt::Key_Down) {
                event->accept(); 
                return;
            }
        }

        QLineEdit::keyPressEvent(event);
    }

    void mouseMoveEvent(QMouseEvent *event) override {
        if (event->buttons() & Qt::LeftButton) { 
            event->accept(); 
            return; 
        }
        QLineEdit::mouseMoveEvent(event);
    }

    void mouseDoubleClickEvent(QMouseEvent *event) override { event->accept(); }
    void contextMenuEvent(QContextMenuEvent *event) override {
        QMenu *menu = createStandardContextMenu();
        for (QAction *action : menu->actions()) {
            QString text = action->text().toLower();
            if (text.contains("копировать") || text.contains("copy") || text.contains("вырезать") || text.contains("cut") || text.contains("выделить") || text.contains("select")) {
                action->setEnabled(false);
            }
        }

        menu->exec(event->globalPos());
        delete menu;
    }
};

LoginWindow::LoginWindow(Database* db, QWidget *parent) : QWidget(parent), m_db(db) {
    setWindowTitle("Вход в систему");

    m_lockoutTimer = new QTimer(this);
    m_lockoutTimer->setTimerType(Qt::PreciseTimer);
    connect(m_lockoutTimer, &QTimer::timeout, this, &LoginWindow::updateLockoutTimer);
    m_lockoutTimer->start(1000);

    QRect screenGeometry = QGuiApplication::primaryScreen()->availableGeometry();
    int windowWidth = screenGeometry.width() / 2;
    int windowHeight = screenGeometry.height() / 2;
    int x = screenGeometry.x() + (screenGeometry.width() - windowWidth) / 2;
    int y = screenGeometry.y() + (screenGeometry.height() - windowHeight) / 2;

    resize(windowWidth, windowHeight);
    QTimer::singleShot(0, this, [this, x, y, windowWidth, windowHeight]() { setGeometry(x, y, windowWidth, windowHeight); });

    QVBoxLayout* mainLayout = new QVBoxLayout(this);
    mainLayout->setAlignment(Qt::AlignCenter);

    m_stackedWidget = new QStackedWidget(this);
    m_stackedWidget->setFixedSize(450, 520); 

    QWidget* loginPage = new QWidget();
    QVBoxLayout* loginLayout = new QVBoxLayout(loginPage);
    loginLayout->setSpacing(10);
    loginLayout->setContentsMargins(20, 20, 20, 20);

    m_titleLabel = new QLabel("DabOvers", loginPage);
    m_titleLabel->setAlignment(Qt::AlignCenter);
    m_titleLabel->setObjectName("titleLabel");

    m_loginEdit = new QLineEdit(loginPage);
    m_loginEdit->setPlaceholderText("Введите логин");

    m_passEdit = new SecurePasswordEdit(loginPage);
    m_passEdit->setPlaceholderText("Введите пароль");

    m_loginBtn = new QPushButton("ВОЙТИ", loginPage);
    m_loginBtn->setObjectName("loginBtn");

    QPushButton* toRegBtn = new QPushButton("РЕГИСТРАЦИЯ", loginPage);
    toRegBtn->setObjectName("regBtn");

    m_statusLabel = new QLabel("", loginPage);
    m_statusLabel->setObjectName("statusLabel");
    m_statusLabel->setAlignment(Qt::AlignCenter);
    m_statusLabel->setWordWrap(true); 

    loginLayout->addWidget(m_titleLabel);
    loginLayout->addWidget(new QLabel("Логин:", loginPage));
    loginLayout->addWidget(m_loginEdit);
    loginLayout->addWidget(new QLabel("Пароль:", loginPage));
    loginLayout->addWidget(m_passEdit);
    loginLayout->addWidget(m_loginBtn);
    loginLayout->addWidget(toRegBtn);
    loginLayout->addWidget(m_statusLabel);
    loginLayout->addStretch();


    QWidget* regPage = new QWidget();
    QVBoxLayout* regLayout = new QVBoxLayout(regPage);
    regLayout->setSpacing(10);
    regLayout->setContentsMargins(20, 20, 20, 20);
    QLabel* regTitle = new QLabel("DabOvers", regPage);
    regTitle->setAlignment(Qt::AlignCenter);
    regTitle->setObjectName("titleLabel");
    regTitle->setStyleSheet("font-size: 40px;");

    m_regLoginEdit = new QLineEdit(regPage);
    m_regLoginEdit->setPlaceholderText("Придумайте логин");
    m_regPassEdit = new SecurePasswordEdit(regPage);
    m_regPassEdit->setPlaceholderText("Придумайте пароль");

    m_regPassConfirmEdit = new SecurePasswordEdit(regPage);
    m_regPassConfirmEdit->setPlaceholderText("Подтвердите пароль");
    QPushButton* createBtn = new QPushButton("СОЗДАТЬ", regPage);
    createBtn->setObjectName("loginBtn");
    QPushButton* backBtn = new QPushButton("НАЗАД", regPage);
    backBtn->setObjectName("regBtn");

    m_regStatusLabel = new QLabel("", regPage);
    m_regStatusLabel->setObjectName("statusLabel");
    m_regStatusLabel->setAlignment(Qt::AlignCenter);
    m_regStatusLabel->setWordWrap(true);

    regLayout->addWidget(regTitle);
    regLayout->addWidget(new QLabel("Логин:", regPage));
    regLayout->addWidget(m_regLoginEdit);
    regLayout->addWidget(new QLabel("Пароль:", regPage));
    regLayout->addWidget(m_regPassEdit);
    regLayout->addWidget(new QLabel("Подтверждение пароля:", regPage));
    regLayout->addWidget(m_regPassConfirmEdit);
    regLayout->addWidget(createBtn);
    regLayout->addWidget(backBtn);
    regLayout->addWidget(m_regStatusLabel);
    regLayout->addStretch();

    m_setupPage = new QWidget();
    QVBoxLayout* setupLayout = new QVBoxLayout(m_setupPage);
    setupLayout->setSpacing(10);
    setupLayout->setContentsMargins(0, 0, 0, 0);

    QLabel* setupTitle = new QLabel("Первичная настройка", m_setupPage);
    setupTitle->setAlignment(Qt::AlignCenter);
    setupTitle->setObjectName("titleLabel");
    setupTitle->setStyleSheet("font-size: 35px;");

    QLabel* setupHint = new QLabel("Создайте главного администратора, управляющего всей базой данных.", m_setupPage);
    setupHint->setAlignment(Qt::AlignCenter);
    setupHint->setWordWrap(true);

    m_setupLoginEdit = new QLineEdit(m_setupPage);
    m_setupLoginEdit->setPlaceholderText("Логин администратора (от 8 символов)");
    m_setupPassEdit = new SecurePasswordEdit(m_setupPage);
    m_setupPassEdit->setPlaceholderText("Пароль (от 20 симв., A-Z, a-z, 0-9, !@#)");
    m_setupPassConfirmEdit = new SecurePasswordEdit(m_setupPage);
    m_setupPassConfirmEdit->setPlaceholderText("Подтверждение пароля");
    QPushButton* createAdminBtn = new QPushButton("СОЗДАТЬ АДМИНИСТРАТОРА", m_setupPage);
    createAdminBtn->setObjectName("loginBtn");

    m_setupStatusLabel = new QLabel("", m_setupPage);
    m_setupStatusLabel->setObjectName("statusLabel");
    m_setupStatusLabel->setAlignment(Qt::AlignCenter);
    m_setupStatusLabel->setWordWrap(true);

    setupLayout->addWidget(setupTitle);
    setupLayout->addWidget(setupHint);
    setupLayout->addSpacing(15);
    setupLayout->addWidget(new QLabel("Логин:", m_setupPage));
    setupLayout->addWidget(m_setupLoginEdit);
    setupLayout->addWidget(new QLabel("Пароль:", m_setupPage));
    setupLayout->addWidget(m_setupPassEdit);
    setupLayout->addWidget(new QLabel("Подтверждение пароля:", m_setupPage));
    setupLayout->addWidget(m_setupPassConfirmEdit);
    setupLayout->addSpacing(5);
    setupLayout->addWidget(createAdminBtn);
    setupLayout->addWidget(m_setupStatusLabel);
    setupLayout->addStretch();

    m_stackedWidget->addWidget(loginPage);
    m_stackedWidget->addWidget(regPage);
    m_stackedWidget->addWidget(m_setupPage);

    mainLayout->addWidget(m_stackedWidget);

    QFont customFont("LINE Seed KR", 10); 
    m_loginEdit->setFont(customFont);
    m_passEdit->setFont(customFont);
    m_regLoginEdit->setFont(customFont);
    m_regPassEdit->setFont(customFont);
    m_regPassConfirmEdit->setFont(customFont);
    m_setupLoginEdit->setFont(customFont);
    m_setupPassEdit->setFont(customFont);
    m_setupPassConfirmEdit->setFont(customFont);

    this->setStyleSheet(R"(
        LoginWindow { background-color: #FFF9F2; }
        QLabel { color: #66000E; font-size: 14px; font-family: "LINE Seed KR"; }
        QLabel#titleLabel { color: #66000E; font-size: 40px; font-weight: bold; font-family: "LINE Seed KR"; }
        QLabel#statusLabel { color: #8A0013; font-size: 13px; font-family: "LINE Seed KR"; }
        QLineEdit { background-color: #FFF9F2; color: #66000E; border: 2px solid #66000E; border-radius: 5px; padding: 10px; font-size: 14px; font-family: "LINE Seed KR"; }
        QLineEdit:focus { border: 2px solid #8A0013; }
        QPushButton#loginBtn { background-color: #66000E; color: white; border: none; border-radius: 5px; padding: 12px; font-size: 16px; font-weight: bold; margin-top: 10px; font-family: "LINE Seed KR"; }
        QPushButton#loginBtn:hover { background-color: #8A0013; }
        QPushButton#loginBtn:disabled { background-color: #999999; color: #DDDDDD; }
        QPushButton#regBtn { background-color: #66000E; color: white; border: none; border-radius: 5px; padding: 12px; font-size: 16px; font-weight: bold; font-family: "LINE Seed KR"; }
        QPushButton#regBtn:hover { background-color: #8A0013; }
    )");

    connect(m_loginBtn, &QPushButton::clicked, this, &LoginWindow::handleLogin);
    connect(createBtn, &QPushButton::clicked, this, &LoginWindow::handleRegistration);
    connect(createAdminBtn, &QPushButton::clicked, this, &LoginWindow::handleCreateFirstAdmin);
    connect(toRegBtn, &QPushButton::clicked, [this]() { m_regStatusLabel->clear(); m_stackedWidget->setCurrentIndex(1); });
    connect(backBtn, &QPushButton::clicked, [this]() { m_statusLabel->clear(); m_stackedWidget->setCurrentIndex(0); });

    // Пересчитываем блокировку при смене логина
    connect(m_loginEdit, &QLineEdit::textChanged, this, &LoginWindow::refreshLoginLockoutUI);

    if (m_db->getUsersCount() == 0) {
        m_stackedWidget->setCurrentWidget(m_setupPage);
    }
}

void LoginWindow::refreshLoginLockoutUI() {
    try {
        const std::string login = m_loginEdit->text().trimmed().toStdString();
        if (login.empty()) {
            m_loginBtn->setEnabled(true);
            m_statusLabel->clear();

            return;
        }

        const std::int64_t now = currentEpochSeconds();

        // Кэш блокировок текущей сессии, чтобы не читать БД при каждом изменении поля
        std::int64_t lockUntil = 0;
        auto it = m_userLockoutsUntil.find(login);
        if (it != m_userLockoutsUntil.end()) {
            lockUntil = it->second;
        } else {
            Data candidate{};
            if (m_db->getUser(login.c_str(), candidate) && candidate.LockoutUntilEpochSec > now) {
                lockUntil = candidate.LockoutUntilEpochSec;
                m_userLockoutsUntil[login] = lockUntil;
            }
        }

        const int remSec = remainingLockSeconds(lockUntil);
        if (remSec > 0) {
            m_loginBtn->setEnabled(false);
            m_statusLabel->setText(formatLockoutText(remSec));
        } else {
            if (it != m_userLockoutsUntil.end()) {
                m_userLockoutsUntil.erase(it);
            }
            m_loginBtn->setEnabled(true);
            m_statusLabel->clear();
        }
    }
    catch (const std::exception& e) {
        m_statusLabel->setText(QString("Ошибка: %1").arg(QString::fromUtf8(e.what())));
    }
    catch (...) {
        m_statusLabel->setText("Непредвиденная ошибка.");
    }
}

void LoginWindow::handleLogin() {
    try {
        std::string login = m_loginEdit->text().trimmed().toStdString();
        std::string pass = m_passEdit->text().toStdString();

        if (login.empty() || pass.empty()) {
            m_statusLabel->setText("Введите логин и пароль.");
            return;
        }

        const std::int64_t now = currentEpochSeconds();

        Data candidate{};
        bool found = m_db->getUser(login.c_str(), candidate);

        if (found) {
            std::int64_t effectiveLockUntil = candidate.LockoutUntilEpochSec;
            auto lockIt = m_userLockoutsUntil.find(login);
            if (lockIt != m_userLockoutsUntil.end() && lockIt->second > effectiveLockUntil) {
                effectiveLockUntil = lockIt->second;
            }

            const int remSec = remainingLockSeconds(effectiveLockUntil);
            if (remSec > 0) {
                m_userLockoutsUntil[login] = effectiveLockUntil;
                m_statusLabel->setText(formatLockoutText(remSec));
                m_loginBtn->setEnabled(false);
                return;
            }

            if (candidate.IsBlocked) {
                m_statusLabel->setText("Аккаунт заблокирован администратором!");
                return;
            }

            if (verifyUserPassword(candidate, pass.c_str())) {
                std::int64_t prevLoginTime = candidate.LastLoginTime;
                
                candidate.LastLoginTime = now;
                candidate.FailedAttempts = 0;
                candidate.LockoutUntilEpochSec = 0;
                m_db->updateUser(login.c_str(), candidate);
                
                LogEntry log{};
                log.timestamp = now;
                std::strncpy(log.eventType, "LOGIN_SUCCESS", sizeof(log.eventType) - 1);
                std::strncpy(log.username, login.c_str(), sizeof(log.username) - 1);
                log.riskScore = 0;
                log.lockoutSeconds = 0;
                m_db->addLog(log);
                
                auto stateIt = m_userStates.find(login);
                if (stateIt != m_userStates.end()) {
                    recordSuccessfulLogin(stateIt->second, "session_state.dat");
                    m_userStates.erase(stateIt);
                } else {
                    AdaptiveState cleanState{};
                    cleanState.persisted.sourceId = login;
                    recordSuccessfulLogin(cleanState, "session_state.dat");
                }
                m_userLockoutsUntil.erase(login);
                
                QString welcomeMsg = QString("Вы вошли как %1.\n\n").arg(QString::fromStdString(login));
                if (prevLoginTime == 0) {
                    welcomeMsg += "Это ваш первый вход в систему.";
                } else {
                    std::time_t t = static_cast<std::time_t>(prevLoginTime);
                    std::tm tmBuf{};
                    
                    localtime_r(&t, &tmBuf);

                    char timeStr[64];
                    std::strftime(timeStr, sizeof(timeStr), "%Y-%m-%d %H:%M:%S", &tmBuf);
                    welcomeMsg += QString("Ваш предыдущий успешный вход был:\n%1").arg(timeStr);
                }

                if (candidate.Role == ROLE_ADMIN) {
                    QMessageBox::information(this, "Успешный вход", welcomeMsg);
                    AdminWindow *adminWin = new AdminWindow(m_db, candidate);
                    adminWin->setAttribute(Qt::WA_DeleteOnClose);
                    adminWin->show();
                } else {
                    QMessageBox::information(this, "Успешный вход", welcomeMsg);
                }

                this->close();
            } else {
                auto [stateIt, inserted] = m_userStates.try_emplace(login);
                AdaptiveState& userState = stateIt->second;
                
                if (inserted) {
                    PersistedSecurityState persisted{};
                    loadAdaptiveStorage("session_state.dat", login, persisted);
                    initAdaptiveFromPersisted(userState, persisted);

                    if (candidate.FailedAttempts > userState.persisted.failedLogins) {
                        userState.persisted.failedLogins = candidate.FailedAttempts;
                    }

                    if (candidate.LockoutUntilEpochSec > userState.persisted.lockoutUntilEpochSec) {
                        userState.persisted.lockoutUntilEpochSec = candidate.LockoutUntilEpochSec;
                    }
                }

                AdaptiveDecision decision = registerThreatSignal(
                    userState, ThreatSignal::AuthFailed, true, "session_state.dat", "", candidate.Role == ROLE_ADMIN);

                candidate.FailedAttempts = userState.persisted.failedLogins;
                candidate.LockoutUntilEpochSec = userState.persisted.lockoutUntilEpochSec;

                if (decision.isLockedOut) {
                    // Обычных админов фиксируем в IsBlocked, чтобы разблокировка шла только через Главного админа
                    if (candidate.Role == ROLE_ADMIN && !candidate.IsSuperAdmin) {
                        candidate.IsBlocked = 1;
                        candidate.LockoutUntilEpochSec = 0;
                        m_userLockoutsUntil.erase(login);
                        m_statusLabel->setText(QString("Аккаунт '%1' заблокирован. Обратитесь к Главному администратору.")
                            .arg(QString::fromStdString(login)));
                    } else {
                        const std::int64_t lockUntil = now + decision.remainingLockSeconds;
                        candidate.LockoutUntilEpochSec = lockUntil;
                        m_userLockoutsUntil[login] = lockUntil;
                        m_statusLabel->setText(formatLockoutText(decision.remainingLockSeconds));
                        m_loginBtn->setEnabled(false);
                    }
                } else if (decision.delaySeconds > 0) {
                    const std::int64_t lockUntil = now + decision.delaySeconds;
                    candidate.LockoutUntilEpochSec = lockUntil;
                    m_userLockoutsUntil[login] = lockUntil;
                    m_statusLabel->setText(formatLockoutText(decision.delaySeconds));
                    m_loginBtn->setEnabled(false);
                } else {
                    m_statusLabel->setText("Неверный логин или пароль.");
                }
                
                m_db->updateUser(login.c_str(), candidate);
                
                LogEntry log{};
                log.timestamp = now;
                std::strncpy(log.eventType, "LOGIN_FAIL", sizeof(log.eventType) - 1);
                std::strncpy(log.username, login.c_str(), sizeof(log.username) - 1);
                log.riskScore = decision.adaptiveScore;
                log.lockoutSeconds = decision.isLockedOut ? decision.remainingLockSeconds : decision.delaySeconds;
                m_db->addLog(log);
            }
        } else {
            auto lockIt = m_userLockoutsUntil.find(login);
            int remSec = 0;
            if (lockIt != m_userLockoutsUntil.end()) {
                remSec = remainingLockSeconds(lockIt->second);
            }

            if (remSec > 0) {
                m_statusLabel->setText(formatLockoutText(remSec));
                m_loginBtn->setEnabled(false);
                return;
            }

            // ФСТЭК № 21: ИАФ.4 — перебор несуществующих логинов с сохранением состояния
            auto [stateIt, inserted] = m_userStates.try_emplace(login);
            AdaptiveState& unknownUserState = stateIt->second;
            if (inserted) {
                PersistedSecurityState persisted{};
                loadAdaptiveStorage("session_state.dat", login, persisted);
                initAdaptiveFromPersisted(unknownUserState, persisted);
            }

            // Восстановление блокировки из session_state.dat после перезапуска (ФСТЭК № 21: ОЦЛ)
            const int persistedRem = remainingLockSeconds(unknownUserState.persisted.lockoutUntilEpochSec);
            if (persistedRem > 0) {
                m_userLockoutsUntil[login] = now + persistedRem;
                m_statusLabel->setText(formatLockoutText(persistedRem));
                m_loginBtn->setEnabled(false);
                return;
            }

            // ФСТЭК № 21: ИАФ.4 — эскалация защиты при переборе несуществующего логина
            AdaptiveDecision decision = registerThreatSignal(
                unknownUserState, ThreatSignal::AuthFailed, true,
                "session_state.dat", "logs/admin_risk.log", false);

            if (decision.isLockedOut || decision.delaySeconds > 0) {
                const int waitSec = decision.remainingLockSeconds > 0 ? decision.remainingLockSeconds : decision.delaySeconds;
                m_userLockoutsUntil[login] = now + waitSec;
                m_statusLabel->setText(formatLockoutText(waitSec));
                m_loginBtn->setEnabled(false);
            } else {
                m_statusLabel->setText("Неверный логин или пароль.");
            }

            // ФСТЭК № 21: ОЦЛ — фиксация события в журнале безопасности
            LogEntry log{};
            log.timestamp = now;
            std::strncpy(log.eventType, "LOGIN_FAIL", sizeof(log.eventType) - 1);
            std::strncpy(log.username, login.c_str(), sizeof(log.username) - 1);
            log.riskScore = decision.adaptiveScore;
            log.lockoutSeconds = decision.isLockedOut ? decision.remainingLockSeconds : decision.delaySeconds;
            m_db->addLog(log);
        }
    }
    catch (const std::exception& e) {
        QMessageBox::warning(this, "Ошибка", QString("Непредвиденная ошибка: %1").arg(QString::fromUtf8(e.what())));
    }
    catch (...) {
        QMessageBox::warning(this, "Ошибка", "Непредвиденная ошибка при входе.");
    }
}

void LoginWindow::updateLockoutTimer() {
    try {
        const std::int64_t now = currentEpochSeconds();

        // ФСТЭК № 21: ИАФ.4 — не сбрасывать счётчики несуществующего логина при истечении задержки
        for (auto it = m_userLockoutsUntil.begin(); it != m_userLockoutsUntil.end(); ) {
            if (it->second <= now) {
                it = m_userLockoutsUntil.erase(it);
            } else {
                ++it;
            }
        }

        const std::string currentLogin = m_loginEdit->text().trimmed().toStdString();
        if (currentLogin.empty()) {
            return;
        }

        auto curIt = m_userLockoutsUntil.find(currentLogin);
        const int remSec = (curIt != m_userLockoutsUntil.end()) ? remainingLockSeconds(curIt->second) : 0;
        if (remSec > 0) {
            m_statusLabel->setText(formatLockoutText(remSec));
            m_loginBtn->setEnabled(false);
        } else if (!m_loginBtn->isEnabled()) {
            m_statusLabel->clear();
            m_loginBtn->setEnabled(true);
        }
    }
    
    catch (const std::exception& e) {
        qWarning() << "updateLockoutTimer:" << e.what();
    }

    catch (...) {
        qWarning() << "updateLockoutTimer: unknown error";
    }
}

void LoginWindow::handleRegistration() {
    try {
        std::string login = m_regLoginEdit->text().toStdString();
        std::string pass = m_regPassEdit->text().toStdString();
        std::string pass2 = m_regPassConfirmEdit->text().toStdString();

        if (login.empty() || pass.empty() || pass2.empty()) { 
            m_regStatusLabel->setText("Заполните все поля."); 
            return; 
        }
        
        std::string loginErr = getLoginError(login.c_str(), false);
        if (!loginErr.empty()) { 
            m_regStatusLabel->setText(QString::fromStdString(loginErr)); 
            return; 
        }

        std::string passErr = getPasswordError(pass.c_str(), login.c_str(), false);
        if (!passErr.empty()) { 
            m_regStatusLabel->setText(QString::fromStdString(passErr)); 
            return; 
        }

        if (pass != pass2) { 
            m_regStatusLabel->setText("Пароли не совпадают."); 
            return; 
        }

        if (m_db->isLoginDeleted(login.c_str())) { 
            m_regStatusLabel->setText("Этот логин использовался ранее и не может быть использован повторно."); 
            return; 
        }

        Data newUser{};
        strncpy(newUser.Login, login.c_str(), sizeof(newUser.Login) - 1);
        newUser.Role = ROLE_USER;
        newUser.FailedAttempts = 0;
        newUser.IsBlocked = 0;
        newUser.IsSuperAdmin = false;

        if (hashUserPassword(pass.c_str(), newUser)) {
            if (m_db->addUser(newUser)) 
            {
                QMessageBox::information(this, "Успех", "Аккаунт создан! Теперь войдите.");

                m_userStates.erase(login);
                m_userLockoutsUntil.erase(login);

                m_stackedWidget->setCurrentIndex(0);
                m_loginEdit->setText(QString::fromStdString(login));
                
                m_regLoginEdit->clear();
                m_regPassEdit->clear();
                m_regPassConfirmEdit->clear();
                m_passEdit->clear();
                
                m_regStatusLabel->clear();
            } else {
                m_regStatusLabel->setText("Пользователь с таким логином уже есть.");
            }
        } else {
            m_regStatusLabel->setText("Ошибка при создании пароля.");
        }
    }

    catch (const std::exception& e) {
        QMessageBox::warning(this, "Ошибка", QString("Непредвиденная ошибка: %1").arg(QString::fromUtf8(e.what())));
    }

    catch (...) {
        QMessageBox::warning(this, "Ошибка", "Непредвиденная ошибка при регистрации.");
    }
}

void LoginWindow::handleCreateFirstAdmin() {
    try {
        if (m_db->getUsersCount() != 0) {
            m_setupStatusLabel->setText("Администратор уже создан.");
            m_stackedWidget->setCurrentIndex(0);

            return;
        }

        std::string login = m_setupLoginEdit->text().toStdString();
        std::string pass  = m_setupPassEdit->text().toStdString();
        std::string pass2 = m_setupPassConfirmEdit->text().toStdString();

        if (login.empty() || pass.empty() || pass2.empty()) { 
            m_setupStatusLabel->setText("Заполните все поля."); 
            return; 
        }
        
        std::string loginErr = getLoginError(login.c_str(), true);
        if (!loginErr.empty()) { 
            m_setupStatusLabel->setText(QString::fromStdString(loginErr)); 
            return; 
        }

        std::string passErr = getPasswordError(pass.c_str(), login.c_str(), true);
        if (!passErr.empty()) { 
            m_setupStatusLabel->setText(QString::fromStdString(passErr)); 
            return; 
        }

        if (pass != pass2) { 
            m_setupStatusLabel->setText("Пароли не совпадают."); 
            return; 
        }

        Data admin{};
        std::strncpy(admin.Login, login.c_str(), sizeof(admin.Login) - 1);
        admin.Role = ROLE_ADMIN;
        admin.FailedAttempts = 0;
        admin.IsBlocked = 0;
        admin.IsSuperAdmin = true;

        if (!hashUserPassword(pass.c_str(), admin) || !m_db->addUser(admin)) {
            m_setupStatusLabel->setText("Не удалось создать администратора.");
            return;
        }

        m_setupLoginEdit->clear();
        m_setupPassEdit->clear();
        m_setupPassConfirmEdit->clear();
        m_setupStatusLabel->clear();

        m_loginEdit->setText(QString::fromStdString(login));
        m_stackedWidget->setCurrentIndex(0);
    }
    catch (const std::exception& e) {
        QMessageBox::warning(this, "Ошибка", QString("Непредвиденная ошибка: %1").arg(QString::fromUtf8(e.what())));
    }
    catch (...) {
        QMessageBox::warning(this, "Ошибка", "Непредвиденная ошибка при первичной настройке.");
    }
}