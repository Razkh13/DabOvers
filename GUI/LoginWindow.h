#pragma once
#include <QWidget>
#include <QLineEdit>
#include <QLabel>
#include <QStackedWidget>
#include <QPushButton>
#include <QTimer>
#include <cstdint>
#include <string>
#include <unordered_map>
#include "Database/Database.h"
#include "adaptDefender.h"

class LoginWindow : public QWidget {
    Q_OBJECT
public:
    explicit LoginWindow(Database* db, QWidget *parent = nullptr);

private slots:
    void handleLogin();
    void handleRegistration();
    void handleCreateFirstAdmin();
    void updateLockoutTimer();

private:
    void refreshLoginLockoutUI();

    Database* m_db;
    
    std::unordered_map<std::string, AdaptiveState> m_userStates;
    std::unordered_map<std::string, std::int64_t> m_userLockoutsUntil;

    QStackedWidget* m_stackedWidget;
    QLineEdit* m_loginEdit;
    QLineEdit* m_passEdit;
    QLabel* m_statusLabel;
    QLabel* m_titleLabel;
    QPushButton* m_loginBtn;

    QLineEdit* m_regLoginEdit;
    QLineEdit* m_regPassEdit;
    QLineEdit* m_regPassConfirmEdit;
    QLabel* m_regStatusLabel;

    QWidget* m_setupPage;
    QLineEdit* m_setupLoginEdit;
    QLineEdit* m_setupPassEdit;
    QLineEdit* m_setupPassConfirmEdit;
    QLabel* m_setupStatusLabel;

    QTimer* m_lockoutTimer;
};