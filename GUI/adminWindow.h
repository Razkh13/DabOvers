#pragma once
#include <QWidget>
#include <QTableWidget>
#include <QPushButton>
#include <QLineEdit>
#include <QTimer>
#include <QEvent>
#include "Database/Database.h"

class AdminWindow : public QWidget {
    Q_OBJECT
public:
    explicit AdminWindow(Database* db, const Data& currentUser, QWidget *parent = nullptr);
    ~AdminWindow() override;

protected:
    bool eventFilter(QObject* obj, QEvent* event) override;

private slots:
    void loadData();
    void sortDatabase();
    void showRiskAnalysis();
    void addUser();
    void deleteSelectedUser();
    void editSelectedUser();
    void searchUsers();
    void filterBlockedUsers();
    void showSecondFile();
    void handleInactivity();
    void showSecurityLogs();

private:
    Database* m_db;
    Data m_currentUser;
    QTableWidget* m_table;
    QLineEdit* m_searchEdit;
    QTimer* m_inactivityTimer;
};