#include "adminWindow.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QHeaderView>
#include <QTableWidgetItem>
#include <QScreen>
#include <QGuiApplication>
#include <QTimer>
#include <QMessageBox>
#include <QInputDialog>
#include <QLineEdit>
#include <QFile>
#include <QPushButton>
#include <QAbstractButton>
#include <QFormLayout>
#include <QComboBox>
#include <QDialog>
#include <QColor>
#include <QBrush>
#include <QFont>
#include <ctime>
#include <vector>
#include "Database/crypto.h"
#include <fstream>
#include <cstring>
#include <cstddef>
#include <chrono>
#include "LoginWindow.h"
#include <QApplication>
#include <exception>

namespace {

void showError(QWidget* parent, const QString& text) {
    QMessageBox msgBox(parent);
    msgBox.setWindowTitle("Ошибка");
    msgBox.setText(text);
    msgBox.setIcon(QMessageBox::Warning);
    msgBox.addButton("ОК", QMessageBox::AcceptRole);
    msgBox.exec();
}

bool isEffectivelyBlocked(const Data& user) {
    if (user.IsBlocked) {
        return true;
    }
    
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
        
    return user.LockoutUntilEpochSec > now;
}

template <std::size_t N>
int boundedLoginLen(const char (&buf)[N]) noexcept {
    std::size_t i = 0;
    while (i < N && buf[i] != '\0') {
        ++i;
    }
    
    return static_cast<int>(i);
}

QTableWidgetItem* createLoginItem(const QString& login, const Data& currentUser) {
    QTableWidgetItem* item = new QTableWidgetItem();
    item->setData(Qt::UserRole, login); 
    
    if (login == QString::fromUtf8(currentUser.Login)) {
        item->setText(login + " (Вы)");
        item->setForeground(QBrush(QColor(102, 0, 14, 150))); 
    } else {
        item->setText(login);
    }
    
    return item;
}

class AddUserDialog : public QDialog {
public:
    AddUserDialog(Database* db, bool canCreateAdmin, QWidget* parent = nullptr)
        : QDialog(parent), m_db(db), m_canCreateAdmin(canCreateAdmin) {
        setWindowTitle("Добавление пользователя");
        setMinimumWidth(450);

        QVBoxLayout* mainLayout = new QVBoxLayout(this);
        QFormLayout* formLayout = new QFormLayout();

        loginEdit = new QLineEdit(this);
        passEdit = new QLineEdit(this);
        passEdit->setEchoMode(QLineEdit::Password);
        
        roleCombo = new QComboBox(this);
        roleCombo->addItems({"Пользователь", "Администратор"});
        roleCombo->hide(); 

        formLayout->addRow("Логин:", loginEdit);
        formLayout->addRow("Пароль:", passEdit);
        
        if (m_canCreateAdmin) {
            roleCombo->show();
            formLayout->addRow("Роль:", roleCombo);
        }

        mainLayout->addLayout(formLayout);

        errorLabel = new QLabel(this);
        errorLabel->setStyleSheet("color: #FF0000; font-size: 13px;");
        errorLabel->setWordWrap(true);
        mainLayout->addWidget(errorLabel);

        QHBoxLayout* btnLayout = new QHBoxLayout();
        QPushButton* okBtn = new QPushButton("Создать", this);
        QPushButton* cancelBtn = new QPushButton("Отмена", this);
        btnLayout->addStretch();
        btnLayout->addWidget(cancelBtn);
        btnLayout->addWidget(okBtn);
        mainLayout->addLayout(btnLayout);

        connect(cancelBtn, &QPushButton::clicked, this, &QDialog::reject);
        connect(okBtn, &QPushButton::clicked, this, &AddUserDialog::validateAndAccept);

        QFont customFont("LINE Seed KR", 10); 
        loginEdit->setFont(customFont);
        passEdit->setFont(customFont);

        this->setStyleSheet(R"(
            QLineEdit, QComboBox { border: 2px solid #66000E; border-radius: 5px; padding: 5px; font-size: 14px; font-family: "LINE Seed KR"; }
            QPushButton { background-color: #66000E; color: white; border: none; border-radius: 5px; padding: 8px 15px; font-weight: bold; font-family: "LINE Seed KR"; }
            QPushButton:hover { background-color: #8A0013; }
        )");
    }

    void validateAndAccept() {
        std::string login = loginEdit->text().trimmed().toStdString();
        std::string pass = passEdit->text().toStdString();
        bool isAdmin = (roleCombo->currentIndex() == 1);

        if (isAdmin && !m_canCreateAdmin) {
            errorLabel->setText("Только Главный администратор может создавать администраторов.");
            return;
        }

        if (login.empty()) { 
            errorLabel->setText("Логин не может быть пустым."); 
            return; 
        }

        std::string loginErr = getLoginError(login.c_str(), isAdmin);
        if (!loginErr.empty()) { 
            errorLabel->setText(QString::fromStdString(loginErr)); 
            return; 
        }

        if (m_db->isLoginDeleted(login.c_str())) { 
            errorLabel->setText("Этот логин был удален ранее."); 
            return; 
        }

        if (pass.empty()) { 
            errorLabel->setText("Пароль не может быть пустым."); 
            return; 
        }

        std::string passErr = getPasswordError(pass.c_str(), login.c_str(), isAdmin);
        if (!passErr.empty()) { 
            errorLabel->setText(QString::fromStdString(passErr)); 
            return; 
        }

        accept();
    }

    std::string getLogin() const { return loginEdit->text().trimmed().toStdString(); }
    std::string getPass() const { return passEdit->text().toStdString(); }
    int getRole() const { return roleCombo->currentIndex() == 1 ? ROLE_ADMIN : ROLE_USER; }

private:
    Database* m_db;
    bool m_canCreateAdmin;
    QLineEdit* loginEdit;
    QLineEdit* passEdit;
    QComboBox* roleCombo;
    QLabel* errorLabel;
};

class ChangePasswordDialog : public QDialog {
public:
    ChangePasswordDialog(const std::string& login, bool isAdmin, QWidget* parent = nullptr)
        : QDialog(parent), m_login(login), m_isAdmin(isAdmin) {
        setWindowTitle("Смена пароля");
        setMinimumWidth(400);
        QVBoxLayout* layout = new QVBoxLayout(this);

        QLabel* lbl = new QLabel("Введите новый пароль:", this);
        passEdit = new QLineEdit(this);
        passEdit->setEchoMode(QLineEdit::Password);

        layout->addWidget(lbl);
        layout->addWidget(passEdit);

        errorLabel = new QLabel(this);
        errorLabel->setStyleSheet("color: #FF0000; font-size: 13px;");
        errorLabel->setWordWrap(true);
        layout->addWidget(errorLabel);

        QHBoxLayout* btnLayout = new QHBoxLayout();
        QPushButton* okBtn = new QPushButton("Сохранить", this);
        QPushButton* cancelBtn = new QPushButton("Отмена", this);
        btnLayout->addStretch();
        btnLayout->addWidget(cancelBtn);
        btnLayout->addWidget(okBtn);
        layout->addLayout(btnLayout);

        connect(cancelBtn, &QPushButton::clicked, this, &QDialog::reject);
        connect(okBtn, &QPushButton::clicked, this, &ChangePasswordDialog::validateAndAccept);

        QFont customFont("LINE Seed KR", 10); 
        passEdit->setFont(customFont);

        this->setStyleSheet(R"(
            QLineEdit { border: 2px solid #66000E; border-radius: 5px; padding: 5px; font-size: 14px; font-family: "LINE Seed KR"; }
            QPushButton { background-color: #66000E; color: white; border: none; border-radius: 5px; padding: 8px 15px; font-weight: bold; font-family: "LINE Seed KR"; }
            QPushButton:hover { background-color: #8A0013; }
        )");
    }

    void validateAndAccept() {
        std::string pass = passEdit->text().toStdString();
        if (pass.empty()) { 
            errorLabel->setText("Пароль не может быть пустым."); 
            return; 
        }

        std::string passErr = getPasswordError(pass.c_str(), m_login.c_str(), m_isAdmin);
        if (!passErr.empty()) { 
            errorLabel->setText(QString::fromStdString(passErr)); 
            return; 
        }

        accept();
    }

    std::string getPass() const { return passEdit->text().toStdString(); }

private:
    std::string m_login;
    bool m_isAdmin;
    QLineEdit* passEdit;
    QLabel* errorLabel;
};

} 

AdminWindow::AdminWindow(Database* db, const Data& currentUser, QWidget *parent)
    : QWidget(parent), m_db(db), m_currentUser(currentUser) {
    setWindowTitle("Панель Администратора");

    QRect screenGeometry = QGuiApplication::primaryScreen()->availableGeometry();
    int windowWidth = screenGeometry.width() * 0.7;
    int windowHeight = screenGeometry.height() / 2;
    int x = screenGeometry.x() + (screenGeometry.width() - windowWidth) / 2;
    int y = screenGeometry.y() + (screenGeometry.height() - windowHeight) / 2;

    resize(windowWidth, windowHeight);
    
    QTimer::singleShot(0, this, [this, x, y, windowWidth, windowHeight]() {
        setGeometry(x, y, windowWidth, windowHeight);
    });

    QVBoxLayout* mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(30, 30, 30, 30);

    QLabel* title = new QLabel("ПАНЕЛЬ АДМИНИСТРАТОРА", this);
    title->setObjectName("titleLabel");
    title->setAlignment(Qt::AlignCenter);
    mainLayout->addWidget(title);

    QHBoxLayout* searchLayout = new QHBoxLayout();
    m_searchEdit = new QLineEdit(this);
    m_searchEdit->setPlaceholderText("Введите логин для поиска...");
    QPushButton* searchBtn = new QPushButton("Найти", this);
    searchBtn->setObjectName("actionBtn");
    QPushButton* resetSearchBtn = new QPushButton("Сбросить", this);
    resetSearchBtn->setObjectName("actionBtn");

    QFont customFont("LINE Seed KR", 10); 
    m_searchEdit->setFont(customFont);

    searchLayout->addWidget(m_searchEdit);
    searchLayout->addWidget(searchBtn);
    searchLayout->addWidget(resetSearchBtn);
    mainLayout->addLayout(searchLayout);

    m_table = new QTableWidget(this);
    m_table->setObjectName("usersTable");
    m_table->setColumnCount(4);
    m_table->setHorizontalHeaderLabels({"Логин", "Роль", "Блокировка", "Неудачные входы"});

    m_table->horizontalHeader()->setStretchLastSection(false);
    m_table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);

    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->verticalHeader()->setVisible(false);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    mainLayout->addWidget(m_table);

    QHBoxLayout* btnLayout = new QHBoxLayout();

    QPushButton* addBtn = new QPushButton("Добавить пользователя", this);
    QPushButton* editBtn = new QPushButton("Изменить", this);
    QPushButton* deleteBtn = new QPushButton("Удалить", this);
    QPushButton* filterBtn = new QPushButton("Только заблокированные", this);
    QPushButton* exportBtn = new QPushButton("Выгрузить админов", this);
    QPushButton* showFile2Btn = new QPushButton("Показать 2-й файл", this);
    QPushButton* sortBtn = new QPushButton("Сортировать", this);
    QPushButton* riskBtn = new QPushButton("Анализ рисков", this);
    QPushButton* logsBtn = new QPushButton("Журнал событий", this);
    QPushButton* logoutBtn = new QPushButton("Выйти", this);

    addBtn->setObjectName("actionBtn");
    editBtn->setObjectName("actionBtn");
    deleteBtn->setObjectName("actionBtn");
    filterBtn->setObjectName("actionBtn");
    exportBtn->setObjectName("actionBtn");
    showFile2Btn->setObjectName("actionBtn");
    sortBtn->setObjectName("actionBtn");
    riskBtn->setObjectName("actionBtn");
    logsBtn->setObjectName("actionBtn");
    logoutBtn->setObjectName("logoutBtn");

    btnLayout->addWidget(addBtn);
    btnLayout->addWidget(editBtn);
    btnLayout->addWidget(deleteBtn);
    btnLayout->addWidget(filterBtn);
    btnLayout->addWidget(exportBtn);
    btnLayout->addWidget(showFile2Btn);
    btnLayout->addWidget(sortBtn);
    btnLayout->addWidget(riskBtn);
    btnLayout->addWidget(logsBtn);
    btnLayout->addStretch();
    btnLayout->addWidget(logoutBtn);

    mainLayout->addLayout(btnLayout);

    this->setStyleSheet(R"(
        AdminWindow { background-color: #FFF9F2; }
        QLabel#titleLabel { color: #66000E; font-size: 32px; font-weight: bold; margin-bottom: 20px; font-family: "LINE Seed KR"; }
        QTableWidget#usersTable { background-color: #FFFFFF; color: #333333; border: 2px solid #66000E; border-radius: 5px; font-size: 14px; font-family: "LINE Seed KR"; }
        QHeaderView::section { background-color: #66000E; color: white; font-weight: bold; padding: 5px; border: 1px solid #FFF9F2; font-family: "LINE Seed KR"; }
        QPushButton#actionBtn { background-color: #66000E; color: white; border: none; border-radius: 5px; padding: 10px 15px; font-size: 14px; font-weight: bold; font-family: "LINE Seed KR"; }
        QPushButton#actionBtn:hover { background-color: #8A0013; }
        QPushButton#actionBtn:pressed { background-color: #370007; }
        QPushButton#logoutBtn { background-color: #333333; color: white; border: none; border-radius: 5px; padding: 10px 15px; font-size: 14px; font-weight: bold; font-family: "LINE Seed KR"; }
        QPushButton#logoutBtn:hover { background-color: #555555; }
        QLineEdit { border: 2px solid #66000E; border-radius: 5px; padding: 5px; font-size: 14px; font-family: "LINE Seed KR"; }
    )");

    connect(addBtn, &QPushButton::clicked, this, &AdminWindow::addUser);
    connect(editBtn, &QPushButton::clicked, this, &AdminWindow::editSelectedUser);
    connect(deleteBtn, &QPushButton::clicked, this, &AdminWindow::deleteSelectedUser);
    connect(filterBtn, &QPushButton::clicked, this, &AdminWindow::filterBlockedUsers);
    connect(showFile2Btn, &QPushButton::clicked, this, &AdminWindow::showSecondFile);
    connect(sortBtn, &QPushButton::clicked, this, &AdminWindow::sortDatabase);
    connect(riskBtn, &QPushButton::clicked, this, &AdminWindow::showRiskAnalysis);
    connect(logsBtn, &QPushButton::clicked, this, &AdminWindow::showSecurityLogs);

    connect(logoutBtn, &QPushButton::clicked, this, [this]() {
        LoginWindow* loginWin = new LoginWindow(m_db);
        loginWin->setAttribute(Qt::WA_DeleteOnClose);
        loginWin->show();
        this->close();
    });

    connect(searchBtn, &QPushButton::clicked, this, &AdminWindow::searchUsers);
    
    connect(resetSearchBtn, &QPushButton::clicked, this, [this]() {
        m_searchEdit->clear();
        loadData();
    });
    
    connect(m_searchEdit, &QLineEdit::returnPressed, this, &AdminWindow::searchUsers);

    connect(exportBtn, &QPushButton::clicked, [this]() {
        if (m_db->exportToSecondFile("logs/admins_export.dat")) {
            QMessageBox::information(this, "Успех", "Данные выгружены в logs/admins_export.dat");
        } else {
            showError(this, "Не удалось выгрузить данные.");
        }
    });

    // Автовыход при 10 минутах бездействия
    m_inactivityTimer = new QTimer(this);
    m_inactivityTimer->setInterval(10 * 60 * 1000);
    connect(m_inactivityTimer, &QTimer::timeout, this, &AdminWindow::handleInactivity);
    m_inactivityTimer->start();

    qApp->installEventFilter(this);

    loadData();
}

void AdminWindow::loadData() {
    try {
        m_table->setRowCount(0);

        std::ifstream file(m_db->filename, std::ios::binary);
        if (!file.is_open()) {
            showError(this, "Не удалось открыть файл базы данных.");
            return;
        }

        Data temp{};
        int row = 0;
        bool isEmpty = true;
        
        while (file.read(reinterpret_cast<char*>(&temp), sizeof(Data))) {
            isEmpty = false;
            m_table->insertRow(row);

            const QString login = QString::fromUtf8(temp.Login, boundedLoginLen(temp.Login));
            m_table->setItem(row, 0, createLoginItem(login, m_currentUser));

            QString roleStr;
            if (temp.IsSuperAdmin) {
                roleStr = "Главный администратор";
            } else if (temp.Role == ROLE_ADMIN) {
                roleStr = "Администратор";
            } else {
                roleStr = "Пользователь";
            }

            m_table->setItem(row, 1, new QTableWidgetItem(roleStr));

            bool isBlocked = isEffectivelyBlocked(temp);
            m_table->setItem(row, 2, new QTableWidgetItem(isBlocked ? "Да" : "Нет"));
            m_table->setItem(row, 3, new QTableWidgetItem(QString::number(temp.FailedAttempts)));
            row++;
        }

        if (isEmpty) {
            QMessageBox::information(this, "Информация", "База данных пуста.");
        }
    }
    catch (const std::exception& e) {
        showError(this, QString("Непредвиденная ошибка: %1").arg(QString::fromUtf8(e.what())));
    }
    catch (...) {
        showError(this, "Непредвиденная ошибка при загрузке данных.");
    }
}

void AdminWindow::searchUsers() {
    try {
        QString query = m_searchEdit->text().trimmed();
        if (query.isEmpty()) {
            loadData();
            return;
        }

        m_table->setRowCount(0);
        std::ifstream file(m_db->filename, std::ios::binary);
        if (!file.is_open()) {
            return;
        }

        Data temp{};
        int row = 0;
        bool foundAny = false;

        while (file.read(reinterpret_cast<char*>(&temp), sizeof(Data))) {
            const QString login = QString::fromUtf8(temp.Login, boundedLoginLen(temp.Login));
            
            if (login.contains(query, Qt::CaseInsensitive)) {
                foundAny = true;
                m_table->insertRow(row);
                m_table->setItem(row, 0, createLoginItem(login, m_currentUser));

                QString roleStr;
                if (temp.IsSuperAdmin) {
                    roleStr = "Главный администратор";
                } else if (temp.Role == ROLE_ADMIN) {
                    roleStr = "Администратор";
                } else {
                    roleStr = "Пользователь";
                }
                m_table->setItem(row, 1, new QTableWidgetItem(roleStr));

                bool isBlocked = isEffectivelyBlocked(temp);
                m_table->setItem(row, 2, new QTableWidgetItem(isBlocked ? "Да" : "Нет"));
                m_table->setItem(row, 3, new QTableWidgetItem(QString::number(temp.FailedAttempts)));
                row++;
            }
        }

        if (!foundAny) {
            QMessageBox::information(this, "Поиск", "Совпадений не найдено.");
        }
    }
    catch (const std::exception& e) {
        showError(this, QString("Непредвиденная ошибка: %1").arg(QString::fromUtf8(e.what())));
    }
    catch (...) {
        showError(this, "Непредвиденная ошибка при поиске.");
    }
}

void AdminWindow::filterBlockedUsers() {
    try {
        m_table->setRowCount(0);
        std::ifstream file(m_db->filename, std::ios::binary);
        if (!file.is_open()) {
            return;
        }

        Data temp{};
        int row = 0;
        bool foundAny = false;

        while (file.read(reinterpret_cast<char*>(&temp), sizeof(Data))) {
            bool isBlocked = isEffectivelyBlocked(temp);
            
            if (isBlocked) {
                foundAny = true;
                m_table->insertRow(row);

                const QString login = QString::fromUtf8(temp.Login, boundedLoginLen(temp.Login));
                m_table->setItem(row, 0, createLoginItem(login, m_currentUser));

                QString roleStr;
                if (temp.IsSuperAdmin) {
                    roleStr = "Главный администратор";
                } else if (temp.Role == ROLE_ADMIN) {
                    roleStr = "Администратор";
                } else {
                    roleStr = "Пользователь";
                }
                m_table->setItem(row, 1, new QTableWidgetItem(roleStr));

                m_table->setItem(row, 2, new QTableWidgetItem("Да"));
                m_table->setItem(row, 3, new QTableWidgetItem(QString::number(temp.FailedAttempts)));
                row++;
            }
        }

        if (!foundAny) {
            QMessageBox::information(this, "Фильтр", "Заблокированных пользователей нет.");
            loadData();
        }
    }
    catch (const std::exception& e) {
        showError(this, QString("Непредвиденная ошибка: %1").arg(QString::fromUtf8(e.what())));
    }
    catch (...) {
        showError(this, "Непредвиденная ошибка при фильтрации.");
    }
}

void AdminWindow::deleteSelectedUser() {
    try {
        int row = m_table->currentRow();
        if (row < 0) {
            showError(this, "Выберите пользователя для удаления.");
            return;
        }

        std::string login = m_table->item(row, 0)->data(Qt::UserRole).toString().toStdString();
        Data targetUser{};
        
        if (!m_db->getUser(login.c_str(), targetUser)) {
            showError(this, "Ошибка: Пользователь не найден в базе.");
            return;
        }

        if (targetUser.IsSuperAdmin) {
            if (login == std::string(m_currentUser.Login)) {
                showError(this, "Вы не можете удалить самого себя (Главного администратора)!");
            } else {
                showError(this, "Нельзя удалить Главного администратора!");
            }
            return;
        }

        if (login == std::string(m_currentUser.Login)) {
            showError(this, "Вы не можете удалить самого себя!");
            return;
        }

        if (targetUser.Role == ROLE_ADMIN && !m_currentUser.IsSuperAdmin) {
            showError(this, "Только Главный администратор может удалять других администраторов!");
            return;
        }

        if (targetUser.Role == ROLE_ADMIN) {
            int adminCount = 0;
            std::ifstream file(m_db->filename, std::ios::binary);
            if (!file.is_open()) {
                showError(this, "Не удалось открыть файл базы данных для проверки.");
                return;
            }

            Data temp{};
            while (file.read(reinterpret_cast<char*>(&temp), sizeof(Data))) {
                if (temp.Role == ROLE_ADMIN) {
                    adminCount++;
                }
            }

            if (adminCount <= 1) {
                showError(this, "Нельзя удалить последнего администратора!");
                return;
            }
        }

        QMessageBox msgBox(this);
        msgBox.setWindowTitle("Подтверждение");
        msgBox.setText(QString("Вы уверены, что хотите удалить пользователя '%1'?").arg(QString::fromStdString(login)));
        msgBox.setIcon(QMessageBox::Question);
        QAbstractButton* yesBtn = msgBox.addButton("Да", QMessageBox::YesRole);
        QAbstractButton* noBtn = msgBox.addButton("Нет", QMessageBox::NoRole);
        msgBox.setDefaultButton(qobject_cast<QPushButton*>(noBtn));
        msgBox.exec();

        if (msgBox.clickedButton() == yesBtn) {
            if (m_db->deleteUser(login.c_str())) {
                QMessageBox::information(this, "Успех", "Пользователь удален.");
                loadData();
            } else {
                showError(this, "Не удалось удалить пользователя.");
            }
        }
    }
    catch (const std::exception& e) {
        showError(this, QString("Непредвиденная ошибка: %1").arg(QString::fromUtf8(e.what())));
    }
    catch (...) {
        showError(this, "Непредвиденная ошибка при удалении.");
    }
}

void AdminWindow::editSelectedUser() {
    try {
        int row = m_table->currentRow();
        if (row < 0) {
            showError(this, "Выберите пользователя для изменения.");
            return;
        }

        std::string login = m_table->item(row, 0)->data(Qt::UserRole).toString().toStdString();
        Data user{};
        
        if (!m_db->getUser(login.c_str(), user)) {
            showError(this, "Ошибка: Пользователь не найден в базе.");
            return;
        }

        const bool isSelf = (login == std::string(m_currentUser.Login));

        if (user.IsSuperAdmin && !m_currentUser.IsSuperAdmin) {
            showError(this, "Вы не можете изменять данные Главного администратора!");
            return;
        }

        if (user.Role == ROLE_ADMIN && !m_currentUser.IsSuperAdmin && !isSelf) {
            showError(this, "Только Главный администратор может изменять других администраторов!");
            return;
        }

        QStringList options;
        if (user.IsSuperAdmin) {
            options << "Сменить пароль";
        } else if (user.Role == ROLE_ADMIN) {
            if (isSelf) {
                options << "Сменить пароль"; 
            } else {
                options << "Сменить роль" << "Заблокировать / Разблокировать" << "Сменить пароль";
            }
        } else {
            if (m_currentUser.IsSuperAdmin) {
                options << "Сменить роль" << "Заблокировать / Разблокировать" << "Сменить пароль";
            } else {
                options << "Заблокировать / Разблокировать" << "Сменить пароль";
            }
        }

        QInputDialog choiceDialog(this);
        choiceDialog.setWindowTitle("Изменение");
        choiceDialog.setLabelText("Что вы хотите изменить для " + QString::fromStdString(login) + "?");
        choiceDialog.setComboBoxItems(options);
        choiceDialog.setOkButtonText("Выбрать");
        choiceDialog.setCancelButtonText("Отмена");

        if (choiceDialog.exec() != QDialog::Accepted) {
            return;
        }
        
        QString choice = choiceDialog.textValue();

        if (choice == "Сменить роль") {
            if (user.IsSuperAdmin) {
                showError(this, "Нельзя изменить роль Главного администратора!");
                return;
            }

            QInputDialog roleDialog(this);
            roleDialog.setWindowTitle("Роль");
            roleDialog.setLabelText("Выберите новую роль:");
            roleDialog.setComboBoxItems(QStringList() << "Пользователь" << "Администратор");
            roleDialog.setComboBoxEditable(false);
            roleDialog.setOkButtonText("Применить");
            roleDialog.setCancelButtonText("Отмена");
            roleDialog.setTextValue(user.Role == ROLE_ADMIN ? "Администратор" : "Пользователь");

            if (roleDialog.exec() == QDialog::Accepted) {
                QString newRole = roleDialog.textValue();
                
                if (!m_currentUser.IsSuperAdmin && newRole == "Администратор") {
                    showError(this, "Только Главный администратор может назначать администраторов!");
                    return;
                }

                if (user.Role == ROLE_ADMIN && newRole == "Пользователь") {
                    int adminCount = 0;
                    std::ifstream file(m_db->filename, std::ios::binary);
                    Data temp{};
                    
                    while (file.read(reinterpret_cast<char*>(&temp), sizeof(Data))) {
                        if (temp.Role == ROLE_ADMIN) {
                            adminCount++;
                        }
                    }
                    
                    if (adminCount <= 1) {
                        showError(this, "Нельзя понизить последнего администратора!");
                        return;
                    }
                }
                
                user.Role = (newRole == "Администратор") ? ROLE_ADMIN : ROLE_USER;
            } else {
                return;
            }
        } else if (choice == "Заблокировать / Разблокировать") {
            if (isSelf) {
                showError(this, "Вы не можете заблокировать самого себя!");
                return;
            }

            if (user.IsSuperAdmin) {
                showError(this, "Нельзя заблокировать Главного администратора!");
                return;
            }

            if (user.Role == ROLE_ADMIN && !m_currentUser.IsSuperAdmin) {
                showError(this, "Только Главный администратор может блокировать других администраторов!");
                return;
            }

            if (user.Role == ROLE_ADMIN && user.IsBlocked == 0) {
                int activeAdminCount = 0;
                std::ifstream file(m_db->filename, std::ios::binary);
                Data temp{};
                
                while (file.read(reinterpret_cast<char*>(&temp), sizeof(Data))) {
                    if (temp.Role == ROLE_ADMIN && temp.IsBlocked == 0) {
                        activeAdminCount++;
                    }
                }
                
                if (activeAdminCount <= 1) {
                    showError(this, "Нельзя заблокировать последнего активного администратора!");
                    return;
                }
            }

            user.IsBlocked = user.IsBlocked ? 0 : 1;

        
            if (user.IsBlocked == 0) {
                user.LockoutUntilEpochSec = 0;
                user.FailedAttempts = 0;
            }
        } else if (choice == "Сменить пароль") {
            const bool targetIsSelf        = (login == std::string(m_currentUser.Login));
            const bool targetIsSuperAdmin  = user.IsSuperAdmin;
            const bool targetIsAdmin       = (user.Role == ROLE_ADMIN);
            const bool currentIsSuperAdmin = m_currentUser.IsSuperAdmin;

            if (targetIsSuperAdmin && !targetIsSelf) {
                showError(this, "Только сам Главный администратор может менять свой пароль!");
                return;
            }
            
            if (targetIsAdmin && !currentIsSuperAdmin && !targetIsSelf) {
                showError(this, "Только Главный администратор может менять пароль другим администраторам!");
                return;
            }

            bool isAdminUser = (user.Role == ROLE_ADMIN || user.IsSuperAdmin);
            ChangePasswordDialog dialog(login, isAdminUser, this);

            if (dialog.exec() == QDialog::Accepted) {
                std::string passStr = dialog.getPass();
                
                if (!hashUserPassword(passStr.c_str(), user)) {
                    showError(this, "Ошибка хеширования пароля.");
                    return;
                }
                
                user.FailedAttempts = 0;
                user.LockoutUntilEpochSec = 0;
            } else {
                return;
            }
        }

        if (m_db->updateUser(login.c_str(), user)) {
            QMessageBox::information(this, "Успех", "Данные пользователя обновлены.");
            loadData();
        } else {
            showError(this, "Не удалось обновить пользователя.");
        }
    }
    catch (const std::exception& e) {
        showError(this, QString("Непредвиденная ошибка: %1").arg(QString::fromUtf8(e.what())));
    }
    catch (...) {
        showError(this, "Непредвиденная ошибка при изменении пользователя.");
    }
}

void AdminWindow::showSecondFile() {
    try {
        std::ifstream file("logs/admins_export.dat", std::ios::binary);
        if (!file.is_open()) {
            QMessageBox::information(this, "Информация", "Второй файл еще не создан или пуст.");
            return;
        }

        QString content = "Содержимое второго файла (Администраторы):\n\n";
        Data temp{};
        int count = 0;
        
        while (file.read(reinterpret_cast<char*>(&temp), sizeof(Data))) {
            content += QString::fromUtf8(temp.Login, boundedLoginLen(temp.Login)) + "\n";
            count++;
        }

        if (count == 0) {
            content += "(Файл пуст)";
        }

        QMessageBox::information(this, "Второй файл", content);
    }
    catch (const std::exception& e) {
        showError(this, QString("Непредвиденная ошибка: %1").arg(QString::fromUtf8(e.what())));
    }
    catch (...) {
        showError(this, "Непредвиденная ошибка при просмотре второго файла.");
    }
}

void AdminWindow::sortDatabase() {
    try {
        m_table->sortItems(0, Qt::AscendingOrder);
    }
    catch (const std::exception& e) {
        showError(this, QString("Непредвиденная ошибка: %1").arg(QString::fromUtf8(e.what())));
    }
    catch (...) {
        showError(this, "Непредвиденная ошибка при сортировке.");
    }
}

void AdminWindow::showRiskAnalysis() {
    try {
        int maxFails = m_db->getMaxFailedAttempts();

        QString message = "Анализ защищенности БД:\n\n";
        message += "Всего пользователей: " + QString::number(m_db->getUsersCount()) + "\n";
        message += "Заблокировано (в т.ч. автоблокировка): " + QString::number(m_db->getBlockedCount()) + "\n";
        message += "Макс. неудачных попыток: " + QString::number(maxFails) + "\n";

        if (maxFails >= 5) {
            message += "\nТекущий риск: КРИТИЧЕСКИЙ";
        } else if (maxFails >= 3) {
            message += "\nТекущий риск: ВЫСОКИЙ";
        } else {
            message += "\nТекущий риск: НИЗКИЙ";
        }

        QMessageBox::information(this, "Оценка рисков", message);
    }
    catch (const std::exception& e) {
        showError(this, QString("Непредвиденная ошибка: %1").arg(QString::fromUtf8(e.what())));
    }
    catch (...) {
        showError(this, "Непредвиденная ошибка при анализе рисков.");
    }
}

void AdminWindow::addUser() {
    try {
        const bool canCreateAdmin = m_currentUser.IsSuperAdmin;
        AddUserDialog dialog(m_db, canCreateAdmin, this);

        if (dialog.exec() == QDialog::Accepted) {
            std::string logStr = dialog.getLogin();
            std::string passStr = dialog.getPass();
            int role = dialog.getRole();

            if (role == ROLE_ADMIN && !m_currentUser.IsSuperAdmin) {
                showError(this, "Только Главный администратор может создавать администраторов.");
                return;
            }

            Data newUser{};
            std::strncpy(newUser.Login, logStr.c_str(), sizeof(newUser.Login) - 1);
            newUser.Role = role;
            newUser.FailedAttempts = 0;
            newUser.IsBlocked = 0;
            newUser.IsSuperAdmin = false;
            newUser.LockoutUntilEpochSec = 0;

            if (hashUserPassword(passStr.c_str(), newUser)) {
                if (m_db->addUser(newUser)) {
                    QMessageBox::information(this, "Успех", "Пользователь успешно добавлен в базу.");
                    loadData();
                } else {
                    showError(this, "Пользователь с таким логином уже существует.");
                }
            } else {
                showError(this, "Ошибка хеширования пароля.");
            }
        }
    }
    catch (const std::exception& e) {
        showError(this, QString("Непредвиденная ошибка: %1").arg(QString::fromUtf8(e.what())));
    }
    catch (...) {
        showError(this, "Непредвиденная ошибка при добавлении пользователя.");
    }
}

AdminWindow::~AdminWindow() {
    qApp->removeEventFilter(this);
}

// Сброс таймера бездействия при активности пользователя
bool AdminWindow::eventFilter(QObject* obj, QEvent* event) {
    if (event->type() == QEvent::MouseMove ||
        event->type() == QEvent::MouseButtonPress ||
        event->type() == QEvent::KeyPress) {
        if (m_inactivityTimer) {
            m_inactivityTimer->start();
        }
    }
    
    return QWidget::eventFilter(obj, event);
}

void AdminWindow::handleInactivity() {
    try {
        m_inactivityTimer->stop();
        
        QMessageBox::warning(this, "Безопасность", 
            "Сеанс завершен из-за длительного бездействия.\n"
            "Пожалуйста, авторизуйтесь снова.");

        LoginWindow* loginWin = new LoginWindow(m_db);
        loginWin->setAttribute(Qt::WA_DeleteOnClose);
        loginWin->show();
        this->close();
    }
    catch (const std::exception& e) {
        showError(this, QString("Непредвиденная ошибка: %1").arg(QString::fromUtf8(e.what())));
    }
    catch (...) {
        showError(this, "Непредвиденная ошибка при завершении сеанса.");
    }
}

void AdminWindow::showSecurityLogs() {
    try {
        std::vector<LogEntry> logs = m_db->getAllLogs();
        
        if (logs.empty()) {
            QMessageBox::information(this, "Журнал", "Событий безопасности пока нет.");
            return;
        }

        QDialog* logDialog = new QDialog(this);
        logDialog->setWindowTitle("Журнал событий безопасности");
        logDialog->resize(850, 400);
        QVBoxLayout* layout = new QVBoxLayout(logDialog);

        QTableWidget* table = new QTableWidget(logDialog);
        table->setColumnCount(5);
        table->setHorizontalHeaderLabels({"Дата и время", "Событие", "Логин", "Оценка риска", "Блокировка (сек)"});
        
        table->verticalHeader()->setVisible(false);
        
        table->horizontalHeader()->setStretchLastSection(false);
        table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
        table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
        table->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
        table->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
        
        logDialog->setStyleSheet(R"(
            QDialog { background-color: #FFF9F2; }
            QTableWidget { 
                background-color: #FFF9F2; 
                color: #66000E; 
                border: 2px solid #66000E; 
                border-radius: 5px; 
                font-family: "LINE Seed KR"; 
                font-size: 14px;
            }
            QHeaderView::section { 
                background-color: #66000E; 
                color: white; 
                font-weight: bold; 
                padding: 5px; 
                border: 1px solid #FFF9F2; 
                font-family: "LINE Seed KR";
            }
        )");

        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);

        table->setRowCount(logs.size());
        
        for (size_t i = 0; i < logs.size(); ++i) {
            std::time_t t = static_cast<std::time_t>(logs[i].timestamp);
            std::tm tmBuf{};

            localtime_r(&t, &tmBuf);
            
            char timeStr[64];
            std::strftime(timeStr, sizeof(timeStr), "%Y-%m-%d %H:%M:%S", &tmBuf);

            table->setItem(i, 0, new QTableWidgetItem(timeStr));
            table->setItem(i, 1, new QTableWidgetItem(QString::fromUtf8(logs[i].eventType)));
            table->setItem(i, 2, new QTableWidgetItem(QString::fromUtf8(logs[i].username)));
            
            QTableWidgetItem* riskItem = new QTableWidgetItem(QString::number(logs[i].riskScore));
            
           
            if (logs[i].riskScore >= 10) {
                riskItem->setForeground(QBrush(Qt::red));
                riskItem->setFont(QFont("LINE Seed KR", 10, QFont::Bold));
            } else if (logs[i].riskScore >= 5) {
                riskItem->setForeground(QBrush(Qt::darkYellow));
            }
            
            table->setItem(i, 3, riskItem);
            table->setItem(i, 4, new QTableWidgetItem(QString::number(logs[i].lockoutSeconds)));
        }

        layout->addWidget(table);
        logDialog->exec();
    }
    catch (const std::exception& e) {
        showError(this, QString("Непредвиденная ошибка: %1").arg(QString::fromUtf8(e.what())));
    }
    catch (...) {
        showError(this, "Непредвиденная ошибка при просмотре журнала.");
    }
}