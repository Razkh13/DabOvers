#include <cstring>
#include <cctype>
#include <algorithm>
#include <random>
#include <unordered_set>
#include <fstream>
#include <iostream>
#include <string>
#include <QFile>
#include <QTextStream>
#include <QString>
#include "argon2.h"
#include "crypto.h"

static std::unordered_set<std::string> g_blocklist;

bool hashUserPassword(const char* password, Data& outUser) {
    if (password == nullptr || password[0] == '\0') {
        return false;
    }
    std::random_device rd;
    for (size_t i = 0; i < sizeof(outUser.Salt); ++i) {
        outUser.Salt[i] = static_cast<unsigned char>(rd());
    }

    // Argon2id: 2 итерации, 64 МБ памяти. Защита от брутфорса на GPU/ASIC.
    int res = argon2id_hash_encoded(
        2, 65536, 1,
        password, std::strlen(password),
        outUser.Salt, sizeof(outUser.Salt),
        32,
        outUser.Password, sizeof(outUser.Password)
    );

    if (res != ARGON2_OK) {
        std::memset(outUser.Password, 0, sizeof(outUser.Password));
        return false;
    }

    return true;
}

bool verifyUserPassword(const Data& user, const char* password) {
    if (password == nullptr || password[0] == '\0' || user.Password[0] == '\0') {
        return false;
    }

    return argon2id_verify(user.Password, password, std::strlen(password)) == ARGON2_OK;
}

std::string getLoginError(const char* login, bool isAdmin) {
    if (login == nullptr || login[0] == '\0') {
        return "Логин не может быть пустым.";
    }

    std::string str(login);
    
    // Запрет стандартных имен (УПД.4 / защита от словарных атак)
    if (isAdmin) {
        std::string lowerStr = str;
        std::transform(lowerStr.begin(), lowerStr.end(), lowerStr.begin(), ::tolower);
        if (lowerStr == "admin" || lowerStr == "root" || lowerStr == "administrator" || lowerStr == "sysadmin") {
            return "Запрещено использовать стандартные логины (admin, root и т.д.).";
        }
    }

    if (isAdmin) {
        if (str.length() < 8 || str.length() >= sizeof(Data::Login)) {
            return "Логин админа: от 8 до 31 символа.";
        }
    } else {
        if (str.length() < 6 || str.length() >= sizeof(Data::Login)) {
            return "Логин: от 6 до 31 символа.";
        }
    }

    if (!std::islower(static_cast<unsigned char>(str[0]))) {
        return "Логин должен начинаться со строчной латинской буквы.";
    }

    for (unsigned char ch : str) {
        bool ok = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
        if (!ok) {
            return "Логин может содержать только строчные латинские буквы, цифры, _ или -.";
        }
    }

    return ""; 
}

bool isValidLogin(const char* login) {
    return getLoginError(login, false).empty();
}

// Загрузка черного списка из ресурсов программы (QFile)
bool loadBlocklist(const char* filename) {
    if (!filename) return false;
    QFile file(QString::fromUtf8(filename));
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return false;
    }

    g_blocklist.clear(); 
    QTextStream in(&file);
    while (!in.atEnd()) {
        QString qline = in.readLine();
        if (!qline.isEmpty()) {
            std::string line = qline.trimmed().toStdString();
            std::transform(line.begin(), line.end(), line.begin(), 
                [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            g_blocklist.insert(line);
        }
    }

    file.close();
    return true; 
}

std::string getPasswordError(const char* password, const char* login, bool isAdmin) {
    if (password == nullptr || password[0] == '\0') {
        return "Пароль не может быть пустым.";
    }
    std::string pass(password);
    std::string user(login ? login : "");

    // Для привилегированных учеток требования строже (УПД.4)
    if (isAdmin) {
        if (pass.length() < 20) {
            return "Пароль администратора: минимум 20 символов!";
        }
    } else {
        if (pass.length() < 15) {
            return "Пароль слишком короткий (минимум 15 символов).";
        }
    }
    
    if (pass.length() > 64) {
        return "Пароль слишком длинный (максимум 64 символа).";
    }

    for (unsigned char ch : pass) {
        if (ch < 32 || ch == 127) {
            return "Пароль содержит недопустимые (служебные) символы.";
        }
    }

    std::string lowerPass = pass;
    std::transform(lowerPass.begin(), lowerPass.end(), lowerPass.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    if (!user.empty()) {
        std::string lowerUser = user;
        std::transform(lowerUser.begin(), lowerUser.end(), lowerUser.begin(),
            [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (lowerPass.find(lowerUser) != std::string::npos) {
            return "Пароль не должен содержать ваш логин.";
        }
    }

    // Проверка по словарю скомпрометированных паролей
    if (g_blocklist.find(lowerPass) != g_blocklist.end()) {
        return "Этот пароль слишком простой (найден в базе ненадежных паролей).";
    }

    // Требования к сложности только для админов (УПД.4)
    if (isAdmin) {
        bool hasUpper = false, hasLower = false, hasDigit = false, hasSpecial = false;
        for (unsigned char ch : pass) {
            if (std::isupper(ch)) hasUpper = true;
            else if (std::islower(ch)) hasLower = true;
            else if (std::isdigit(ch)) hasDigit = true;
            else if (std::ispunct(ch)) hasSpecial = true;
        }
        if (!hasUpper || !hasLower || !hasDigit || !hasSpecial) {
            return "Пароль админа ОБЯЗАН содержать: заглавные, строчные, цифры и спецсимволы (!@# и т.д.).";
        }
    }

    return ""; 
}

bool isValidPassword(const char* password, const char* login) {
    return getPasswordError(password, login, false).empty();
}