#include <cstring>
#include <iostream>
#include <fstream>
#include <chrono>
#include <ctime>
#include <type_traits> 
#include <vector>
#include "Database.h"
using namespace std;

static_assert(std::is_trivially_copyable<Data>::value, "Data must be trivially copyable for binary I/O");
static_assert(std::is_trivially_copyable<LogEntry>::value, "LogEntry must be trivially copyable for binary I/O");

namespace {
// Принудительно ставим нуль-терминатор в конец строк для защиты от OOB-read
void sanitizeRecord(Data& rec) noexcept {
    rec.Login[sizeof(rec.Login) - 1] = '\0';
    rec.Password[sizeof(rec.Password) - 1] = '\0';
}

Data prepareCleanRecord(const Data& src) noexcept {
    Data clean{};
    memcpy(clean.Login, src.Login, sizeof(clean.Login));
    memcpy(clean.Password, src.Password, sizeof(clean.Password));
    memcpy(clean.Salt, src.Salt, sizeof(clean.Salt));
    clean.Role = src.Role;
    clean.FailedAttempts = src.FailedAttempts;
    clean.IsBlocked = src.IsBlocked;
    clean.IsSuperAdmin = src.IsSuperAdmin;
    clean.LockoutUntilEpochSec = src.LockoutUntilEpochSec;
    clean.LastLoginTime = src.LastLoginTime; 
    sanitizeRecord(clean);
    return clean;
}

// Атомарная запись: защита от потери данных при сбоях питания
bool replaceBinaryFileSafely(const string& tmpPath, const string& targetPath) {
    if (std::rename(tmpPath.c_str(), targetPath.c_str()) != 0) {
        const string backupPath = targetPath + ".bak";
        std::remove(backupPath.c_str());
        const bool hadExisting = (std::rename(targetPath.c_str(), backupPath.c_str()) == 0);
        if (std::rename(tmpPath.c_str(), targetPath.c_str()) != 0) {
            if (hadExisting) {
                std::rename(backupPath.c_str(), targetPath.c_str());
            }
            std::remove(tmpPath.c_str());
            return false;
        }
        if (hadExisting) {
            std::remove(backupPath.c_str());
        }
    }
    return true;
}
}

Database::Database(const char* filename) {
    if (filename == nullptr || filename[0] == '\0') {
        return;
    }
    this->filename = filename;
    ofstream checkFile(this->filename.c_str(), ios::binary | ios::app);
    if (!checkFile.is_open()) {
        return;
    }
    checkFile.close();
    isReady = true;
}

bool Database::addUser(const Data& user) {
    if (!isReady) {
        return false;
    }
    const Data cleanUser = prepareCleanRecord(user);
    if (cleanUser.Login[0] == '\0') {
        return false;
    }

    ifstream readFile(this->filename.c_str(), ios::binary);
    if (readFile.is_open()) {
        Data temp{};
        while (readFile.read(reinterpret_cast<char*>(&temp), sizeof(Data))) {
            sanitizeRecord(temp);
            if (strcmp(temp.Login, cleanUser.Login) == 0) {
                readFile.close();
                return false;
            }
        }
        readFile.close();
    }

    ofstream writeFile(this->filename.c_str(), ios::binary | ios::app);
    if (!writeFile.is_open()) {
        return false;
    }
    writeFile.write(reinterpret_cast<const char*>(&cleanUser), sizeof(Data));
    writeFile.flush();
    const bool ok = writeFile.good();
    writeFile.close();
    return ok;
}

bool Database::getUser(const char* login, Data& outUser) {
    if (!isReady || login == nullptr || login[0] == '\0') {
        return false;
    }
    ifstream readFile(this->filename.c_str(), ios::binary);
    if (!readFile.is_open()) {
        return false;
    }

    Data temp{};
    bool found = false;
    while (readFile.read(reinterpret_cast<char*>(&temp), sizeof(Data))) {
        sanitizeRecord(temp);
        if (strcmp(temp.Login, login) == 0) {
            outUser = temp;
            found = true;
            break;
        }
    }

    readFile.close();
    return found;
}

bool Database::deleteUser(const char* login) {
    ifstream readFile(filename.c_str(), ios::binary);
    if (!readFile.is_open()) {
        return false;
    }

    const string tempFilename = filename + ".tmp";
    ofstream tempFile(tempFilename.c_str(), ios::binary | ios::trunc);
    if (!tempFile.is_open()) {
        return false;
    }

    Data temp{};
    bool deleted = false;
    while (readFile.read(reinterpret_cast<char*>(&temp), sizeof(Data))) {
        sanitizeRecord(temp);
        if (strcmp(temp.Login, login) == 0) {
            archiveDeletedLogin(temp.Login);
            deleted = true;
            continue;
        }

        tempFile.write(reinterpret_cast<const char*>(&temp), sizeof(Data));
    }
    readFile.close();
    tempFile.close();

    if (!deleted) { 
        std::remove(tempFilename.c_str());
        return false; 
    }

    return replaceBinaryFileSafely(tempFilename, filename);
}

bool Database::updateUser(const char* targetLogin, const Data& updatedUser) {
    ifstream readFile(filename.c_str(), ios::binary);
    if (!readFile.is_open()) {
        return false;
    }

    const string tempFilename = filename + ".tmp";
    ofstream tempFile(tempFilename.c_str(), ios::binary | ios::trunc);
    if (!tempFile.is_open()) {
        return false;
    }

    Data temp{};
    bool updated = false;
    Data cleanUpdate = prepareCleanRecord(updatedUser);

    while (readFile.read(reinterpret_cast<char*>(&temp), sizeof(Data))) {
        sanitizeRecord(temp);
        if (strcmp(temp.Login, targetLogin) == 0) {
            tempFile.write(reinterpret_cast<const char*>(&cleanUpdate), sizeof(Data));
            updated = true;
        } else {
            tempFile.write(reinterpret_cast<const char*>(&temp), sizeof(Data));
        }
    }

    readFile.close();
    tempFile.close();

    if (!updated) { 
        std::remove(tempFilename.c_str());
        return false; 
    }
    
    return replaceBinaryFileSafely(tempFilename, filename);
}

void Database::sortFileByLogin(bool ascending) {
    fstream file(filename, ios::in | ios::out | ios::binary);
    if (!file.is_open()) {
        return;
    }
    file.seekg(0, ios::end);
    int count = file.tellg() / sizeof(Data);
    if (count <= 1) {
        return;
    }
    for (int i = 0; i < count - 1; ++i) {
        for (int j = 0; j < count - i - 1; ++j) {
            Data a{}, b{};
            file.seekg(j * sizeof(Data));
            file.read(reinterpret_cast<char*>(&a), sizeof(Data));
            file.read(reinterpret_cast<char*>(&b), sizeof(Data));

            int cmp = strcmp(a.Login, b.Login);
            bool needSwap = false;
            if (ascending) {
                if (cmp > 0) needSwap = true;
            } else {
                if (cmp < 0) needSwap = true;
            }

            if (needSwap) {
                file.seekp(j * sizeof(Data));
                file.write(reinterpret_cast<char*>(&b), sizeof(Data));
                file.write(reinterpret_cast<char*>(&a), sizeof(Data));
            }
        }
    }
    file.close();
}

bool Database::exportToSecondFile(const char* outFilename) {
    ifstream readFile(filename.c_str(), ios::binary);
    ofstream outFile(outFilename, ios::binary | ios::trunc);
    if (!readFile.is_open() || !outFile.is_open()) {
        return false;
    }

    Data temp{};
    while (readFile.read(reinterpret_cast<char*>(&temp), sizeof(Data))) {
        sanitizeRecord(temp); 
        if (temp.Role == ROLE_ADMIN) {
            outFile.write(reinterpret_cast<const char*>(&temp), sizeof(Data));
        }
    }
    return true;
}

int Database::getUsersCount() {
    ifstream readFile(filename.c_str(), ios::binary);
    if (!readFile.is_open()) {
        return 0;
    }
    readFile.seekg(0, ios::end);
    auto pos = readFile.tellg();
    if (pos == std::streampos(-1)) {
        return 0; 
    }
    return static_cast<int>(pos / sizeof(Data));
}

int Database::getBlockedCount() {
    ifstream readFile(filename.c_str(), ios::binary);
    if (!readFile.is_open()) {
        return 0;
    }
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(  
            std::chrono::system_clock::now().time_since_epoch()).count();
    Data temp{};
    int count = 0;
    while (readFile.read(reinterpret_cast<char*>(&temp), sizeof(Data))) {
        sanitizeRecord(temp);
        if (temp.IsBlocked || (temp.LockoutUntilEpochSec > now)) {
            count++;
        }
    }
    return count;
}

int Database::getMaxFailedAttempts() {
    ifstream readFile(filename.c_str(), ios::binary);
    if (!readFile.is_open()) {
        return 0;
    }
    Data temp{};
    int maxFails = 0;
    while (readFile.read(reinterpret_cast<char*>(&temp), sizeof(Data))) {
        sanitizeRecord(temp); 
        if (temp.FailedAttempts > maxFails) {
            maxFails = temp.FailedAttempts;
        }
    }
    return maxFails;
}

// Бинарный архив удаленных логинов (предотвращение повторного использования)
bool Database::isLoginDeleted(const char* login) {
    std::ifstream archive("logs/deleted_logins.dat", std::ios::binary);
    if (!archive.is_open()) {
        return false;
    }
    char buf[32];
    while (archive.read(reinterpret_cast<char*>(buf), sizeof(buf))) {
        if (strcmp(buf, login) == 0) {
            return true;
        }
    }
    return false;
}

void Database::archiveDeletedLogin(const char* login) {
    std::ofstream archive("logs/deleted_logins.dat", std::ios::binary | std::ios::app);
    if (archive.is_open()) {
        char buf[32] = {0};
        std::strncpy(buf, login, sizeof(buf) - 1);
        archive.write(reinterpret_cast<const char*>(buf), sizeof(buf));
    }
}

void Database::archiveFailedLogin(const char* login) {
    std::ofstream archive("logs/failed_logins.txt", std::ios::app);
    if (archive.is_open()) {
        auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
        archive << std::ctime(&now) << " - Failed login attempt: " << login << "\n";
    }
}

void Database::addLog(const LogEntry& entry) {
    std::ofstream file("logs/security_log.dat", std::ios::binary | std::ios::app);
    if (!file.is_open()) {
        return;
    }
    file.write(reinterpret_cast<const char*>(&entry), sizeof(LogEntry));
}

std::vector<LogEntry> Database::getAllLogs() {
    std::vector<LogEntry> logs;
    std::ifstream file("logs/security_log.dat", std::ios::binary);
    if (!file.is_open()) {
        return logs;
    }
    LogEntry entry{};
    while (file.read(reinterpret_cast<char*>(&entry), sizeof(LogEntry))) {
        entry.eventType[31] = '\0';
        entry.username[31] = '\0';
        logs.push_back(entry);
    }
    return logs;
}