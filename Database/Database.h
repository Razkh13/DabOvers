#pragma once
#include <string>
#include <iostream>
#include <cstdint>
#include <vector> 

enum UserRole {
    ROLE_USER = 1,
    ROLE_ADMIN = 2
};

struct Data {
    char Login[32];
    char Password[128];
    unsigned char Salt[16];
    int Role;
    int FailedAttempts;
    int IsBlocked;
    bool IsSuperAdmin = false;
    std::int64_t LockoutUntilEpochSec = 0;
    std::int64_t LastLoginTime = 0; 
};

struct LogEntry {
    std::int64_t timestamp;
    char eventType[32];
    char username[32];
    int riskScore;
    int lockoutSeconds;
};

class Database {
public:
    std::string filename;
    bool isReady = false;

    Database(const char* filename);
    bool addUser(const Data& user);
    bool getUser(const char* login, Data& outUser);
    bool deleteUser(const char* login);
    bool updateUser(const char* targetLogin, const Data& updatedUser);
    bool isLoginDeleted(const char* login);
    void archiveDeletedLogin(const char* login);
    void archiveFailedLogin(const char* login);
    void sortFileByLogin(bool ascending = true);
    bool exportToSecondFile(const char* outFilename);
    int getUsersCount();
    int getBlockedCount();
    int getMaxFailedAttempts();

    void addLog(const LogEntry& entry);
    std::vector<LogEntry> getAllLogs();
};