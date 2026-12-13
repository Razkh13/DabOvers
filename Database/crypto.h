#pragma once
#include <string>
#include "Database.h"
#include <string>

bool hashUserPassword(const char* password, Data& outUser);
bool verifyUserPassword(const Data& user, const char* password);

std::string getLoginError(const char* login, bool isAdmin = false);
std::string getPasswordError(const char* password, const char* login, bool isAdmin = false);

bool isValidLogin(const char* login);
bool isValidPassword(const char* password, const char* login); 
bool loadBlocklist(const char* filename);