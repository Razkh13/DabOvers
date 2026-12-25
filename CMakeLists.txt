cmake_minimum_required(VERSION 3.21)
project(DabOvers VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_INCLUDE_CURRENT_DIR ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(Qt5 REQUIRED COMPONENTS Widgets)
find_library(ARGON2_LIBRARY NAMES argon2)

set(PROJECT_SOURCES
    main.cpp
    resources.qrc
    GUI/LoginWindow.h
    GUI/LoginWindow.cpp
    GUI/adminWindow.cpp
    GUI/adminWindow.h
    Database/Database.h
    Database/Database.cpp
    Database/crypto.h
    Database/crypto.cpp
    riskAssessment/risk.h
    riskAssessment/risk.cpp
    AdaptProtect/adaptDefender/adaptDefender.h
    AdaptProtect/adaptDefender/adaptDefender.cpp
    AdaptProtect/dataSession/dataAboutSession.h
    AdaptProtect/dataSession/dataAboutSession.cpp
)

add_executable(DabOvers ${PROJECT_SOURCES})

target_include_directories(DabOvers PRIVATE
    ${CMAKE_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/GUI
    ${CMAKE_SOURCE_DIR}/Database
    ${CMAKE_SOURCE_DIR}/riskAssessment
    ${CMAKE_SOURCE_DIR}/AdaptProtect/adaptDefender
    ${CMAKE_SOURCE_DIR}/AdaptProtect/dataSession
)

target_link_libraries(DabOvers PRIVATE
    Qt5::Widgets
    ${ARGON2_LIBRARY}
    pthread
)

add_executable(DabOversTests
    tests/test_core.cpp
    riskAssessment/risk.cpp
    AdaptProtect/adaptDefender/adaptDefender.cpp
    AdaptProtect/dataSession/dataAboutSession.cpp
    Database/crypto.cpp
)

target_include_directories(DabOversTests PRIVATE
    ${CMAKE_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/Database
    ${CMAKE_SOURCE_DIR}/riskAssessment
    ${CMAKE_SOURCE_DIR}/AdaptProtect/adaptDefender
    ${CMAKE_SOURCE_DIR}/AdaptProtect/dataSession
)

target_link_libraries(DabOversTests PRIVATE
    Qt5::Widgets
    ${ARGON2_LIBRARY}
    pthread
)
