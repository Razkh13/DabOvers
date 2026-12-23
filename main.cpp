#include <QApplication>
#include <QFile>
#include <QTextStream>
#include <QDir>
#include <QMessageBox>
#include <QCoreApplication>
#include <QStringList>
#include <QFontDatabase> 
#include <QFont>         
#include <QDebug>        
#include <QIcon>         
#include <QLockFile>
#include <QFileInfo>
#include <string>
#include <exception>
#include <cstdlib>
#include <sys/ptrace.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include "GUI/LoginWindow.h"
#include "Database/Database.h"
#include <cstring>
#include "Database/crypto.h"

namespace {
// Дополнительная проверка среды выполнения и прав бинарника
bool checkRuntimeEnvironment() {
#ifdef __linux__
    QFile status("/proc/self/status");
    if (status.open(QIODevice::ReadOnly | QIODevice::Text)) {
        const QByteArray data = status.readAll();
        status.close();
        const int idx = data.indexOf("TracerPid:");
        if (idx >= 0) {
            const int lineEnd = data.indexOf('\n', idx);
            const QByteArray line = data.mid(idx + 10, lineEnd - idx - 10).trimmed();
            if (line != "0") {
                qWarning() << "Обнаружен отладчик (TracerPid не равен нулю)";
                return false;
            }
        }
    }

    const char* vars[] = {
        "LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH",
        "LD_DEBUG", "LD_DEBUG_OUTPUT", "LD_PROFILE",
        "VALGRIND_OPTS"
    };

    for (const char* v : vars) {
        const char* val = std::getenv(v);
        if (val && val[0] != '\0') {
            qWarning() << "Обнаружена подозрительная переменная окружения:" << v;
            return false;
        }
    }

    QFile maps("/proc/self/maps");
    if (maps.open(QIODevice::ReadOnly | QIODevice::Text)) {
        while (!maps.atEnd()) {
            const QString line = QString::fromUtf8(maps.readLine());
            if (line.contains("/tmp/") || line.contains("/dev/shm/") || line.contains("vgpreload")) {
                qWarning() << "Обнаружена подозрительная загруженная библиотека:" << line.trimmed();
                maps.close();

                return false;
            }
        }
        maps.close();
    }

    const QString selfPath = QCoreApplication::applicationFilePath();
    struct stat st{};
    if (::stat(selfPath.toUtf8().constData(), &st) == 0) {
        if (st.st_mode & S_IWOTH) {
            qWarning() << "Исполняемый файл доступен на запись всем пользователям";
            return false;
        }
    }
#endif
    return true;
}
}

int main(int argc, char *argv[]) {
    try {
        QApplication app(argc, argv);

        if (!checkRuntimeEnvironment()) {
            QMessageBox::critical(nullptr, "Ошибка безопасности",
                "Обнаружена подозрительная среда выполнения:\n"
                "отладчик или внедрённые библиотеки.\n"
                "Запуск программы остановлен.");
            return 1;
        }

        ::prctl(PR_SET_DUMPABLE, 0);
        ::prctl(PR_SET_NO_NEW_PRIVS, 1);

        QApplication::setApplicationName("DabOvers");
        QApplication::setDesktopFileName("DabOvers");

        QString lockPath = QDir::tempPath() + "/DabOvers.lock";
        QLockFile lockFile(lockPath);
        
        if (!lockFile.tryLock(100)) {
            QMessageBox::critical(nullptr, "Ошибка безопасности",
                "Программа DabOvers уже запущена!\n"
                "Одновременная работа двух экземпляров запрещена.\n"
                "Пожалуйста, закройте уже открытое окно.");
            return 1;
        }

        QDir::setCurrent(QCoreApplication::applicationDirPath());

        app.setWindowIcon(QIcon(":/appDesk_icon.png")); 

        int fontId = QFontDatabase::addApplicationFont(":/LINESeedKR-Rg.ttf"); 
        
        if (fontId != -1) {
            QStringList fontFamilies = QFontDatabase::applicationFontFamilies(fontId);
            if (!fontFamilies.isEmpty()) {
                QString fontName = fontFamilies.at(0);
                
                QFont appFont(fontName);
                appFont.setPointSize(10); 
                app.setFont(appFont);
                
                app.setStyleSheet(QString(
                    "* { "
                    "   font-family: '%1'; "
                    "   selection-background-color: #FFE4D6; "
                    "   selection-color: #66000E; "
                    "}"
                ).arg(fontName));
            }
        } else {
            qDebug() << "ОШИБКА: Не удалось загрузить встроенный шрифт!";
        }

        if (!loadBlocklist(":/blacklist.txt")) {
            QMessageBox::critical(nullptr, "Ошибка безопасности",
                "Встроенный чёрный список паролей повреждён!\n"
                "Работа приложения остановлена.");
            return 1;
        }

        QDir logsDir("logs");
        if (!logsDir.exists()) {
            if (!QDir().mkdir("logs")) {
                QMessageBox::critical(nullptr, "Ошибка",
                    "Не удалось создать каталог logs/.\n"
                    "База данных и логи не будут сохраняться.");
                return 1;
            }
        }

        QFile styleFile("style.qss");
        if (styleFile.open(QFile::ReadOnly | QFile::Text)) {
            QTextStream stream(&styleFile);
            app.setStyleSheet(app.styleSheet() + stream.readAll());
        }

        Database db("logs/users.dat");

        LoginWindow window(&db);
        window.show();

        return app.exec();
    }
    
    catch (const std::exception& e) {
        QMessageBox::critical(nullptr, "Критическая ошибка",
            QString("Непредвиденная ошибка: %1\nРабота программы остановлена.")
                .arg(QString::fromUtf8(e.what())));
        return 1;
    }

    catch (...) {
        QMessageBox::critical(nullptr, "Критическая ошибка",
            "Неизвестная критическая ошибка.\nРабота программы остановлена.");
        return 1;
    }
}