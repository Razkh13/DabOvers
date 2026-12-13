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
#include <string>
#include "GUI/LoginWindow.h"
#include "Database/Database.h"
#include <cstring>
#include "Database/crypto.h"

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);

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
            qDebug() << "Шрифт успешно загружен! Внутреннее имя:" << fontName;
            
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