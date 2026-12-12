/*
 * Copyright (C) 2024 JayKim <jykim74@gmail.com>
 *
 * All rights reserved.
 */
#include "mainwindow.h"
#include <QApplication>
#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QFile>
#include <QFileInfo>

#include "man_applet.h"
#include "js_pki.h"
#include "i18n_helper.h"
#include "settings_mgr.h"
#include "js_gen.h"

#if defined(QT_DEBUG)
int g_nVerbose = 1;
#else
int g_nVerbose = 0;
#endif


int main(int argc, char *argv[])
{
    QApplication app(argc, argv);

    QCoreApplication::setOrganizationName( JS_ORG_NAME );
    QCoreApplication::setOrganizationDomain( JS_ORG_DOMAIN );
    QCoreApplication::setApplicationName( JS_APP_NAME_CRYPTOKI_STUDIO );

    QGuiApplication::setWindowIcon(QIcon(":/images/logo/CryptokiStudio_128.png"));

    QCommandLineParser parser;
    parser.setApplicationDescription( QCoreApplication::applicationName() );
    parser.addHelpOption();
    parser.addPositionalArgument( "file", "The file to open" );
    parser.process(app);

    I18NHelper::getInstance()->init();

    JS_PKI_init();

    ManApplet mApplet;
    manApplet = &mApplet;
    manApplet->setCmd( argv[0]);
    manApplet->start();

    QFont font;
    QString strFont = manApplet->settingsMgr()->getFontFamily();

    font.setFamily( strFont );
    app.setFont(font);

    MainWindow *mw = manApplet->mainWindow();
    if( !parser.positionalArguments().isEmpty() )
    {
        mw->loadLibray( parser.positionalArguments().first() );
        mw->show();
    }

//    MainWindow w;
//    w.show();

    return app.exec();
}
