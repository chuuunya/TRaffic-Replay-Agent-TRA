QT       += core gui
QT       += core network
greaterThan(QT_MAJOR_VERSION, 4): QT += widgets

CONFIG += c++17
CONFIG += console
CONFIG += app_bundle
# You can make your code fail to compile if it uses deprecated APIs.
# In order to do so, uncomment the following line.
#DEFINES += QT_DISABLE_DEPRECATED_BEFORE=0x060000    # disables all the APIs deprecated before Qt 6.0.0

SOURCES += \
    config_manager.cpp \
    functions.cpp \
    mac_resolver.cpp \
    main.cpp \
    mainwindow.cpp \
    packet_modifier.cpp \
    pcap_reader.cpp \
    protocol_detector.cpp \
    sender.cpp \
    tcp_handler.cpp \
    timeline_manager.cpp \
    udp_handler.cpp



HEADERS += \
    config.h \
    config_manager.h \
    functions.h \
    mac_resolver.h \
    mainwindow.h \
    packet_modifier.h \
    packet_parts.h \
    pcap_reader.h \
    protocol_detector.h \
    sender.h \
    tcp_handler.h \
    timeline_manager.h \
    udp_handler.h


FORMS += \
    mainwindow.ui

LIBS += -ltins

# Default rules for deployment.
qnx: target.path = /tmp/$${TARGET}/bin
else: unix:!android: target.path = /opt/$${TARGET}/bin
!isEmpty(target.path): INSTALLS += target

DISTFILES += \
    .gitignore
