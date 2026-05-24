#pragma once

#include <QByteArray>
#include <memory>
#include <tins/packet.h>


// Структура, описывающая пакет, разбитый на заголовок и транспортные данные
struct PacketParts {
    QByteArray header;         // Ethernet + IP заголовки (до IP включительно)
    QByteArray transportLayer; // TCP/UDP заголовок и тело пакета

    quint32 ts_sec = 0;            // Время захвата (секунды)
    quint32 ts_usec = 0;           // Время захвата (микросекунды)
    quint32 incl_len = 0;          // Захваченная длина пакета
    quint32 orig_len = 0;          // Оригинальная длина пакета

    qint64 delayUsec = 0; //задержка перед отправкой пакета (относительно предыдущего отправленного пакета)


};
