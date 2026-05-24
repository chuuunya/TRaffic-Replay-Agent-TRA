#ifndef PROTOCOL_DETECTOR_H
#define PROTOCOL_DETECTOR_H
#pragma once
#include <QByteArray>
#include "packet_parts.h"

// Простое перечисление протоколов для распознавания
enum class Protocol { TCP, UDP, Unknown };


class protocol_detector
{
public:
    protocol_detector();


    /*
     * Определяет протокол пакета на базе бинарных данных пакета (от pcap).
     * Если пакет TCP или UDP — разбивает его на две части:
     *   1) header — до конца IP-заголовка включительно
     *   2) transportLayer — начиная с TCP/UDP заголовка
     * Результат записывается в outParts.
     *
     * Возвращает протокол: TCP, UDP или OTHER.
     */
    Protocol detectProtocol(const QByteArray& packetData, PacketParts& outParts);
};

#endif // PROTOCOL_DETECTOR_H
