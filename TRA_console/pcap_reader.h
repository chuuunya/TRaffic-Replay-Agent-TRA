#ifndef PCAP_READER_H
#define PCAP_READER_H
#pragma once
#include <QVector>
#include "packet_parts.h"

//класс выбора протокола пользователем
enum class ProtoChoice {
    TCP,
    UDP,
    BОТН
};

class pcap_reader
{
public:
    pcap_reader() ;

    //функция для чтения и парсинга pcap файла
    /*
     * Открывает pcap-файл по указанному пути и читает его целиком, парсит global header и пакеты.
     * Возвращает вектор структур PacketParts:
     * каждая структура содержит header и transportLayer для TCP/UDP пакета.
     * Пакеты других протоколов игнорируются.
     *
     * В случае ошибки чтения возвращает пустой вектор.
     */
    QVector<PacketParts> readPcapFile(const QString &filepath, ProtoChoice filterProtocol);
};

#endif // PCAP_READER_H
