#ifndef PACKET_MODIFIER_H
#define PACKET_MODIFIER_H

#include <tins/tins.h>
#include <QString>
#include <QHostAddress>
#include <QDebug>

#include "config.h"
#include "packet_parts.h"
#include "mac_resolver.h"

using namespace Tins;

//Структура конфигурации (из config_manager.h)
struct Config;

//Класс модификатора пакетов
class PacketModifier {
public:
    explicit PacketModifier(const Config& config); //конструктор принимает Config и сохраняет в поле config_

    //Главный метод - Замена IP в пакете байт в байт
    //на вход - оригинальный пакет, на выходе - модифицированный;
    void modifyPacket(PacketParts& parts);
private:
    Config config_;

};


#endif // PACKET_MODIFIER_H
