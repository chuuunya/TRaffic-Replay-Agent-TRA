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

struct Config;

/**
 * @brief Класс для изменения адресной информации пакетов перед отправкой.
 *
 * Класс используется на этапе подготовки трафика к воспроизведению.
 * Он восстанавливает Ethernet-кадр из структуры PacketParts, заменяет
 * IPv4-адреса источника и назначения, устанавливает MAC-адреса для
 * выбранного сетевого интерфейса и узла назначения, после чего заново
 * сериализует пакет.
 */
class PacketModifier {
public:
    /**
     * @brief Создает объект модификации пакетов.
     *
     * @param config Конфигурация с новыми IP- и MAC-адресами.
     */
    explicit PacketModifier(const Config& config); 

    /**
    * @brief Модифицирует адреса в одном пакете.
    *
    * Метод объединяет части PacketParts в полный Ethernet-кадр,
    * находит IPv4-слой, заменяет адреса источника и назначения,
    * обновляет MAC-адреса Ethernet-заголовка и сохраняет измененный
    * пакет обратно в PacketParts.
    *
    * @param parts Пакет, изменяемый перед отправкой.
    */
    void modifyPacket(PacketParts& parts);
private:
    Config config_; ///<Конфигурация для модификации пакетов

};


#endif // PACKET_MODIFIER_H
