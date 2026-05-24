#ifndef MAC_RESOLVER_H
#define MAC_RESOLVER_H

#include <QString>
#include <QNetworkInterface>
#include <tins/tins.h>
#include <QPair>
#include "config.h"

/**
 * @brief Класс для определения MAC-адресов, необходимых при отправке пакетов.
 *
 * Класс используется на этапе подготовки трафика к воспроизведению.
 * Он получает MAC-адрес выбранного сетевого интерфейса и определяет
 * MAC-адрес узла назначения по IPv4-адресу с помощью ARP-запроса.
 */
class MacResolver
{
public:
    /**
    * @brief Возвращает MAC-адрес выбранного сетевого интерфейса.
    *
    * @param interfaceName Имя сетевого интерфейса.
    * @return MAC-адрес интерфейса или пустая строка, если интерфейс не найден.
    */
    static QString getInterfaceMac(const QString& interfaceName);

    /**
     * @brief Определяет MAC-адрес узла назначения по IPv4-адресу.
     *
     * Метод отправляет ARP-запрос через указанный сетевой интерфейс
     * и ожидает ARP-ответ от узла с заданным IPv4-адресом.
     *
     * @param interfaceName Имя сетевого интерфейса для отправки ARP-запроса.
     * @param targetIp IPv4-адрес узла назначения.
     * @param timeoutMS Таймаут ожидания ARP-ответа, мс.
     * @return MAC-адрес узла назначения или пустая строка при ошибке/таймауте.
     */
    static QString resolveDestMac(const QString& interfaceName, const QString& targetIp, int timeoutMS = 3000);
    
    /**
     * @brief Заполняет MAC-адреса в конфигурации воспроизведения.
     *
     * Метод получает MAC-адрес выбранного интерфейса и MAC-адрес узла
     * назначения, после чего записывает их в поля Config::source_mac
     * и Config::dest_mac.
     *
     * @param config Конфигурация воспроизведения, изменяемая методом.
     * @param timeoutMs Таймаут ожидания ARP-ответа, мс.
     * @return true, если оба MAC-адреса успешно определены; иначе false.
     */
    static bool resolveMacsForConfig(Config& config, int timeoutMs = 3000);
};

#endif // MAC_RESOLVER_H
