#ifndef TIMELINE_MANAGER_H
#define TIMELINE_MANAGER_H

#include <QObject>
#include <chrono>
#include "packet_parts.h"
#include "config.h"

/**
 * @brief Класс для расчета временной линии отправки пакетов
 * 
 * Класс определяет задержку перед отправкой каждого пакета на основе
 * временных меток, извлеченных из PCAP-файла. При расчете учитывается
 * коэффициент скорости, заданный пользователем в настройках воспроизведения.
 */
class TimelineManager : public QObject
{
    Q_OBJECT
public:
    /**
     * @brief Создает объект расчета временной линии.
     *
     * @param config Конфигурация воспроизведения, содержащая коэффициент скорости
     * и начальную задержку перед отправкой первого пакета.
     * @param parent Родительский QObject.
     */
    explicit TimelineManager(const Config& config, QObject *parent = nullptr);

    /**
    * @brief Назначает задержки отправки для всех пакетов.
    *
    * Метод заполняет поле PacketParts::delayUsec у каждого пакета
    * - интервал между временными метками соседних пакетов.
    *
    * @param packets Список пакетов, для которых рассчитывается временная линия.
    */
    void assignTimeline(QVector<PacketParts>& packets) const;

    /**
    * @brief Вычисляет задержку между двумя последовательными пакетами.
    *
    * Разница между временными метками пакетов делится на коэффициент скорости
    * воспроизведения. При некорректном порядке временных меток отрицательная
    * задержка заменяется нулем.
    *
    * @param prev Предыдущий пакет.
    * @param curr Текущий пакет.
    * @return Задержка перед отправкой текущего пакета, мкс.
    */
    qint64 calculateDelayUsec(const PacketParts& prev, const PacketParts& curr) const;

    /**
    * @brief Возвращает начальную задержку перед отправкой первого пакета.
    *
    * @return Начальная задержка из конфигурации, мс.
    */
    qint64 startDelayMS() const;

private:
    const Config& config_;   ///< Конфигурация воспроизведения трафика.
    
    /**
     * @brief Преобразует временную метку пакета в микросекунды.
     *
     * @param packet Пакет с временной меткой захвата.
     * @return Абсолютное время захвата пакета, мкс.
     */
    static qint64 packetTimeUsec(const PacketParts& packet);
};

#endif // TIMELINE_MANAGER_H
