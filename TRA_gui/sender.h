#ifndef SENDER_H
#define SENDER_H

#include <QString>
#include <QObject>
#include <QVector>
#include <atomic>
#include <functional>
#include "packet_parts.h"

/**
 * @brief Класс для отправки сетевых пакетов через выбранный интерфейс.
 *
 * Класс отвечает за отправку подготовленных Ethernet-кадров, сохраненных
 * в структурах PacketParts. При пакетной отправке учитываются рассчитанные
 * задержки между пакетами, а также поддерживаются пауза, остановка
 * воспроизведения и передача текущего прогресса в вызывающий код.
 */
class Sender: public QObject
{
    Q_OBJECT
public:
    /**
     * @brief Создает объект отправки пакетов.
     *
     * @param interfaceName Имя сетевого интерфейса, через который будет
     * выполняться отправка трафика.
     */
    explicit Sender(const QString& interfaceName);

    /**
    * @brief Отправляет один пакет через выбранный сетевой интерфейс.
    *
    * Метод объединяет заголовочную и транспортную части PacketParts,
    * формирует Ethernet-кадр и отправляет его с помощью libtins.
    *
    * @param parts Структура с данными отправляемого пакета.
    * @return true, если пакет был успешно отправлен; иначе false.
    */
    bool sendPacket(const PacketParts& parts);
    
    /**
    * @brief Последовательно отправляет список пакетов.
    *
    * Метод отправляет пакеты с учетом поля PacketParts::delayUsec,
    * поддерживает остановку, паузу и уведомление о прогрессе отправки.
    *
    * @param packets Список подготовленных пакетов.
    * @return true, если был отправлен хотя бы один пакет; иначе false.
    */
    bool sendPackets(const QVector<PacketParts>& packets);

    /**
     * @brief Устанавливает состояние паузы воспроизведения.
     *
     * @param paused true — поставить отправку на паузу, false — продолжить.
     */
    void setPaused(bool paused) { isPaused_.store(paused); }
    
    /**
    * @brief Запрашивает остановку отправки пакетов.
    */
    void stop() { isStopped_.store(true); }
    
    /**
     * @brief Сбрасывает флаг остановки перед новым запуском отправки.
     */
    void resetStop() { isStopped_.store(false); }

    /**
     * @brief Задает обработчик прогресса отправки.
     *
     * Callback вызывается после обработки очередного пакета и получает
     * номер текущего пакета и общее количество пакетов.
     *
     * @param callback Функция обратного вызова для обновления прогресса.
     */
    void setProgressCallback(std::function<void(int current, int total)> callback);

private:
    QString interfaceName_; ///< Имя сетевого интерфейса для отправки пакетов.
    std::atomic<bool> isPaused_{false}; ///< Флаг временной приостановки отправки.
    std::atomic<bool> isStopped_{false};     ///< Флаг принудительной остановки отправки.

    std::function<void(int current, int total)> progressCallback_;  ///< Callback обновления прогресса.
};

#endif // SENDER_H
