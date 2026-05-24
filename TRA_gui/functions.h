#ifndef FUNCTIONS_H
#define FUNCTIONS_H

#include <string>
#include "pcap_reader.h"
#include <QVector>
#include "packet_parts.h"

/**
 * @brief Запрашивает у пользователя подтверждение в консольном режиме.
 *
 * Функция принимает текст вопроса и ожидает ответ пользователя
 * в формате "да/нет" или "yes/no".
 *
 * @param message Текст сообщения, выводимого перед запросом.
 * @return true, если пользователь подтвердил действие; иначе false.
 */
bool askConfirmation(const std::string& message);

/**
 * @brief Запрашивает путь к PCAP-файлу в консольном режиме.
 *
 * Функция проверяет существование файла и его расширение перед возвратом пути.
 *
 * @return Строка с корректным путем к файлу дампа.
 */
std::string getPcapFilePath();
/**
 * @brief Выводит содержимое разобранных пакетов в отладочный лог.
 *
 * Используется для проверки структуры PacketParts после чтения PCAP-файла
 * и расчета временных задержек.
 *
 * @param packets Список разобранных пакетов.
 */
void printAllPacketParts(const QVector<PacketParts>& packets); 

#endif // FUNCTIONS_H
