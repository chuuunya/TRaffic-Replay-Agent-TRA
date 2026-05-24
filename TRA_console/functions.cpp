#include "functions.h"
#include <iostream>
#include <regex>
#include <filesystem>
#include <algorithm>
#include <thread>
#include <chrono>
#include <QDebug>

// Реализация функций

// Функция для запроса подтверждения (да/нет)
bool askConfirmation(const std::string& message) {
    std::string answer;
    while (true) {
        std::cout << message << " (да/нет): " << std::flush;
        std::getline(std::cin, answer);

        // Приводим ответ к нижнему регистру для удобства сравнения
        std::transform(answer.begin(), answer.end(), answer.begin(), ::tolower);

        if (answer == "да" || answer == "д" || answer == "yes" || answer == "y") {
            return true;
        } else if (answer == "нет" || answer == "н" || answer == "no" || answer == "n") {
            return false;
        } else {
            std::cout << "Пожалуйста, введите 'да' или 'нет'." << std::endl;
        }
    }
}
//функция имитации отправки сообщений
void simulateSending(const std::string& file, const std::string& ip) {
    std::cout << "\nНачинается отправка сообщений из файла '" << file << "' на IP-адрес " << ip << "..." << std::endl;

    // Имитация задержки отправки
    std::this_thread::sleep_for(std::chrono::milliseconds(500));

    std::cout << "Отправка сообщений..." << std::endl;

    // Дополнительная задержка для имитации процесса
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));

    std::cout << "Отправка завершена.\n" << std::endl;
}

// Проверка корректности IPv4-адреса с помощью регулярного выражения
bool isValidIPv4(const std::string& ip) {
    std::regex ipv4_pattern(R"(^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$)");
    return std::regex_match(ip, ipv4_pattern);
}
/*//ф-я для выбора нового IP-адреса получателя
std::string getNewRecipientIP() {
    std::string newIP;
    while (true) {
        std::cout << "Введите новый IP-адрес получателя: " << std::flush;
        std::getline(std::cin, newIP);

        if (isValidIPv4(newIP)) {
            std::cout << "Новый IP-адрес принят: " << newIP << std::endl;
            break;
        } else {
            std::cout << "Некорректный формат IP-адреса. Попробуйте снова." << std::endl;
        }
    }
    return newIP;
}*/
/*//функция обработки файла (имитации)
void processPcapFile(const std::string& filePath, const std::string& protocolType) {
    std::cout << "Обработка файла: " << filePath << " с фильтром по протоколу: " << protocolType << std::endl;
    // Здесь должна быть логика ядра, которая вызывает
    // protocol_detector для определения протокола пакета
    // и затем tcp_handler или udp_handler в зависимости от выбранного фильтра
}*/
//функция проверки вводимого пути к файлу
std::string getPcapFilePath() {
    std::string filePath;
    while (true) {
        std::cout << "Введите путь до pcap файла (с расширением .pcap): " << std::flush;
        std::getline(std::cin, filePath);

        if (!std::filesystem::exists(filePath)) {
            std::cout << "Файл не найден. Попробуйте снова." << std::endl;
            continue;
        }

        if (std::filesystem::path(filePath).extension() != ".pcap") {
            std::cout << "Ошибка: файл должен иметь расширение .pcap. Попробуйте снова." << std::endl;
            continue;
        }

        std::cout << "Файл принят: " << filePath << std::endl;
        break;
    }
    return filePath;
}


/*// Функция для выбора протокола анализа
std::string getProtocolChoice() {
    std::string choice;
    while (true) {
        std::cout << "По какому протоколу провести анализ? (TCP/UDP/BOTH): " << std::flush;
        std::getline(std::cin, choice);

        // Приведение к верхнему регистру для упрощения сравнения
        for (char &c : choice) {
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        }

        if (choice == "TCP" || choice == "UDP" || choice == "BOTH" ) {
            return choice;
        } else {
            std::cout << "Неверный выбор. Пожалуйста, введите 'TCP', 'UDP' или 'BOTH'. " << std::endl;
        }
    }
}

ProtoChoice protoChoiceFromString(const std::string& str)
{
    if (str == "TCP")
        return ProtoChoice::TCP;
    if (str == "UDP")
        return ProtoChoice::UDP;
    if (str == "BOTH")
        return ProtoChoice::BОТН;

    // На случай невалидного значения (можно заменить на любое дефолтное)
    return ProtoChoice::BОТН;
} */

//функция для вывода структуры PacketParts на экран
void printAllPacketParts(const QVector<PacketParts>& packets) {
    for (int i = 0; i < packets.size(); ++i) {
        qDebug() << "==== PacketParts #" << (i+1) << "====";
        qDebug() << "Timestamp: " << packets[i].ts_sec << "." << packets[i].ts_usec;
        qDebug() << "Included length: " << packets[i].incl_len;
        qDebug() << "Original length: " << packets[i].orig_len;
        qDebug() << "Header bytes count: " << packets[i].header.size();
        qDebug() << "Header data (hex, first 34):" << packets[i].header.left(34).toHex();
        qDebug() << "Transport layer bytes count: " << packets[i].transportLayer.size();
        qDebug() << "Transport data (hex, first 32):" << packets[i].transportLayer.left(32).toHex();
        qDebug() << "Delay (usec): " << packets[i].delayUsec;
    }
    qDebug() << "Всего PacketParts:" << packets.size();
}



