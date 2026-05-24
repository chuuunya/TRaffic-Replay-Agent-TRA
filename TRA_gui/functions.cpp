#include "functions.h"
#include <iostream>
#include <regex>
#include <filesystem>
#include <algorithm>
#include <thread>
#include <chrono>
#include <QDebug>


bool askConfirmation(const std::string& message) {
    std::string answer;
    while (true) {
        std::cout << message << " (да/нет): " << std::flush;
        std::getline(std::cin, answer);

        // Ответ приводится к нижнему регистру для унификации сравнения.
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

/*void simulateSending(const std::string& file, const std::string& ip) {
    std::cout << "\nНачинается отправка сообщений из файла '" << file << "' на IP-адрес " << ip << "..." << std::endl;

    // Имитируется небольшая задержка перед началом отправки.
    std::this_thread::sleep_for(std::chrono::milliseconds(500));

    std::cout << "Отправка сообщений..." << std::endl;

    // Имитируется продолжительность процесса отправки.
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));

    std::cout << "Отправка завершена.\n" << std::endl;
}*/

/*// Проверка корректности IPv4-адреса с помощью регулярного выражения
bool isValidIPv4(const std::string& ip) {
    std::regex ipv4_pattern(R"(^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$)");
    return std::regex_match(ip, ipv4_pattern);
}*/

//функция проверки вводимого пути к файлу
std::string getPcapFilePath() {
    std::string filePath;
    while (true) {
        std::cout << "Введите путь до pcap файла (с расширением .pcap): " << std::flush;
        std::getline(std::cin, filePath);

        // Проверяется существование указанного файла.
        if (!std::filesystem::exists(filePath)) {
            std::cout << "Файл не найден. Попробуйте снова." << std::endl;
            continue;
        }

        // принимаются только файлы с расширением .pcap.
        if (std::filesystem::path(filePath).extension() != ".pcap") {
            std::cout << "Ошибка: файл должен иметь расширение .pcap. Попробуйте снова." << std::endl;
            continue;
        }

        std::cout << "Файл принят: " << filePath << std::endl;
        break;
    }
    return filePath;
}


void printAllPacketParts(const QVector<PacketParts>& packets) {
    // В отладочный лог выводится содержимое каждой структуры PacketParts.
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



