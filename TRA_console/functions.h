#ifndef FUNCTIONS_H
#define FUNCTIONS_H

#include <string>
#include "pcap_reader.h"
#include <QVector>
#include "packet_parts.h"

// Объявления функций
bool askConfirmation(const std::string& message);
void simulateSending(const std::string& file, const std::string& ip);
bool isValidIPv4(const std::string& ip);
std::string getNewRecipientIP();
void processPcapFile(const std::string& filePath, const std::string& protocolType);
std::string getPcapFilePath();
ProtoChoice protoChoiceFromString(const std::string& str); //функция преобразования строки в enum
std::string getProtocolChoice();

void printAllPacketParts(const QVector<PacketParts>& packets); //функция для вывода структуры PacketParts на экран

#endif // FUNCTIONS_H
