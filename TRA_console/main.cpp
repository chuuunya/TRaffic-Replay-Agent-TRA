#include <iostream>
#include "functions.h"
#include <QString>
#include "pcap_reader.h"
#include "config_manager.h"
#include "packet_modifier.h"
#include "timeline_manager.h"
#include "mac_resolver.h"
#include "sender.h"

int main() {
    std::cout << "Программа запущена" << std::endl;

    /*std::string protocolToAnalyze = getProtocolChoice();  // Выбор протокола обработки
    ProtoChoice choice = protoChoiceFromString(protocolToAnalyze);  //функция преобразования строки в enum */

     // Выбор pcap-файла (ввод пути к файлу)
    std::string pcapFileStd = getPcapFilePath();
    QString pcapFile = QString::fromStdString(pcapFileStd); // Конвертация в QString

    // Создаём объект ридера
    pcap_reader reader;

    // Считываем пакеты из pcap-файла
    QVector<PacketParts> packets = reader.readPcapFile(pcapFile, choice);

    std::cout << "Прочитано пакетов: " << packets.size() << std::endl;

    if (askConfirmation("Вывести содержимое структуры?")) {
        printAllPacketParts(packets);
    }


    //processPcapFile(pcapFileStd, protocolToAnalyze);   //обработка файла по выбранному протоколу(имитация)
    //std::string newRecipientIP = getNewRecipientIP();   //выбор нового айпи адреса

    //Менеджер конфигурации: запрос параметров воспроизведение у пользователя и их запись в структуру config
    config_manager cfg_mgr;
    auto config = cfg_mgr.getConfig();

    //Отправка ARP-запросов для введенных пользователем IP-адресов (полученные MAC-адреса сохраняются в структуру config)
    if(!MacResolver::resolveMacsForConfig(config)) {
        qWarning()<<"Failed to resolve MAC adresses. Packet modification aborted.";
        return 1;
    }

    //эхо-печать мак-адресов
    QString myMac = MacResolver::getInterfaceMac(config.interface);
    QString dstMac = MacResolver::resolveDestMac(config.interface, config.dest_ip);

    std::cout<<"MAC интерфейса: "<<myMac.toStdString()<<std::endl;
    std::cout<<"MAC назначения: "<<dstMac.toStdString()<<std::endl;

    //Метод модификации пакетов: в пакетах из структуры PacketParts меняет заголовки сетевого и канального уровня в соответсвии с введеными пользователем IP-адреса назначения и сетевого интерфейса
    PacketModifier modifier(config);
    for (auto& parts : packets) {
        modifier.modifyPacket((parts));
    }

    std::cout<<"Все пакеты модифицированы\n";

    //метод управления временем: вычисляет промежутки между пакетами , применяет к ним коэффициент скорости, введенный пользователем, вычисленные промежутки записывает в поле delayUsec в PacketParts
    TimelineManager timeline(config);
    timeline.assignTimeline(packets);

    //эхо-печать структуры для проверки вычисления интервалов или модификации пакетов
    if (askConfirmation("Вывести содержимое структуры?")) {
        printAllPacketParts(packets);
    }

    // Итоговый вывод и подтверждение
    std::cout << "\nВы выбрали:\n";
    std::cout << "Файл для обработки: " << pcapFileStd << std::endl;
    //std::cout << "Протокол для анализа: " << protocolToAnalyze << std::endl;
    //std::cout << "Новый IP-адрес получателя: " << newRecipientIP << std::endl;

    //метод Sender: отправляет модифицированные пакеты в соответсвии с временными промежутками
    //Тест sender
    if(packets.isEmpty()){
        std::cout<<"Нет пакетов для отправки\n";
        return 1;
    }

    //создаем обьект  sender , передаем интерфейс из cоnfig
    sender packetSender(config.interface);
    /*std::cout <<"Отправляем первый пакет для проверки через интерфейс" <<config.interface.toStdString()<<std::endl;

    bool sent = packetSender.sendPacket(packets[0]);

    if(!sent) {
        std::cout<<"Ошибка пакет не отправлен\n";
        return 1;
    }
    std::cout<<"Первый пакет отправлен\n";*/

    if(askConfirmation("Начать отправку пакетов?")){
        bool success = packetSender.sendPackets(packets);
        if(success) {
            std::cout<<"Все пакеты успешно отправлены.\n";
        } else {
            std::cout<<"Некоторые пакеты не были отправлены.\n";
        }
    }
    /*if (askConfirmation("Подтвердить и начать отправку сообщений?")) {
        simulateSending(pcapFileStd, newRecipientIP);
    } else {
        std::cout << "Отправка отменена пользователем." << std::endl;
    }
    std::cout << "Нажмите Enter для выхода..." << std::endl;
    std::cin.get();*/

    return 0;
}
