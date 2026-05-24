#include "config_manager.h"

#include <iostream>
#include <QDebug>
#include <QHostAddress>
#include <QNetworkInterface>
#include <iomanip>;

Config config_manager::getConfig() {
    // Создается структура для хранения параметров воспроизведения.
    Config cfg; 

    std::cout<<"Настройка параметров восроизведения\n";
    
    // Создается структура для хранения параметров воспроизведения.
    do{
        std::cout<<"Новый IP-адрес отправителя:"; //отправитель
        std::string input;
        std::getline(std::cin, input);
        
        QString ip_str = QString::fromStdString(input).trimmed(); 
        
        // QHostAddress используется для проверки корректности введенного IP-адреса.
        if(QHostAddress(ip_str).isNull()){
            std::cout<<"Неверный формат IP!\n";
            continue;
        }

        cfg.source_ip = ip_str;
        break;
    } while (true);

    // Запрашивается новый IPv4-адрес назначения для переназначения пакетов
    do{
        std::cout<<"Новый IP-адрес получателя:"; 
        std::string input;
        std::getline(std::cin, input);
        QString ip_dst = QString::fromStdString(input).trimmed();
        if(QHostAddress(ip_dst).isNull()){
            std::cout<<"Неверный формат IP!\n";
            continue;
        }
        cfg.dest_ip =ip_dst;
        break;
    } while (true);

    // Формируется список активных сетевых интерфейсов системы.
    QList<QString> valid_interfaces; 

    for ( const QNetworkInterface& iface : QNetworkInterface::allInterfaces()) {
        if(iface.flags().testFlag(QNetworkInterface::IsUp)) {
            valid_interfaces<<iface.name();
        }
    }

    // Пользователю выводятся интерфейсы, доступные для выбора.
    std::cout<<"Доступные интерфейсы: ";
    for (int i=0; i< valid_interfaces.size(); ++i) {
        std::cout<<valid_interfaces[i].toStdString();
        if (i < valid_interfaces.size()-1) std::cout << ", ";
    }
    std::cout<<"\n";

    // Запрашивается интерфейс, через который будет выполняться отправка пакетов.
    do {
        std::cout<<"Интерфейс отправки :";
        std::string input;
        std::getline(std::cin, input);
        QString chosen_iface = QString::fromStdString(input).trimmed();

        if(!valid_interfaces.contains(chosen_iface)) {
            std::cout<<"Интерфейс не существует! Доступные интерфейсы: ";
            std::cout<<valid_interfaces.join(" ").toStdString()<<"\n";
            continue;
        }
        cfg.interface = chosen_iface;
        break;
    }while (true);


    // Запрашивается коэффициент скорости воспроизведения трафика.
    do {
        std::cout<<"Скорость воспроизведения (от 0.1 до 100.0):"; 
        std::string input;
        std::getline(std::cin, input);
        QString speed_str = QString::fromStdString(input).trimmed();
        bool ok;
        double speed_val = speed_str.toDouble(&ok);
        if (!ok) {
            std::cout<<"Не число! Варианты ввода: 0.5, 1.0, 2.0, 10.0\n";
            continue;
        }
        if (speed_val <0.1 || speed_val >100.0) {
            std::cout<<"Диапазон от 0.1 до 100.0! Сейчас: " << speed_val<< "\n";
            continue;
        }
        cfg.speed_multiplier = speed_val;
        break;
    } while(true);

    // Запрашивается задержка перед отправкой первого пакета.
    std::cout<<"Задержка перед стартом (сек, 0=сразу):"; 
    std::string input;
    std::getline(std::cin, input);
    cfg.start_delay_ms = QString::fromStdString(input).toLongLong() * 1000;

    // Итоговая конфигурация выводится пользователю для проверки.
    std::cout<<"Конфигурация \n";
    std::cout<<"Sourсe IP:"<< qPrintable(cfg.source_ip)<<"\n";
    std::cout<<"Dest IP:"<< qPrintable(cfg.dest_ip)<<"\n";
    std::cout<<"Interface:"<< qPrintable(cfg.interface)<<"\n";
    std::cout<<"Speed:"<<std::fixed<< std::setprecision(1) <<cfg.speed_multiplier<<"x\n";
    std::cout<<"Start delay:"<<( cfg.start_delay_ms/ 1000.0 )<<"сек\n\n";

    return cfg;
}
