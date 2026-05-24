#include "config_manager.h"

#include <iostream>
#include <QDebug>
#include <QHostAddress>
#include <QNetworkInterface>
#include <iomanip>;

Config config_manager::getConfig() {
    Config cfg; //структура с настройками пересылки пакетов

    std::cout<<"Натсройка параметров восроизведения\n";
    //ПЕРЕНАЗНАЧЕНИЕ АДРЕСОВ
    do{
        std::cout<<"Новый IP-адрес отправителя:"; //отправитель
        std::string input;
        std::getline(std::cin, input);
        QString ip_str = QString::fromStdString(input).trimmed(); // убираем пробелы
        //QHostAddress - класс в qt, кот представляет ip-адрес
        if(QHostAddress(ip_str).isNull()){
            std::cout<<"Неверный формат IP!\n";
            continue;
        }
        cfg.source_ip = ip_str;
        break;
    } while (true);

    do{
        std::cout<<"Новый IP-адрес получателя:"; //получатель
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


    //ВЫБОР ИНТЕРФЕЙСА
    QList<QString> valid_interfaces; //список доступных интерфейсов

    //получение всех интерфейсоы системы
    for ( const QNetworkInterface& iface : QNetworkInterface::allInterfaces()) {
        if(iface.flags().testFlag(QNetworkInterface::IsUp)) {
            valid_interfaces<<iface.name();
        }
    }

    //показываем пользователю доступные интерфейсы
    std::cout<<"Доступные интерфейсы: ";
    for (int i=0; i< valid_interfaces.size(); ++i) {
        std::cout<<valid_interfaces[i].toStdString();
        if (i < valid_interfaces.size()-1) std::cout << ", ";
    }
    std::cout<<"\n";

    do {
        std::cout<<"Интерфейс отправки :"; //интерфейс
        std::string input;
        std::getline(std::cin, input);
        QString chosen_iface = QString::fromStdString(input).trimmed();

        if(!valid_interfaces.contains(chosen_iface)) {
            std::cout<<"Интрефейс не существует! Доступные интерфейсы: ";
            std::cout<<valid_interfaces.join(" ").toStdString()<<"\n";
            continue;
        }
        cfg.interface = chosen_iface;
        break;
    }while (true);


    //коэффициент воспроизведения
    do {
        std::cout<<"Скорость воспроизведения (от 0.1 до 100.0):"; //коэффициент воспроизведения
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

    std::cout<<"Задержка перед стартом (сек, 0=сразу):"; //задержка перед стартом
    std::string input;
    std::getline(std::cin, input);
    cfg.start_delay_ms = QString::fromStdString(input).toLongLong() * 1000;

    //подтверждение настроек
    std::cout<<"Конфигурация \n";
    std::cout<<"Sourse IP:"<< qPrintable(cfg.source_ip)<<"\n";
    std::cout<<"Dest IP:"<< qPrintable(cfg.dest_ip)<<"\n";
    std::cout<<"Interface:"<< qPrintable(cfg.interface)<<"\n";
    std::cout<<"Speed:"<<std::fixed<< std::setprecision(1) <<cfg.speed_multiplier<<"x\n";
    std::cout<<"Start delay:"<<( cfg.start_delay_ms/ 1000.0 )<<"сек\n\n";

    return cfg;
}
