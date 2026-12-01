import logging

from scapy.all import conf


logger = logging.getLogger(__name__)


def get_interface_ip(interface):

    try:

        if hasattr(interface, "ip"):

            if interface.ip:

                return interface.ip

    except Exception as error:

        logger.debug("Ошибка определения IPv4 интерфейса: %s", error, exc_info=True)


    return "нет IP"


def get_interface_ipv6(interface):
    try:
        ips = getattr(interface, "ips", []) or []
        for value in ips:
            address = str(value)
            if ":" in address and not address.startswith("fe80"):
                return address.split("%", 1)[0]
    except Exception as error:
        logger.debug("Ошибка определения IPv6 интерфейса: %s", error, exc_info=True)

    return None

def get_interface_mac(interface):

    try:

        if hasattr(interface, "mac"):

            if interface.mac:

                return interface.mac

    except Exception as error:

        logger.debug("Ошибка определения MAC интерфейса: %s", error, exc_info=True)


    return "нет MAC"

def get_interface_name(interface):

    try:

        if hasattr(interface, "description"):

            if interface.description:

                return interface.description

    except Exception as error:

        logger.debug("Ошибка определения имени интерфейса: %s", error, exc_info=True)


    try:

        if hasattr(interface, "name"):

            return interface.name

    except Exception as error:

        logger.debug("Ошибка чтения имени интерфейса: %s", error, exc_info=True)


    return "Неизвестный адаптер"

def get_interface_type(interface):

    name = ""


    try:

        name += str(
            interface.description
        ).lower()

    except Exception as error:

        logger.debug("Ошибка чтения имени интерфейса: %s", error, exc_info=True)


    try:

        name += " " + str(
            interface.name
        ).lower()

    except Exception as error:

        logger.debug("Ошибка чтения имени интерфейса: %s", error, exc_info=True)


    if "wi-fi" in name:

        return "Wi-Fi"


    if "wifi" in name:

        return "Wi-Fi"


    if "wireless" in name:

        return "Wi-Fi"


    if "ethernet" in name:

        return "Ethernet"


    if "bluetooth" in name:

        return "Bluetooth"


    if "loopback" in name:

        return "Loopback"


    if "npcap" in name:

        return "Loopback"


    return "Сетевой адаптер"

def get_interfaces():

    interfaces = []


    try:

        for interface in conf.ifaces.values():

            interfaces.append(interface)

    except Exception as error:

        print(
            f"Ошибка получения интерфейсов: {error}"
        )


    return interfaces

def choose_interface():

    interfaces = get_interfaces()


    if not interfaces:

        print(
            "Сетевые интерфейсы не найдены."
        )

        return None


    print("\n")

    print("=" * 75)
    print(
        "                       СЕТЕВЫЕ ИНТЕРФЕЙСЫ"
    )
    print("=" * 75)


    # вывод пакета интерфейсов

    for index, interface in enumerate(interfaces):

        interface_type = get_interface_type(
            interface
        )

        interface_name = get_interface_name(
            interface
        )

        ip_address = get_interface_ip(
            interface
        )

        mac_address = get_interface_mac(
            interface
        )


        print(
            f"[{index}] {interface_type}"
        )

        print(
            f"    {interface_name}"
        )

        print(
            f"    IP:  {ip_address}"
        )

        print(
            f"    MAC: {mac_address}"
        )


        try:

            print(
                f"    NPF: {interface.name}"
            )

        except Exception as error:

            logger.debug("Не удалось получить NPF-имя интерфейса: %s", error, exc_info=True)


        print()


    print("=" * 75)


    # выбор

    while True:

        try:

            choice = int(
                input(
                    "Выбери номер интерфейса: "
                )
            )


            if 0 <= choice < len(interfaces):

                selected = interfaces[choice]


                print("\nВыбран интерфейс:")

                print(
                    get_interface_name(
                        selected
                    )
                )


                return selected


            print(
                "Такого номера нет."
            )


        except ValueError:

            print(
                "Введите число."
            )

