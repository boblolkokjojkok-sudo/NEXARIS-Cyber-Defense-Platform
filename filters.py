from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP
from scapy.layers.inet6 import _ICMPv6 as ICMPv6
import state


def _ip_layer(packet):
    if IP in packet:
        return packet[IP]
    if IPv6 in packet:
        return packet[IPv6]
    return None


def packet_matches_filter(packet):
    with state.filter_lock:
        current_protocol = state.filter_protocol
        current_ip = state.filter_ip
        current_port = state.filter_port
        current_mode = state.filter_mode

    ip = _ip_layer(packet)

    if current_protocol == "ARP":
        if ARP not in packet:
            return False
    elif current_protocol == "IPv6":
        if IPv6 not in packet:
            return False
    elif current_protocol == "TCP":
        if TCP not in packet:
            return False
    elif current_protocol == "UDP":
        if UDP not in packet:
            return False
    elif current_protocol == "ICMP":
        if ICMP not in packet and ICMPv6 not in packet:
            return False
    elif current_protocol != "ALL":
        return False

    if current_ip is not None:
        if ip is None:
            return False
        if ip.src != current_ip and ip.dst != current_ip:
            return False

    if current_port is not None:
        if TCP in packet:
            if (
                int(packet[TCP].sport) != current_port
                and int(packet[TCP].dport) != current_port
            ):
                return False
        elif UDP in packet:
            if (
                int(packet[UDP].sport) != current_port
                and int(packet[UDP].dport) != current_port
            ):
                return False
        else:
            return False

    if current_mode is not None:
        if current_mode == "SYN":
            if TCP not in packet or not (int(packet[TCP].flags) & 0x02):
                return False

        elif current_mode == "RST":
            if TCP not in packet or not (int(packet[TCP].flags) & 0x04):
                return False

        elif current_mode in ("SECURITY_EVENTS", "SUSPICIOUS"):
            if ip is None:
                return False

            with state.security_lock:
                related = False
                for event in reversed(state.security_events):
                    if (
                        event.source_ip in (ip.src, ip.dst)
                        or event.destination_ip in (ip.src, ip.dst)
                    ):
                        related = True
                        break

            if not related:
                return False

    return True


def show_filter():
    with state.filter_lock:
        current_protocol = state.filter_protocol
        current_ip = state.filter_ip
        current_port = state.filter_port
        current_mode = state.filter_mode

    print("\nТекущий фильтр:")
    print(f"  Протокол: {current_protocol}")
    print(f"  IP:       {current_ip if current_ip is not None else 'ALL'}")
    print(f"  Порт:     {current_port if current_port is not None else 'ALL'}")
    print(f"  Security: {current_mode if current_mode is not None else 'ALL'}")


def _set_filter(protocol="ALL", ip=None, port=None, mode=None):
    with state.filter_lock:
        state.filter_protocol = protocol
        state.filter_ip = ip
        state.filter_port = port
        state.filter_mode = mode


def choose_filter():
    print("\n")
    print("=" * 60)
    print("                    ФИЛЬТР")
    print("=" * 60)
    print("[1] Весь трафик")
    print("[2] Только TCP")
    print("[3] Только UDP")
    print("[4] Только ICMP / ICMPv6")
    print("[5] По IP")
    print("[6] По порту")
    print("[7] Только подозрительный трафик")
    print("[8] Только security events")
    print("[9] Только SYN")
    print("[10] Только RST")
    print("[11] Только ARP")
    print("[12] Только IPv6")
    print("=" * 60)

    while True:
        choice = input("Выбери фильтр: ").strip()

        if choice == "1":
            _set_filter()
            print("\nФильтр изменён: ВЕСЬ ТРАФИК")
            return

        if choice == "2":
            _set_filter(protocol="TCP")
            print("\nФильтр изменён: TCP")
            return

        if choice == "3":
            _set_filter(protocol="UDP")
            print("\nФильтр изменён: UDP")
            return

        if choice == "4":
            _set_filter(protocol="ICMP")
            print("\nФильтр изменён: ICMP / ICMPv6")
            return

        if choice == "5":
            ip = input("Введите IP: ").strip()
            if not ip:
                print("IP не может быть пустым.")
                continue
            _set_filter(ip=ip)
            print(f"\nФильтр изменён: IP {ip}")
            return

        if choice == "6":
            try:
                port = int(input("Введите порт: ").strip())
                if not 1 <= port <= 65535:
                    print("Порт должен быть от 1 до 65535.")
                    continue
            except ValueError:
                print("Порт должен быть числом.")
                continue

            _set_filter(port=port)
            print(f"\nФильтр изменён: PORT {port}")
            return

        if choice in ("7", "8", "9", "10"):
            modes = {
                "7": "SUSPICIOUS",
                "8": "SECURITY_EVENTS",
                "9": "SYN",
                "10": "RST",
            }
            _set_filter(mode=modes[choice])
            print(f"\nФильтр изменён: {modes[choice]}")
            return

        if choice == "11":
            _set_filter(protocol="ARP")
            print("\nФильтр изменён: ARP")
            return

        if choice == "12":
            _set_filter(protocol="IPv6")
            print("\nФильтр изменён: IPv6")
            return

        print("Выбери число от 1 до 12.")


def build_bpf_filter():
    """Build a conservative Npcap/Scapy BPF from the basic display filter.

    Security/event modes intentionally return None because their meaning depends
    on analyzer state and cannot be expressed safely as a static BPF expression.
    """
    with state.filter_lock:
        protocol, ip, port, mode = state.filter_protocol, state.filter_ip, state.filter_port, state.filter_mode
    parts = []
    proto_map = {"TCP": "tcp", "UDP": "udp", "ICMP": "icmp", "IPv6": "ip6", "ARP": "arp"}
    if protocol in proto_map:
        parts.append(proto_map[protocol])
    elif protocol not in (None, "ALL"):
        return None
    if ip:
        parts.append(f"host {ip}")
    if port is not None and protocol in ("TCP", "UDP", "ALL"):
        parts.append(f"port {int(port)}")
    if mode == "SYN":
        parts.append("tcp[tcpflags] & tcp-syn != 0")
    elif mode == "RST":
        parts.append("tcp[tcpflags] & tcp-rst != 0")
    elif mode in ("SECURITY_EVENTS", "SUSPICIOUS"):
        return None
    return " and ".join(parts) if parts else None
