from scapy.all import IP, IPv6, TCP, UDP
from datetime import datetime
from collections import deque
import time
import state

def get_ip_layer(packet):

    if IP in packet:
        return packet[IP]

    if IPv6 in packet:
        return packet[IPv6]

    return None


def get_connection_key(packet, protocol):

    ip = get_ip_layer(packet)

    if ip is None:
        return None


    if protocol == "TCP":

        src = (
            ip.src,
            packet[TCP].sport
        )

        dst = (
            ip.dst,
            packet[TCP].dport
        )


    elif protocol == "UDP":

        src = (
            ip.src,
            packet[UDP].sport
        )

        dst = (
            ip.dst,
            packet[UDP].dport
        )


    else:

        src = (
            ip.src,
            0
        )

        dst = (
            ip.dst,
            0
        )


    # объединяем A -> B и B -> A

    if src <= dst:

        return (
            src,
            dst,
            protocol
        )

    else:

        return (
            dst,
            src,
            protocol
        )

def get_tcp_flags(packet):

    if TCP not in packet:

        return "-"

    flags = packet[TCP].flags
    result = []

    if flags & 0x02:
        result.append("SYN")

    if flags & 0x10:
        result.append("ACK")

    if flags & 0x01:
        result.append("FIN")

    if flags & 0x04:
        result.append("RST")

    if flags & 0x08:
        result.append("PSH")

    if flags & 0x20:
        result.append("URG")

    if flags & 0x40:
        result.append("ECE")

    if flags & 0x80:
        result.append("CWR")

    if not result:

        return "NONE"

    return ",".join(result)

def get_tcp_connection_state(packet, tcp_data):

    if TCP not in packet:

        return tcp_data["state"]

    tcp = packet[TCP]

    flags = tcp.flags

    syn = bool(flags & 0x02)
    ack = bool(flags & 0x10)
    fin = bool(flags & 0x01)
    rst = bool(flags & 0x04)

    ip = get_ip_layer(packet)

    if ip is None:
        return tcp_data["state"]

    current_endpoint = (
        ip.src,
        tcp.sport
    )

    current_state = tcp_data["state"]

    # первый SYN определяет кто начал соединение

    if (
        tcp_data["initiator"] is None
        and syn
        and not ack
    ):

        tcp_data["initiator"] = current_endpoint

        tcp_data["responder"] = (
            ip.dst,
            tcp.dport
        )

        tcp_data["syn_seen"] = True

        return "SYN_SENT"

    # если прочек начался не с SYN,
    # определяем стороны по первому TCP-пакету

    if tcp_data["initiator"] is None:

        tcp_data["initiator"] = current_endpoint

        tcp_data["responder"] = (
            ip.dst,
            tcp.dport
        )

    from_initiator = (
        current_endpoint == tcp_data["initiator"]
    )

    # RST = сразу закрываем соединение

    if rst:

        return "RESET"

    # SYN + ACK от ответной стороны

    if syn and ack:

        tcp_data["syn_ack_seen"] = True

        if not from_initiator:

            return "SYN_RECEIVED"

    # Passive capture may miss SYN-ACK. If a SYN_SENT flow later carries
    # acknowledged payload, treat the session as established but explicitly
    # mark the handshake as partial/missed rather than fabricating a full
    # handshake observation.
    payload_len = len(bytes(getattr(tcp, "payload", b"")))
    if current_state == "SYN_SENT" and ack and payload_len > 0:
        tcp_data["handshake_complete"] = True
        tcp_data["handshake_status"] = "PARTIAL"
        return "ESTABLISHED"

    # ACK после SYN + SYN-ACK

    if (
        ack
        and tcp_data["syn_seen"]
        and tcp_data["syn_ack_seen"]
        and current_state in (
            "SYN_SENT",
            "SYN_RECEIVED",
            "UNKNOWN"
        )
        and from_initiator
    ):

        current_state = "ESTABLISHED"

    # прочекаем ACK для уже найденного FIN

    ack_number = int(tcp.ack)

    if ack:

        # ACK от ответчика подтверждает FIN инициатора

        if (
            from_initiator is False
            and tcp_data["fin_initiator"]
            and tcp_data["fin_seq_initiator"] is not None
            and ack_number >= tcp_data["fin_seq_initiator"] + 1
        ):

            tcp_data["fin_ack_initiator"] = True

        # ACK от инициатора подтверждает FIN ответчика

        if (
            from_initiator is True
            and tcp_data["fin_responder"]
            and tcp_data["fin_seq_responder"] is not None
            and ack_number >= tcp_data["fin_seq_responder"] + 1
        ):

            tcp_data["fin_ack_responder"] = True

    # прочек FIN

    if fin:

        fin_seq_end = int(tcp.seq) + 1

        if from_initiator:

            tcp_data["fin_initiator"] = True
            tcp_data["fin_seq_initiator"] = int(tcp.seq)

        else:

            tcp_data["fin_responder"] = True
            tcp_data["fin_seq_responder"] = int(tcp.seq)

        # если FIN пришёл с ACK, он может сразу
        # подтвердить FIN другой стороны

        if ack:

            if (
                not from_initiator
                and tcp_data["fin_initiator"]
                and tcp_data["fin_seq_initiator"] is not None
                and ack_number >= tcp_data["fin_seq_initiator"] + 1
            ):

                tcp_data["fin_ack_initiator"] = True

            if (
                from_initiator
                and tcp_data["fin_responder"]
                and tcp_data["fin_seq_responder"] is not None
                and ack_number >= tcp_data["fin_seq_responder"] + 1
            ):

                tcp_data["fin_ack_responder"] = True

        # прочек FIN с обеих сторон

        if (
            tcp_data["fin_initiator"]
            and tcp_data["fin_responder"]
        ):

            # оба FIN подтверждены -> TIME_WAIT
            if (
                tcp_data["fin_ack_initiator"]
                and tcp_data["fin_ack_responder"]
            ):

                return "TIME_WAIT"

            return "CLOSING"

        # прочек FIN от инициатора первым
        if from_initiator:

            # его FIN подтверждён -> ждём FIN ответчика
            if tcp_data["fin_ack_initiator"]:

                return "FIN_WAIT_2"

            return "FIN_WAIT_1"

        # прочек FIN от ответчика первым
        return "CLOSE_WAIT"

    # после FIN обратно в ESTABLISHED не возвращаем

    if (
        tcp_data["fin_initiator"]
        and tcp_data["fin_responder"]
    ):

        if (
            tcp_data["fin_ack_initiator"]
            and tcp_data["fin_ack_responder"]
        ):

            return "TIME_WAIT"

        return "CLOSING"

    # прочек FIN инициатора уже есть

    if tcp_data["fin_initiator"]:

        if tcp_data["fin_ack_initiator"]:

            return "FIN_WAIT_2"

        return "FIN_WAIT_1"

    # прочек FIN ответчика уже есть

    if tcp_data["fin_responder"]:

        # если наша сторона потом отправила FIN,
        # это состояние типа LAST_ACK
        if from_initiator:

            return "LAST_ACK"

        return "CLOSE_WAIT"

    # если прочек начался с середины соединения

    if current_state == "UNKNOWN":

        if ack:

            return "ESTABLISHED"

    return current_state

def analyze_tcp_reliability(packet, tcp_data, direction):

    if TCP not in packet:
        return

    tcp = packet[TCP]
    flags = int(tcp.flags)
    syn = bool(flags & 0x02)
    fin = bool(flags & 0x01)
    rst = bool(flags & 0x04)
    ack = bool(flags & 0x10)

    if direction == "TX":
        side = "initiator"
        opposite = "responder"
    elif direction == "RX":
        side = "responder"
        opposite = "initiator"
    else:
        side = None
        opposite = None

    payload_len = len(bytes(tcp.payload))
    seq = int(tcp.seq)
    now = time.time()

    # прочек TCP данных
    if payload_len > 0 and side is not None:

        tcp_data["data_segments"] += 1

        segment_id = (seq, payload_len)
        seen = tcp_data["seen_segments"][side]

        # Защита от неограниченного роста legacy set/неинициализированных структур.
        if not isinstance(seen, deque):
            seen = deque(seen, maxlen=500)
            tcp_data["seen_segments"][side] = seen

        if segment_id in seen:

            tcp_data["retransmissions"] += 1

            if direction == "TX":
                tcp_data["retransmissions_tx"] += 1
            else:
                tcp_data["retransmissions_rx"] += 1

            # уже ожидающий ACK сегмент помечаем как повторный
            for pending in reversed(tcp_data["rtt_pending"][side]):
                if pending["seq"] == seq and pending["end"] == seq + payload_len:
                    pending["retransmitted"] = True
                    break

        else:

            seen.append(segment_id)

            seq_end = seq + payload_len
            current_next = tcp_data["next_seq"][side]

            if current_next is None or seq_end > current_next:
                tcp_data["next_seq"][side] = seq_end

            # прочек RTT sample: только оригинальная передача
            tcp_data["rtt_pending"][side].append({
                "seq": seq,
                "end": seq_end,
                "time": now,
                "retransmitted": False
            })

            # ограничиваем очередь
            if len(tcp_data["rtt_pending"][side]) > 1000:
                tcp_data["rtt_pending"][side] = tcp_data["rtt_pending"][side][-1000:]

    # ACK подтверждает данные другой стороны
    if ack and side is not None:

        ack_number = int(tcp.ack)

        # прочек RTT: один ACK -> один sample
        pending = tcp_data["rtt_pending"][opposite]
        acknowledged = []
        remaining = []

        for item in pending:
            if item["end"] <= ack_number:
                acknowledged.append(item)
            else:
                remaining.append(item)

        if acknowledged:
            # берём самый свежий подтверждённый оригинальный сегмент
            candidates = [item for item in acknowledged if not item["retransmitted"]]

            if candidates:
                item = max(candidates, key=lambda x: x["end"])
                sample = now - item["time"]

                # прочек RTT > 3 сек считаем выбросом.
                if 0.000001 <= sample <= 3.0:
                    tcp_data["rtt_samples"].append(sample)
                    tcp_data["rtt_sum"] += sample

                    if tcp_data["rtt_min"] is None or sample < tcp_data["rtt_min"]:
                        tcp_data["rtt_min"] = sample

                    if tcp_data["rtt_max"] is None or sample > tcp_data["rtt_max"]:
                        tcp_data["rtt_max"] = sample
                elif sample > 3.0:
                    tcp_data["rtt_outliers"] += 1

        tcp_data["rtt_pending"][opposite] = remaining

    # Duplicate ACK: учитываем только чистый ACK без SYN/FIN/RST/данных
    # и только если advertised receive window не изменился.
    # Window Update с тем же ACK номером не является duplicate ACK.
    if ack and not syn and not fin and not rst and payload_len == 0 and side is not None:

        ack_number = int(tcp.ack)
        window_size = int(tcp.window)
        previous_ack = tcp_data["last_ack"][side]
        previous_window = tcp_data["last_window_size"][side]
        opposite_next = tcp_data["next_seq"][opposite]

        is_duplicate_ack = (
            previous_ack is not None
            and ack_number == previous_ack
            and previous_window is not None
            and window_size == previous_window
            and opposite_next is not None
            and ack_number < opposite_next
        )

        if is_duplicate_ack:
            tcp_data["duplicate_acks"] += 1
            tcp_data["duplicate_ack_streak"][side] += 1

            if direction == "TX":
                tcp_data["duplicate_acks_tx"] += 1
            else:
                tcp_data["duplicate_acks_rx"] += 1

            if tcp_data["duplicate_ack_streak"][side] == 3:
                tcp_data["fast_retransmit_candidates"] += 1
                tcp_data["fast_retransmit_candidate_side"][side] += 1

        elif previous_ack is None or ack_number > previous_ack:
            tcp_data["last_ack"][side] = ack_number
            tcp_data["duplicate_ack_streak"][side] = 0

        elif ack_number == previous_ack:
            # Тот же ACK с изменившимся окном — Window Update, не duplicate ACK.
            tcp_data["duplicate_ack_streak"][side] = 0

        # Всегда запоминаем последнее advertised window для следующего сравнения.
        tcp_data["last_window_size"][side] = window_size

def get_tcp_close_reason(data):
    reason = data.get("close_reason")

    if reason == "RST":
        return "RST"

    if reason == "FIN":
        return "FIN"

    return "ACTIVE"

def get_handshake_status(data):
    # статус наблюдения TCP handshake
    if data.get("handshake_complete", False):
        return "YES"

    # если SYN вообще не видели, соединение могло быть установлено до старта
    if not data.get("syn_seen", False):
        return "MISSED"

    # SYN был, но полный handshake не наблюдался
    return "PARTIAL"

