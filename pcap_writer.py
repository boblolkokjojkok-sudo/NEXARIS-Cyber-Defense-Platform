# сохранение реальных пакетов в PCAP

from datetime import datetime
from pathlib import Path
import threading

from scapy.utils import PcapWriter

import state


_lock = threading.Lock()
_writer = None


def _new_path():
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return Path.cwd() / f"capture_{timestamp}.pcap"


def start():
    global _writer

    with _lock:
        if _writer is not None:
            return state.pcap_path

        path = _new_path()
        _writer = PcapWriter(
            str(path),
            append=True,
            sync=True
        )

        with state.pcap_lock:
            state.pcap_save_enabled = True
            state.pcap_path = str(path)

        print(f"\nPCAP сохранение: ON")
        print(f"Файл: {path}")
        return str(path)


def stop():
    global _writer

    with _lock:
        if _writer is not None:
            try:
                _writer.close()
            except Exception:
                pass
            _writer = None

        with state.pcap_lock:
            state.pcap_save_enabled = False


def toggle():
    with state.pcap_lock:
        enabled = state.pcap_save_enabled

    if enabled:
        stop()
        print("\nPCAP сохранение: OFF")
        return False

    start()
    return True


def write(packet):
    with _lock:
        if _writer is None:
            return

        try:
            _writer.write(packet)
        except Exception as error:
            print(f"\nОшибка записи PCAP: {error}")


def is_enabled():
    with state.pcap_lock:
        return state.pcap_save_enabled


def get_path():
    with state.pcap_lock:
        return state.pcap_path
