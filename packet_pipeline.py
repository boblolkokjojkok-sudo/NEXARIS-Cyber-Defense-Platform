"""Fast/slow packet processing pipeline for the capture callback."""
from collections import deque
import threading
import queue
import state
from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP
from scapy.layers.inet6 import _ICMPv6 as ICMPv6

class PacketPipeline:
    def __init__(self, maxsize=20000, workers=2):
        self.queue = queue.Queue(maxsize=max(100, int(maxsize)))
        self.workers = max(1, int(workers))
        self._threads = []
        self._stop = threading.Event()
        self._started = False

    def start(self):
        if self._started: return
        self._stop.clear()
        self._threads = [threading.Thread(target=self._worker, name=f"packet-slow-{i}", daemon=True) for i in range(self.workers)]
        for t in self._threads: t.start()
        self._started = True

    def submit(self, packet):
        _fast_account(packet)
        try:
            self.queue.put_nowait(packet)
            state.pipeline_queue_depth = self.queue.qsize()
            # Scapy AsyncSniffer prints non-None callback return values.
            # Capture callbacks must therefore return None to avoid one-line
            # "True" output for every captured packet.
            return None
        except queue.Full:
            state.pipeline_dropped_packets += 1
            state.analysis_errors["pipeline_queue_full"] += 1
            return None

    def _worker(self):
        from packet_analyzer import analyze_packet
        while not self._stop.is_set() or not self.queue.empty():
            try:
                packet = self.queue.get(timeout=0.1)
            except queue.Empty:
                continue
            try:
                analyze_packet(packet, from_pipeline=True)
                state.pipeline_processed_packets += 1
            except Exception as error:
                state.analysis_errors["slow_path"] += 1
                state.analysis_last_errors["slow_path"] = str(error)
            finally:
                self.queue.task_done()
                state.pipeline_queue_depth = self.queue.qsize()

    def stop(self, drain=True, timeout=5.0):
        if not self._started: return
        if drain:
            deadline = __import__("time").time() + max(0.1, timeout)
            while not self.queue.empty() and __import__("time").time() < deadline:
                __import__("time").sleep(0.05)
        self._stop.set()
        for t in self._threads:
            t.join(timeout=max(0.1, timeout))
        self._threads.clear()
        self._started = False
        state.pipeline_queue_depth = self.queue.qsize()

    def snapshot(self):
        return {"enabled": self._started, "queue_depth": self.queue.qsize(), "queue_maxsize": self.queue.maxsize, "workers": self.workers, "dropped_packets": state.pipeline_dropped_packets, "processed_packets": state.pipeline_processed_packets}


def _fast_account(packet):
    size = len(packet)
    direction = "OTHER"
    ip = packet[IP] if IP in packet else packet[IPv6] if IPv6 in packet else None
    if ip is not None:
        if ((state.local_interface_ip and ip.src == state.local_interface_ip) or (state.local_interface_ipv6 and ip.src == state.local_interface_ipv6)):
            direction = "TX"
        elif state.local_interface_ip and ip.dst == state.local_interface_ip or state.local_interface_ipv6 and ip.dst == state.local_interface_ipv6:
            direction = "RX"
    if ARP in packet:
        protocol = "ARP"
    elif TCP in packet:
        protocol = "TCP"
    elif UDP in packet:
        protocol = "UDP"
    elif ICMP in packet:
        protocol = "ICMP"
    elif ICMPv6 in packet:
        protocol = "ICMPv6"
    elif ip is not None:
        protocol = "OTHER"
    else:
        protocol = "OTHER"
    with state.stats_lock:
        state.packet_count += 1
        state.total_bytes += size
        state.protocols[protocol] += 1
        if ip is not None:
            state.sources[ip.src] += 1
            state.destinations[ip.dst] += 1
            if direction == "TX": state.tx_packets += 1; state.tx_bytes += size
            elif direction == "RX": state.rx_packets += 1; state.rx_bytes += size
