from collections import deque
from ipaddress import ip_address
from threading import Event, Lock, Thread

from app.network.packet_parser import PacketParser
from scapy.all import conf, sniff
from scapy.data import ETH_P_ALL


def capture_interfaces():
    return {iface.network_name: iface for iface in conf.ifaces.values()
            if iface.network_name and not iface.dummy}


class HeaderCapture:
    """One passive interface reader. Only parsed IP headers enter the bounded buffer."""

    # A three-second window must retain enough headers to assess the 1,000 pps flood rule.
    def __init__(self, interface, local_ports, capacity=8192):
        self.interface = interface
        self.local_ports = local_ports
        self.capacity = capacity
        self._headers = deque()
        self._lock = Lock()
        self._stop = Event()
        self.ready = Event()
        self.failed = Event()
        self.dropped = 0
        self.thread = Thread(target=self._capture, name='ids-header-capture', daemon=True)

    def _on_packet(self, packet):
        try:
            header = PacketParser.parse_header(packet)
            if not header:
                return
            if (header['src_port'] in self.local_ports or header['dst_port'] in self.local_ports):
                if ip_address(header['src_ip']).is_loopback and ip_address(header['dst_ip']).is_loopback:
                    return
        except (ValueError, TypeError, AttributeError, IndexError):
            return
        with self._lock:
            if self._stop.is_set():
                return
            if len(self._headers) < self.capacity:
                self._headers.append(header)
            else:
                self.dropped += 1

    def _capture(self):
        try:
            listen_socket = self.interface.l2listen()
            with listen_socket(iface=self.interface, type=ETH_P_ALL, promisc=False) as sock:
                self.ready.set()
                while not self._stop.is_set():
                    sniff(opened_socket=sock, store=False, prn=self._on_packet, timeout=0.5)
                    if sock.closed:
                        self.failed.set()
                        return
        except Exception:
            self.failed.set()

    def start(self):
        self.thread.start()

    def drain(self):
        with self._lock:
            headers = list(self._headers)
            self._headers.clear()
            return headers, self.dropped

    def stop(self):
        with self._lock:
            self._stop.set()
        if self.thread.is_alive():
            self.thread.join(timeout=2)
