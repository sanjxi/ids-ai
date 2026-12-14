import math
import struct
from pathlib import Path

from scapy.all import IP, IPv6, RawPcapReader, TCP, UDP, conf
from scapy.layers.inet6 import IPv6ExtHdrFragment, _IPv6ExtHdr

from app.config import settings


class PacketParser:
    """Read capture records one at a time, retaining only outer IP header metadata."""

    MAX_PACKETS = 100_000
    MAGIC = {
        bytes.fromhex(value) for value in
        ("a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1", "0a0d0d0a")
    }

    @classmethod
    def validate_file(cls, file_path, max_size_bytes=None):
        path = Path(file_path)
        if not path.is_file():
            return False, "File does not exist."
        if path.suffix.lower() not in settings.ALLOWED_EXTENSIONS:
            return False, "Only .pcap and .pcapng files are supported."
        limit = settings.MAX_UPLOAD_SIZE if max_size_bytes is None else max_size_bytes
        size = path.stat().st_size
        if not size:
            return False, "Capture file is empty."
        if size > limit:
            return False, f"Capture exceeds the {limit:,}-byte upload limit."
        with path.open("rb") as stream:
            if stream.read(4) not in cls.MAGIC:
                return False, "File does not contain a PCAP or PCAPNG header."
        return True, "Valid file."

    @classmethod
    def _record_count(cls, path):
        """Check declared record boundaries. Scapy otherwise accepts truncated final records."""
        size = Path(path).stat().st_size
        count = 0
        with open(path, "rb") as stream:
            magic = stream.read(4)
            pcapng = magic == bytes.fromhex("0a0d0d0a")
            if pcapng:
                stream.seek(0)
            else:
                endian = ">" if magic[0] == 0xA1 else "<"
                if size < 24:
                    raise ValueError("Truncated PCAP header.")
                stream.seek(24)
            while stream.tell() < size:
                start = stream.tell()
                if pcapng:
                    header = stream.read(8)
                    if len(header) != 8:
                        raise ValueError("Truncated PCAPNG block header.")
                    if header[:4] == magic:
                        order = stream.read(4)
                        if order not in (bytes.fromhex("1a2b3c4d"), bytes.fromhex("4d3c2b1a")):
                            raise ValueError("Invalid PCAPNG section byte order.")
                        endian = ">" if order[0] == 0x1A else "<"
                    block_type, length = struct.unpack(endian + "II", header)
                    if length < 12 or length % 4 or start + length > size:
                        raise ValueError("Invalid PCAPNG block length.")
                    stream.seek(start + length - 4)
                    if stream.read(4) != header[4:]:
                        raise ValueError("PCAPNG block length fields disagree.")
                    if block_type in (2, 3, 6):
                        count += 1
                else:
                    header = stream.read(16)
                    if len(header) != 16:
                        raise ValueError("Truncated PCAP packet record.")
                    captured, original = struct.unpack(endian + "II", header[8:])
                    if captured > original or captured > size - stream.tell():
                        raise ValueError("Invalid or truncated PCAP packet data.")
                    stream.seek(captured, 1)
                    count += 1
                if count > cls.MAX_PACKETS:
                    raise ValueError(f"Capture exceeds the {cls.MAX_PACKETS:,}-packet analysis limit.")
        return count

    @staticmethod
    def protocol_name(number):
        return {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}.get(number, f"IP-{number}")

    @staticmethod
    def parse_header(pkt, index=0):
        layer = pkt
        while layer and not isinstance(layer, (IP, IPv6)):
            layer = layer.payload
        if not layer:
            return None

        extension_bytes = 0
        transport = layer.payload
        if isinstance(layer, IPv6):
            proto = int(layer.nh)
            while isinstance(transport, _IPv6ExtHdr):
                if isinstance(transport, IPv6ExtHdrFragment) and transport.offset:
                    return None
                extension_bytes += len(transport) - len(transport.payload)
                proto = int(transport.nh)
                transport = transport.payload
        else:
            if layer.frag:
                return None
            proto = int(layer.proto)

        flags = dict.fromkeys(("syn", "ack", "fin", "rst", "psh"), 0)
        src_port = dst_port = 0
        name = PacketParser.protocol_name(proto)
        payload_length = 0
        if proto in (6, 17):
            expected = TCP if proto == 6 else UDP
            if not isinstance(transport, expected):
                return None
            src_port, dst_port = int(transport.sport), int(transport.dport)
            if proto == 6:
                # Use declared IP/TCP lengths even when a PCAP stores only the headers.
                if isinstance(layer, IP):
                    ip_bytes = (layer.len if layer.len is not None else len(layer))
                    ip_header = 4 * layer.ihl if layer.ihl is not None else len(layer) - len(layer.payload)
                    segment_bytes = ip_bytes - ip_header
                else:
                    segment_bytes = (layer.plen if layer.plen is not None else len(layer.payload)) - extension_bytes
                tcp_header = 4 * transport.dataofs if transport.dataofs is not None else len(transport) - len(transport.payload)
                payload_length = max(0, segment_bytes - tcp_header)
                flags = {name: int(flag in transport.flags) for name, flag in
                         (("syn", "S"), ("ack", "A"), ("fin", "F"), ("rst", "R"), ("psh", "P"))}

            else:
                payload_length = max(0, (transport.len if transport.len is not None else len(transport)) - 8)

        timestamp = float(pkt.time)
        if not math.isfinite(timestamp) or not 0 <= timestamp < 253402300799:
            raise ValueError("Capture contains an unsupported packet timestamp.")
        return {
            "id": index + 1, "timestamp": timestamp, "length": pkt.wirelen or len(pkt),
            "tcp_window": int(transport.window) if proto == 6 else 0,
            "payload_length": payload_length, "src_ip": layer.src, "dst_ip": layer.dst, "protocol": name,
            "protocol_num": proto, "src_port": src_port, "dst_port": dst_port, "flags": flags
        }

    @classmethod
    def iter_headers(cls, file_path):
        """Yield one header or None per record so callers can account for skipped traffic."""
        valid, message = cls.validate_file(file_path)
        if not valid:
            raise ValueError(message)
        expected = cls._record_count(file_path)
        decoded = 0
        try:
            with RawPcapReader(str(file_path)) as reader:
                for raw, metadata in reader:
                    decoded += 1
                    if hasattr(metadata, "tshigh"):
                        if metadata.tshigh is None:
                            yield None  # Simple Packet Blocks have no capture timestamp.
                            continue
                        timestamp = ((metadata.tshigh << 32) + metadata.tslow) / metadata.tsresol
                        link = metadata.linktype
                    else:
                        timestamp = metadata.sec + metadata.usec / (1e9 if reader.nano else 1e6)
                        link = reader.linktype
                    decoder = conf.l2types.num2layer.get(link)
                    if decoder is None:
                        yield None
                        continue
                    try:
                        packet = decoder(raw)
                    except Exception:
                        yield None
                        continue
                    packet.time = timestamp
                    packet.wirelen = metadata.wirelen
                    yield cls.parse_header(packet, decoded - 1)
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("Unable to decode the capture. Check its format and completeness.") from exc
        if decoded != expected:
            raise ValueError("The capture contains unreadable packet records.")

    @classmethod
    def parse_pcap(cls, file_path):
        return [header for header in cls.iter_headers(file_path) if header is not None]
