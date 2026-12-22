import asyncio
import json
import sys
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest
from scapy.all import IP, UDP, Ether, Raw
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from starlette.websockets import WebSocket

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.api import websocket as monitor
from app.database import Base
from app.models.alert import Alert
from app.models.traffic_flow import TrafficFlow
from app.network import live_capture


def test_capture_window_retains_enough_measurements_to_detect_udp_flood(monkeypatch):
    from app.ml.predictor import predictor
    from app.network.flow_extractor import FlowExtractor
    capture = live_capture.HeaderCapture(None, set())
    header = live_capture.PacketParser.parse_header(Ether()/IP()/UDP(sport=41000, dport=53))
    monkeypatch.setattr(live_capture.PacketParser, "parse_header", lambda h: h)
    for i in range(3000):
        capture._on_packet({**header, "timestamp": 100 + i / 1000})
    headers, dropped = capture.drain()
    assert dropped == 0
    flow, = FlowExtractor.extract_flows(headers)
    assert predictor.classify({**flow, "protocol": flow["protocol_num"]}).prediction == "UDP Flood"


async def session(query, stop_on="TRAFFIC_FLOW", origin="http://127.0.0.1:3000", *, graceful=False):
    queue = asyncio.Queue()
    await queue.put({"type": "websocket.connect"})
    output = []
    async def send(message):
        if message["type"] == "websocket.send":
            data = json.loads(message["text"])
            output.append(data)
            if data["type"] == stop_on:
                await queue.put({"type": "websocket.receive", "text": "stop"} if graceful
                                else {"type": "websocket.disconnect", "code": 1000})
        else:
            output.append(message)
    socket = WebSocket({
        "type": "websocket", "scheme": "ws", "server": ("127.0.0.1", 8001),
        "client": ("127.0.0.1", 50000), "path": "/api/ws/monitoring",
        "query_string": query.encode(), "headers": [(b"origin", origin.encode())]
    }, queue.get, send)
    await asyncio.wait_for(monitor.websocket_monitoring_endpoint(socket), timeout=8)
    return output


def test_demo_sessions_save_labeled_flows_without_a_capture_socket(monkeypatch, tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'monitor.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(monitor, "SessionLocal", factory)
    monkeypatch.setattr(monitor, "WINDOW_SECONDS", 0.01)
    monkeypatch.setattr(monitor, "capture_interfaces", lambda: pytest.fail("demo must not open an interface"))
    output = asyncio.run(session("mode=demo"))
    assert [msg["type"] for msg in output] == ["websocket.accept", "MONITOR_STATUS", "TRAFFIC_FLOW"]
    event = output[-1]["data"]
    assert event["source"] == "demo"
    assert event["batch_flow_count"] >= 1
    with factory() as db:
        assert db.query(TrafficFlow).filter_by(source="demo").count() == event["batch_flow_count"]
        assert db.query(Alert).filter_by(source="demo").count() == event["batch_alert_count"]
    engine.dispose()


def test_live_capture_is_local_and_requires_an_available_interface(monkeypatch):
    monkeypatch.setattr(monitor, "capture_interfaces", lambda: {})
    rejected = asyncio.run(session("mode=live&interface=eth0", origin="https://example.org"))
    assert rejected == [{"type": "websocket.close", "code": 1008, "reason": ""}]
    unavailable = asyncio.run(session("mode=live&interface=eth0"))
    assert unavailable[1]["type"] == "MONITOR_ERROR"
    assert "interface" in unavailable[1]["data"]["detail"]


def test_mocked_capture_flushes_final_headers_and_releases_adapter(monkeypatch, tmp_path):
    class MockCapture:
        def __init__(self, iface, ports):
            self.ready = asyncio.Event()
            self.failed = asyncio.Event()
        def start(self):
            self.ready.set()
        def stop(self):
            stopped.append(True)
        def drain(self):
            return monitor._demo_headers(), 0

    stopped = []
    engine = create_engine(f"sqlite:///{tmp_path / 'live.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(monitor, "SessionLocal", factory)
    monkeypatch.setattr(monitor, "capture_interfaces", lambda: {"test": object()})
    monkeypatch.setattr(monitor, "HeaderCapture", MockCapture)
    for graceful in (False, True):
        output = asyncio.run(session("mode=live&interface=test", stop_on="MONITOR_STATUS", graceful=graceful))
        assert output[1]["data"] == {"mode": "live", "state": "running"}
        if graceful:
            assert [msg["type"] for msg in output[2:]] == ["TRAFFIC_FLOW", "websocket.close"]
            assert output[2]["data"]["batch_flow_count"] >= 1
        else:
            assert len(output) == 2
    assert stopped == [True, True]
    assert "test" not in monitor._active_interfaces
    with factory() as db:
        assert db.query(TrafficFlow).filter_by(source="live").count() >= 2
    engine.dispose()


def test_capture_buffer_holds_only_headers_and_reports_loss():
    capture = live_capture.HeaderCapture(None, {8001}, capacity=1)
    packet = Ether()/IP(src="192.0.2.1", dst="198.51.100.2")/UDP(sport=5000, dport=53)/Raw(b"private contents")
    capture._on_packet(Ether()/IP(src="127.0.0.1", dst="127.0.0.1")/UDP(sport=8001, dport=49000))
    capture._on_packet(packet)
    capture._on_packet(packet)
    headers, dropped = capture.drain()
    assert len(headers) == 1 and headers[0]["dst_port"] == 53
    assert "private contents" not in repr(headers)
    assert dropped == 1
    assert capture.drain() == ([], 1)


def test_reader_uses_passive_socket_and_closes_on_stop(monkeypatch):
    observed = Event()
    class Socket:
        closed = False
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            self.closed = True

    sock = Socket()
    def open_socket(**options):
        assert options["promisc"] is False
        return sock

    def offline_window(**options):
        assert options["opened_socket"] is sock and options["store"] is False
        options["prn"](Ether()/IP(src="192.0.2.2", dst="198.51.100.7")/UDP(sport=44000, dport=53))
        observed.set()
        capture._stop.wait(timeout=0.1)

    capture = live_capture.HeaderCapture(SimpleNamespace(l2listen=lambda: open_socket), set())
    monkeypatch.setattr(live_capture, "sniff", offline_window)
    capture.start()
    try:
        assert observed.wait(timeout=2)
    finally:
        capture.stop()
    assert sock.closed and not capture.thread.is_alive() and not capture.failed.is_set()
    assert capture.drain()[0][0]["src_ip"] == "192.0.2.2"


def test_capture_keeps_buffered_headers_but_ignores_callbacks_after_stop():
    capture = live_capture.HeaderCapture(None, set())
    packet = IP(src="192.0.2.10", dst="192.0.2.53") / UDP(sport=50100, dport=53)
    capture._on_packet(packet)
    capture.stop()
    capture._on_packet(packet)
    headers, dropped = capture.drain()
    assert len(headers) == 1 and dropped == 0
