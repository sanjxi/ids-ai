import asyncio
import logging
import random
import time
from ipaddress import ip_address
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request, WebSocket, WebSocketDisconnect
from starlette.websockets import WebSocketState

from app.config import settings
from app.database import SessionLocal
from app.network.flow_extractor import FlowExtractor, LiveFlowHistory
from app.network.live_capture import HeaderCapture, capture_interfaces
from app.network.pcap_analyzer import PCAPAnalyzer

router = APIRouter()
stream_router = APIRouter()
logger = logging.getLogger(__name__)
WINDOW_SECONDS = 3
SESSION_SECONDS = 15 * 60
_active_interfaces = set()


def _loopback(hostname):
    if hostname == "localhost":
        return True
    try:
        return ip_address(hostname).is_loopback
    except (ValueError, TypeError):
        return False


def _local_request(connection):
    if not connection.client or not _loopback(connection.client.host) or not _loopback(connection.url.hostname):
        return False
    origin = connection.headers.get("origin")
    if origin is None:
        return True
    try:
        parsed = urlsplit(origin)
        if parsed.scheme not in {"http", "https"} or not _loopback(parsed.hostname):
            return False
        return origin in settings.CORS_ORIGINS or parsed.netloc == connection.url.netloc
    except ValueError:
        return False


@router.get("/monitoring/interfaces")
def list_interfaces(request: Request):
    if not _local_request(request):
        raise HTTPException(403, "Open the dashboard on this computer to select a capture interface.")
    adapters = capture_interfaces()
    return {"interfaces": sorted(
        ({"id": key, "name": iface.name or iface.description or key} for key, iface in adapters.items()),
        key=lambda item: item["name"].casefold()
    )}


def _demo_headers():
    # Generated metadata only. No packets are constructed or transmitted.
    src = f"192.0.2.{random.randint(1, 10)}"
    dst = "198.51.100.20"
    sport = random.randint(49152, 65535)
    dport = random.choice([22, 53, 80, 443])
    count = random.randint(4, 30)
    start = time.time() - 1
    burst = random.choice([False, False, True])
    headers = []
    for i in range(count):
        reply = i % 2 == 1 and not burst
        flags = {"syn": int(dport != 53 and (i == 0 or burst)), "ack": int(dport != 53 and i > 0 and not burst),
                 "fin": 0, "rst": 0, "psh": 0}
        headers.append({
            "src_ip": dst if reply else src, "dst_ip": src if reply else dst,
            "src_port": dport if reply else sport, "dst_port": sport if reply else dport,
            "protocol": "UDP" if dport == 53 else "TCP", "protocol_num": 17 if dport == 53 else 6,
            "timestamp": start + i * (0.001 if burst else 0.025),
            "length": random.randint(60, 600), "flags": flags
        })
    return headers


def _record_window(headers, mode, history=None):
    flows = FlowExtractor.extract_flows(headers, history=history)
    if not flows:
        return None
    alert_count = 0
    with SessionLocal.begin() as db:
        for event in PCAPAnalyzer.record_capture(db, flows, mode):
            alert_count += int(event["alert_generated"])
            latest = event
    return {**latest, "batch_flow_count": len(flows), "batch_alert_count": alert_count}


async def _closed_during(websocket, seconds):
    try:
        await asyncio.wait_for(websocket.receive(), timeout=seconds)
        # A close frame or any client message ends this read-only stream.
        return True
    except asyncio.TimeoutError:
        return False


async def _message(websocket, kind, **data):
    await websocket.send_json({"type": kind, "data": data})


async def _run_stream(websocket, mode, capture, history):
    if capture:
        capture.start()
        deadline = time.monotonic() + 10
        while not capture.ready.is_set():
            if capture.failed.is_set() or time.monotonic() >= deadline:
                raise ValueError("Unable to open this interface. Check capture permissions and the packet capture driver (Npcap on Windows).")
            if await _closed_during(websocket, 0.1):
                return
    await _message(websocket, "MONITOR_STATUS", mode=mode, state="running")
    deadline = time.monotonic() + SESSION_SECONDS
    while time.monotonic() < deadline:
        if await _closed_during(websocket, min(WINDOW_SECONDS, max(0, deadline - time.monotonic()))):
            break
        if capture and capture.failed.is_set():
            raise ValueError("Capture stopped because the interface became unavailable.")
        headers, dropped = capture.drain() if capture else (_demo_headers(), 0)
        if headers:
            latest = await asyncio.to_thread(_record_window, headers, mode, history)
            if latest:
                await _message(websocket, "TRAFFIC_FLOW", **latest, dropped_packets=dropped)
    else:
        await _message(websocket, "MONITOR_STATUS", mode=mode, state="complete", detail="The 15-minute session has ended.")


@stream_router.websocket("/ws/monitoring")
async def websocket_monitoring_endpoint(websocket: WebSocket):
    if not _local_request(websocket):
        await websocket.close(code=1008)
        return
    await websocket.accept(subprotocol="ids-ai" if "ids-ai" in websocket.scope.get("subprotocols", []) else None)
    mode = websocket.query_params.get("mode", "demo")
    capture = None
    reserved = None
    history = LiveFlowHistory() if mode == "live" else None
    try:
        if mode == "live":
            selected = websocket.query_params.get("interface")
            interface = capture_interfaces().get(selected)
            if interface is None:
                raise ValueError("Choose an available network interface.")
            if selected in _active_interfaces:
                raise ValueError("Another session is already monitoring this interface.")
            local_ports = {websocket.url.port}
            if websocket.headers.get("origin"):
                local_ports.add(urlsplit(websocket.headers["origin"]).port)
            capture = HeaderCapture(interface, local_ports)
            _active_interfaces.add(selected)
            reserved = selected
        elif mode != "demo":
            raise ValueError("Choose live capture or a demo session.")
        try:
            await _run_stream(websocket, mode, capture, history)
        finally:
            if capture:
                await asyncio.to_thread(capture.stop)
                final_headers, dropped = capture.drain()
                if final_headers:
                    latest = await asyncio.to_thread(_record_window, final_headers, mode, history)
                    if latest and websocket.client_state == websocket.application_state == WebSocketState.CONNECTED:
                        await _message(websocket, "TRAFFIC_FLOW", **latest, dropped_packets=dropped)
    except WebSocketDisconnect:
        pass
    except ValueError as exc:
        await _message(websocket, "MONITOR_ERROR", detail=str(exc))
    except Exception:
        logger.exception("Monitoring session failed")
        await _message(websocket, "MONITOR_ERROR", detail="The monitoring session stopped. Check the backend log for details.")
    finally:
        if reserved:
            _active_interfaces.discard(reserved)
        if websocket.client_state == websocket.application_state == WebSocketState.CONNECTED:
            await websocket.close()
