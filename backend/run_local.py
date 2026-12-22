"""Launch the native Windows dashboard after the local API is ready."""

import asyncio
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import uvicorn

HOST = "127.0.0.1"
FRONTEND = Path(__file__).resolve().parent.parent / "frontend"


async def run(api_port=8006, web_port=3000):
    node = shutil.which("node")
    if not node:
        raise RuntimeError("Install Node.js and reopen the terminal.")
    for port in (web_port, api_port):
        with socket.socket() as probe:
            try:
                probe.bind((HOST, port))
            except OSError as exc:
                raise RuntimeError(f"Port {port} is unavailable. Check for an existing server.") from exc

    print("Keep this window open. Press Ctrl+C to stop.", flush=True)
    server = uvicorn.Server(uvicorn.Config("app.main:app", host=HOST, port=api_port))
    api = asyncio.create_task(server.serve())
    web = None
    try:
        while not server.started:
            if api.done():
                await api
                raise RuntimeError("API startup failed. See the messages above.")
            await asyncio.sleep(0.1)
        web = subprocess.Popen(
            [node, "node_modules/vite/bin/vite.js", "--host", HOST, "--port", str(web_port),
             "--strictPort", "--open"],
            cwd=FRONTEND,
            env={**os.environ, "VITE_API_BASE_URL": f"http://{HOST}:{api_port}/api"},
        )
        while not api.done() and not server.should_exit:
            if web.poll() is not None:
                raise RuntimeError(f"Dashboard stopped unexpectedly (exit code {web.returncode}).")
            await asyncio.sleep(0.25)
    finally:
        server.should_exit = True
        if web is not None and web.poll() is None:
            web.terminate()
            web.wait()
        await api


if __name__ == "__main__":
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass
    except (RuntimeError, OSError) as exc:
        sys.exit(str(exc))
