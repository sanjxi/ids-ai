import { API_BASE_URL, monitorProtocols } from './api';

export function openMonitor(options, onMessage, onClose) {
  const url = new URL(API_BASE_URL.replace(/\/$/, '') + '/ws/monitoring', window.location.origin);
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  url.search = new URLSearchParams(options).toString();
  const socket = new WebSocket(url, monitorProtocols());
  socket.onmessage = ({ data }) => {
    try {
      onMessage(JSON.parse(data));
    } catch {
      socket.close(1002, 'Invalid monitoring message');
    }
  };
  socket.onclose = onClose;
  return socket;
}
