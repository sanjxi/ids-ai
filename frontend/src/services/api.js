import axios from 'axios';

export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000/api';

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 30000,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Retain the credential only for this page lifetime.
let credential = '';
export const monitorProtocols = () => ['ids-ai', 'key.' + credential];
export const signOut = () => { credential = ''; };
export async function signIn(key) {
  const {data} = await api.get('/me', {headers: {'X-API-Key': key}});
  credential = key;
  return data;
}
api.interceptors.request.use(config => {
  if (credential && config.url !== '/health') config.headers.set('X-API-Key', credential);
  return config;
});
api.interceptors.response.use(response => response, error => {
  if (error.response?.status === 401 && credential === error.config?.headers?.get('X-API-Key')) {
    window.dispatchEvent(new Event('ids-session-expired'));
  }
  return Promise.reject(error);
});

export async function downloadCsv(path, filename, params) {
  const response = await api.get(path, {params, responseType: 'blob'});
  const link = document.createElement('a');
  link.href = URL.createObjectURL(response.data);
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

export const fetchHealth = async (signal) => {
  const res = await api.get('/health', {signal});
  return res.data;
};

export const fetchDashboard = async (params = {}, signal) => {
  const res = await api.get('/dashboard', {params, signal});
  return res.data;
};

export const fetchAlerts = async (params = {}, signal) => {
  const res = await api.get('/alerts', { params, signal });
  return res.data;
};

export const previewAlertDeletion = async filters =>
  (await api.get('/alerts/deletion-preview', {params: filters})).data;

export const deleteMatchingAlerts = async (filters, preview, selectedId) =>
  (await api.delete('/alerts', {params: {
    ...filters, through_id: preview.through_id, selection: preview.selection, selected_id: selectedId,
  }})).data;

export const deleteAlert = async alert =>
  (await api.delete(`/alerts/${alert.id}`, {params: {timestamp: alert.timestamp}})).data;

export const fetchAlertDetail = async (id) => {
  const res = await api.get(`/alerts/${id}`);
  return res.data;
};

export const updateAlertStatus = async (id, status) => {
  const res = await api.post(`/alerts/${id}/status`, { status });
  return res.data;
};

export const fetchTrafficFlows = async (params = {}, signal) => {
  const res = await api.get('/traffic', { params, signal });
  return res.data;
};

export const fetchLiveTimeline = async signal => (await api.get('/traffic/live/timeline', {signal})).data;
export const deleteTrafficFlow = flow => api.delete(`/traffic/${flow.id}`, {params: {timestamp: flow.timestamp}});
export const deleteTrafficHistory = async () => (await api.delete('/traffic')).data;

export const fetchAnalytics = async () => {
  const res = await api.get('/analytics');
  return res.data;
};

export const fetchModelsInfo = async () => {
  const res = await api.get('/models');
  return res.data;
};

export const predictFlow = async (flowData) => {
  const res = await api.post('/predict', flowData);
  return res.data;
};

export const analyzePcapFile = async (file, onUploadProgress) => {
  const formData = new FormData();
  formData.append('file', file);

  const res = await api.post('/analyze-pcap', formData, {
    headers: {
      'Content-Type': 'multipart/form-data',
    },
    timeout: 0,
    onUploadProgress,
  });
  return res.data;
};

export default api;
