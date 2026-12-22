export const sourceNames = {
  pcap: 'Uploaded PCAP',
  live: 'Live capture',
  manual: 'Manual input',
  demo: 'Simulated demo',
  legacy: 'Legacy · source unknown',
};

const meanings = {
  'udp flood': 'A high rate of mostly one-way UDP traffic matched the flood rule. Check the receiving service for packet loss or disruption.',
  'icmp flood': 'A high rate of mostly one-way ICMP traffic matched the flood rule. Check interface utilization and packet loss at the destination.',
  'syn burst': 'This rule flags many TCP connection requests arriving at a high rate with no acknowledgments in the observed flow. Check return traffic and service logs to understand why.',
  dos: 'A denial-of-service alert flags a traffic pattern that could overwhelm a service and prevent users from reaching it.',
  ddos: 'A distributed denial-of-service alert flags traffic associated with flooding a service from multiple sources. Confirm the wider pattern across flows.',
  'port scan': 'A port scan alert flags traffic that resembles a check for reachable network services.',
  'brute force': 'A brute force alert flags a pattern associated with repeated sign-in attempts. Authentication logs can show whether any attempt succeeded.',
  botnet: 'A botnet alert flags communication that resembles traffic from a remotely controlled device.',
  'web attack': 'A web attack alert flags traffic associated with attempts to misuse a web application.',
  infiltration: 'An infiltration alert flags traffic associated with unauthorized access to a network.',
};

export function categoryMeaning(label) {
  return meanings[String(label).trim().toLowerCase()] || 'The detector assigned this category to the flow. Review its recorded evidence and related traffic to assess the finding.';
}

export function sourceName(source) {
  return sourceNames[source] || source || sourceNames.legacy;
}

const localTime = new Intl.DateTimeFormat(undefined, {
  year: 'numeric', month: 'short', day: 'numeric',
  hour: '2-digit', minute: '2-digit', second: '2-digit', timeZoneName: 'short',
});

export function formatTime(value) {
  if (!value) return 'Unavailable';
  const date = new Date(/(?:Z|[+-]\d{2}:?\d{2})$/i.test(value) ? value : value + 'Z');
  return Number.isNaN(date.getTime()) ? 'Unavailable' : localTime.format(date);
}

export function endpoint(ip, port) {
  if (!ip) return 'Unavailable';
  if (port == null) return ip;
  return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`;
}

export function alertAction(flow) {
  if (!flow.alert_generated) return 'None';
  return flow.alert_created ? 'Created' : 'Grouped';
}

export function confidenceText(alert) {
  if (alert.detection_method === 'heuristic') return 'Not scored';
  if (alert.detection_method === 'demo' || alert.source === 'demo') return 'Simulated';
  if (alert.detection_method !== 'model' || !Number.isFinite(alert.confidence)) return 'Unavailable';
  return (alert.confidence * 100).toFixed(1) + '%';
}

export function errorMessage(error, fallback) {
  const detail = error.response?.data?.detail;
  if (typeof detail === 'string') return detail;
  if (!Array.isArray(detail)) return fallback;
  return detail.map(issue => {
    const field = issue.loc?.filter(part => part !== 'body').join(' / ').replaceAll('_', ' ');
    const message = (issue.msg || 'Invalid value').replace(/^Value error, /, '');
    return field ? field + ' — ' + message : message;
  }).join(' · ') || fallback;
}

export function detectorName(item) {
  if (item.detection_method === 'heuristic') return item.model_used || 'Header rules';
  if (item.detection_method === 'model') return item.model_used || 'Machine learning model';
  if (item.detection_method === 'demo') return 'Simulated demo';
  return 'Unrecorded';
}

export function classificationText(flow) {
  if (flow.prediction === 'BENIGN' && (flow.detection_method === 'heuristic' || flow.degraded === true)) {
    return 'No rule matched';
  }
  return flow.prediction;
}
