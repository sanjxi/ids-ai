import { useState } from 'react';
import FlowEvidence from '../components/FlowEvidence';
import ContentDetection from '../components/ContentDetection';
import { predictFlow } from '../services/api';
import SeverityBadge from '../components/SeverityBadge';
import ThreatGauge from '../components/ThreatGauge';
import { classificationText, categoryMeaning, confidenceText, detectorName, errorMessage, formatTime } from '../components/investigation';

const mainFields = [
  ['flow_duration', 'Duration (seconds)', 1.25],
  ['fwd_pkts_count', 'Forward packets', 150, 1],
  ['bwd_pkts_count', 'Reverse packets', 5, 1],
  ['total_bytes', 'Total bytes', 6400, 1],
  ['source_port', 'Source port', 48321, 1, 65535],
  ['destination_port', 'Destination port', 80, 1, 65535],
  ['protocol', 'IP protocol number', 6, 1, 255],
];
const advancedFields = [
  ['packet_rate', 'Packets per second', ''],
  ['bytes_per_sec', 'Bytes per second', ''],
  ['avg_pkt_size', 'Mean packet size (bytes)', ''],
  ['min_pkt_size', 'Minimum packet size (bytes)', ''],
  ['max_pkt_size', 'Maximum packet size (bytes)', ''],
  ['std_pkt_size', 'Packet size standard deviation (bytes)', ''],
  ['fwd_pkt_len_mean', 'Mean forward packet length (bytes)', ''],
  ['fwd_pkt_len_std', 'Forward length standard deviation (bytes)', ''],
  ['bwd_pkt_len_mean', 'Mean reverse packet length (bytes)', ''],
  ['bwd_pkt_len_std', 'Reverse length standard deviation (bytes)', ''],
  ['syn_flag_cnt', 'TCP SYN flags', '', 1],
  ['ack_flag_cnt', 'TCP ACK flags', '', 1],
  ['fin_flag_cnt', 'TCP FIN flags', '', 1],
  ['rst_flag_cnt', 'TCP RST flags', '', 1],
  ['psh_flag_cnt', 'TCP PSH flags', '', 1],
  ['flow_iat_mean', 'Mean packet interval (seconds)', ''],
  ['flow_iat_std', 'Packet interval standard deviation (seconds)', ''],
  ['failed_sign_ins', 'Failed sign-ins from authentication logs', '', 1],
];
const fields = [...mainFields, ...advancedFields];
const initial = {...Object.fromEntries(fields.map(([key, , value]) => [key, String(value)])), source_ip: '', destination_ip: ''};
const inputClass = 'mt-1 w-full rounded-lg border border-neutral-400 bg-white px-3 py-2 font-mono text-sm focus-visible:outline-black';

function NumericFields({ entries, values, onEdit, required = false }) {
  return entries.map(([key, label, , step = 'any', max]) => <label key={key} className="block text-xs">
    {label}<input className={inputClass} name={key} type="number" min="0" max={max} step={step} required={required}
      value={values[key]} onChange={event => onEdit(key, event.target.value)} />
  </label>);
}

export default function DetectionsPage({ onAnalyzed }) {
  const [mode, setMode] = useState('flow');
  const [values, setValues] = useState(initial);
  const [result, setResult] = useState(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');

  function edit(key, value) {
    setValues(previous => ({...previous, [key]: value}));
    setResult(null);
    setError('');
  }

  async function submit(event) {
    event.preventDefault();
    const payload = Object.fromEntries(fields.filter(([key]) => values[key] !== '').map(([key]) => [key, Number(values[key])]));
    payload.source_ip = values.source_ip.trim() || null;
    payload.destination_ip = values.destination_ip.trim() || null;
    setError('');
    setPending(true);
    try {
      const response = await predictFlow(payload);
      setResult(response);
      onAnalyzed?.();
    } catch (err) {
      setError(errorMessage(err, 'Could not analyze this flow. Check the backend connection and try again.'));
    } finally {
      setPending(false);
    }
  }

  return <div className="space-y-4">
    <h1 className="text-2xl font-bold">Detections</h1>
    <label className="block text-sm">Detection format <select value={mode} onChange={e => setMode(e.target.value)}
      className="ml-2 rounded-lg border border-neutral-400 bg-white px-3 py-2">
      <option value="flow">Network flow</option><option value="url">Website or YouTube URL</option>
      <option value="screen">Application window or browser tab</option></select></label>
    {mode !== 'flow' ? <ContentDetection key={mode} mode={mode}/> : <>
    <p className="text-sm">Enter flow measurements to see the basic model’s class estimate and confidence. The recorded assessment also checks available evidence and applies your alert settings.</p>
    <div className="grid items-start gap-4 xl:grid-cols-2">
      <form onSubmit={submit} className="panel space-y-4 rounded-xl p-5">
        <fieldset disabled={pending} className="space-y-4">
          <legend className="mb-3 font-semibold">Flow measurements</legend>
          <div className="grid gap-3 sm:grid-cols-2">
            {[['source_ip', 'Source IP'], ['destination_ip', 'Destination IP']].map(([key, label]) =>
              <label key={key} className="block text-xs">{label} (optional)
                <input type="text" className={inputClass} name={key} placeholder="IPv4 or IPv6 address" value={values[key]}
                  onChange={e => edit(key, e.target.value)} />
              </label>)}
            <NumericFields entries={mainFields} required values={values} onEdit={edit} />
          </div>
          <details className="rounded-lg border border-neutral-400 p-3">
            <summary className="cursor-pointer font-medium">Advanced flow features</summary>
            <p className="mt-2 text-xs">Leave unknown measurements blank. Rates, average packet size and mean interval are calculated from the totals when available.</p>
            <div className="mt-3 grid gap-3 sm:grid-cols-2"><NumericFields entries={advancedFields} values={values} onEdit={edit} /></div>
          </details>
          <button className="rounded-lg primary-action px-4 py-2 text-sm font-semibold disabled:opacity-50"
            type="submit">{pending ? 'Analyzing…' : 'Run prediction'}</button>
        </fieldset>
        {error && <p role="alert" className="text-sm">{error}</p>}
      </form>
      {result && <section aria-live="polite" className="panel space-y-4 rounded-xl p-5">
        <p className="text-sm">Recorded flow assessment</p>
        <div className="flex items-center justify-between gap-3"><h2 className="text-2xl font-semibold">{classificationText(result)}</h2><SeverityBadge severity={result.severity} /></div>
        <p className="text-sm">{result.alert_created ? 'Alert saved in Attack investigations.' :
          result.alert_generated ? 'Added to an existing alert.' : 'No alert generated for this flow.'}</p>
        <FlowEvidence item={result} />
        <p className="text-sm">{result.prediction === 'BENIGN' ? (result.detection_method === 'heuristic' ? 'The supplied measurements did not establish an attack.' : 'The model classified the submitted measurements as benign.') : categoryMeaning(result.prediction)}</p>
        <p className="text-xs">{formatTime(result.timestamp)} · {detectorName(result)} · Model confidence {confidenceText(result)}</p>
        <ThreatGauge score={result.threat_score} severity={result.severity} />
        <h3 className="font-semibold">Recorded evidence</h3>
        <ul className="list-disc space-y-1 pl-5 text-sm">{result.explanation.map((item, i) => <li key={i}>{item}</li>)}</ul>
        {!result.summary_estimate ? <p className="text-sm">Basic model estimate unavailable.</p> :
          <div className="space-y-2 border-t border-neutral-300 pt-4">
            <h3 className="font-semibold">Single-flow ML estimate · {result.summary_estimate.model}</h3>
            <p>{result.summary_estimate.prediction} · {(result.summary_estimate.confidence * 100).toFixed(1)}% class confidence</p>
            {result.summary_estimate.review_reason && <p className="text-sm">Needs review. {result.summary_estimate.review_reason}</p>}
            {result.summary_estimate.prediction !== result.prediction && <p className="text-sm">This estimate uses only the basic flow measurements. The recorded assessment above uses the available evidence and determines whether to create an alert.</p>}
            <p className="text-sm">Held-out macro F1 {result.summary_estimate.macro_f1.toFixed(3)} · {result.summary_estimate.test_rows.toLocaleString()} test flows · {result.summary_estimate.dataset}</p>
          </div>}
        {result.feature_importance?.length > 0 && <details><summary className="cursor-pointer text-sm font-medium">Global model feature importance</summary>
          <ul className="mt-2 space-y-1 text-xs">{result.feature_importance.map(item =>
            <li key={item.feature}>{item.feature.replaceAll('_', ' ')} · {(item.importance * 100).toFixed(1)}%</li>)}</ul></details>}
      </section>}
    </div></>}
  </div>;
}
