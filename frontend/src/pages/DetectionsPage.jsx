import { useState } from 'react';
import ContentDetection from '../components/ContentDetection';
import { predictFlow } from '../services/api';
import SeverityBadge from '../components/SeverityBadge';
import ThreatGauge from '../components/ThreatGauge';
import { categoryMeaning, confidenceText, detectorName, errorMessage, formatTime } from '../components/investigation';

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
const inputClass = 'mt-1 w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-sm text-slate-100 focus-visible:outline-indigo-400';

function NumericFields({ entries, values, onEdit, required = false }) {
  return entries.map(([key, label, , step = 'any', max]) => <label key={key} className="block text-xs text-slate-300">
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
      className="ml-2 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2">
      <option value="flow">Network flow</option><option value="url">Website or YouTube URL</option>
      <option value="screen">Application window or browser tab</option></select></label>
    {mode !== 'flow' ? <ContentDetection key={mode} mode={mode}/> : <>
    <p className="text-sm text-slate-400">Enter flow measurements to see the basic model’s class estimate and confidence. The recorded assessment also checks available evidence and applies your alert settings.</p>
    <div className="grid items-start gap-4 xl:grid-cols-2">
      <form onSubmit={submit} className="glass-panel space-y-4 rounded-xl p-5">
        <fieldset disabled={pending} className="space-y-4">
          <legend className="mb-3 font-semibold">Flow measurements</legend>
          <div className="grid gap-3 sm:grid-cols-2">
            {[['source_ip', 'Source IP'], ['destination_ip', 'Destination IP']].map(([key, label]) =>
              <label key={key} className="block text-xs text-slate-300">{label} (optional)
                <input type="text" className={inputClass} name={key} placeholder="IPv4 or IPv6 address" value={values[key]}
                  onChange={e => edit(key, e.target.value)} />
              </label>)}
            <NumericFields entries={mainFields} required values={values} onEdit={edit} />
          </div>
          <details className="rounded-lg border border-slate-700 p-3">
            <summary className="cursor-pointer font-medium text-indigo-200">Advanced flow features</summary>
            <p className="mt-2 text-xs text-slate-400">Leave unknown measurements blank. Rates, average packet size and mean interval are calculated from the totals when available.</p>
            <div className="mt-3 grid gap-3 sm:grid-cols-2"><NumericFields entries={advancedFields} values={values} onEdit={edit} /></div>
          </details>
          <button className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold hover:bg-indigo-500 disabled:opacity-50"
            type="submit">{pending ? 'Analyzing…' : 'Run prediction'}</button>
        </fieldset>
        {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
      </form>
      {result && <section aria-live="polite" className="glass-panel space-y-4 rounded-xl p-5">
        {!result.summary_estimate && <p className="text-sm text-amber-300">Basic model estimate unavailable. The recorded flow assessment is shown below.</p>}
        {result.summary_estimate && <div className="space-y-2 border-b border-slate-700 pb-4">
          <p className="text-sm text-indigo-300">ML prediction · {result.summary_estimate.model}</p>
          <h2 className="text-2xl font-semibold">{result.summary_estimate.review_reason ? 'Needs review' : result.summary_estimate.prediction}</h2>
          {result.summary_estimate.review_reason && <p>Candidate · {result.summary_estimate.prediction}. {result.summary_estimate.review_reason}</p>}
          <p>Class confidence {(result.summary_estimate.confidence * 100).toFixed(1)}%</p>
          <p className="text-sm text-slate-300">Held-out macro F1 {result.summary_estimate.macro_f1.toFixed(3)} · {result.summary_estimate.test_rows.toLocaleString()} test flows · {result.summary_estimate.dataset}</p>
        </div>}
        <h3 className="font-semibold">Recorded flow assessment</h3>
        <div className="flex items-center justify-between gap-3"><strong>{result.prediction === 'BENIGN' && result.detection_method === 'heuristic' ? 'No rule matched' : result.prediction}</strong><SeverityBadge severity={result.severity} /></div>
        <p className="text-sm text-slate-300">{result.prediction === 'BENIGN' ? (result.detection_method === 'heuristic' ? 'The supplied measurements did not establish an attack.' : 'The model classified the submitted measurements as benign.') : categoryMeaning(result.prediction)}</p>
        <p className="text-xs text-slate-400">{formatTime(result.timestamp)} · {detectorName(result)} · Model confidence {confidenceText(result)}</p>
        <ThreatGauge score={result.threat_score} severity={result.severity} />
        <h3 className="font-semibold">Recorded evidence</h3>
        <ul className="list-disc space-y-1 pl-5 text-sm text-slate-300">{result.explanation.map((item, i) => <li key={i}>{item}</li>)}</ul>
        {result.feature_importance?.length > 0 && <details><summary className="cursor-pointer text-sm font-medium text-indigo-300">Global model feature importance</summary>
          <ul className="mt-2 space-y-1 text-xs text-slate-300">{result.feature_importance.map(item =>
            <li key={item.feature}>{item.feature.replaceAll('_', ' ')} · {(item.importance * 100).toFixed(1)}%</li>)}</ul></details>}
      </section>}
    </div></>}
  </div>;
}
