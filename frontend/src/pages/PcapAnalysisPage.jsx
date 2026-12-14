import { Fragment, useState } from 'react';
import { analyzePcapFile } from '../services/api';
import SeverityBadge from '../components/SeverityBadge';
import { classificationText, confidenceText, detectorName, endpoint, errorMessage, formatTime } from '../components/investigation';

const pageSize = 25;

function downloadReport(report) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = report.filename + '.report.json';
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function CaptureReport({ report }) {
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState(null);
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const flows = flaggedOnly ? report.flows.filter(f => !['BENIGN', 'Normal'].includes(f.prediction)) : report.flows;
  const pages = Math.max(1, Math.ceil(flows.length / pageSize));
  const start = (page - 1) * pageSize;
  const stats = [
    ['Packet records', report.total_packets], ['Analyzed packets', report.analyzed_packets],
    ['Skipped records', report.skipped_packets], ['Network flows', report.total_flows],
    ['Flagged flows', report.suspicious_flows], ['Alerts generated', report.alerts_generated],
  ];
  const classes = [['Benign', report.normal_flows], ...Object.entries(report.attack_categories).sort((a, b) => b[1] - a[1])];
  return <section className="space-y-4" aria-label="Capture report">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="min-w-0"><h2 className="break-all text-xl font-semibold">{report.filename}</h2>
        <p className="mt-1 text-xs text-slate-400">Uploaded PCAP · {report.file_size_bytes.toLocaleString()} bytes · Analyzed {formatTime(report.processed_at)}</p></div>
      <button onClick={() => downloadReport(report)} className="rounded-lg border border-indigo-500/60 px-3 py-2 text-sm font-medium text-indigo-200 hover:bg-indigo-500/10">Download JSON report</button>
    </div>
    <dl className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6">
      {stats.map(([label, count]) => <div key={label} className="glass-panel rounded-lg p-3">
        <dt className="text-xs text-slate-400">{label}</dt><dd className="mt-1 text-xl font-bold">{count.toLocaleString()}</dd></div>)}
    </dl>
    {report.skipped_packets > 0 && <p className="text-sm text-amber-200">Skipped records lacked a supported, timestamped IP header.</p>}
    <div className="glass-panel space-y-2 rounded-xl p-4">
      <h3 className="font-semibold">Flow classifications</h3>
      {report.total_flows ? <>
        <ul className="flex flex-wrap gap-2 text-sm">{classes.map(([name, count]) =>
          <li key={name} className="rounded-md border border-slate-700 px-2.5 py-1">{name} <strong className="ml-1">{count.toLocaleString()}</strong></li>)}</ul>
        <p className="text-xs leading-6 text-slate-400">Highest flow severity <SeverityBadge severity={report.overall_severity} /> · Highest threat score {report.overall_threat_score} / 100</p>
      </> : <p className="text-sm text-slate-400">This capture contained no analyzable flows.</p>}
    </div>
    <div className="glass-panel overflow-hidden rounded-xl">
      <div className="flex flex-wrap items-center justify-between gap-2 p-4">
        <h3 className="font-semibold">Flow evidence</h3>
        <label className="flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" checked={flaggedOnly}
          onChange={e => { setFlaggedOnly(e.target.checked); setPage(1); setSelected(null); }} />Flagged flows only</label>
      </div>
      {flows.length === 0 ? <p className="px-4 pb-4 text-sm text-slate-400">No flows match this view.</p> :
        <div className="overflow-x-auto"><table className="w-full min-w-[680px] text-left text-xs">
          <thead className="border-y border-slate-800 text-slate-400"><tr>{['Classification', 'Capture time', 'Source → destination', 'Severity', 'Alert created'].map(label =>
            <th key={label} className="p-3" scope="col">{label}</th>)}</tr></thead>
          <tbody>{flows.slice(start, start + pageSize).map((flow, i) => {
            const index = start + i;
            return <Fragment key={index}><tr className="border-b border-slate-800 align-top">
              <td className="p-3"><button aria-expanded={selected === index} onClick={() => setSelected(selected === index ? null : index)}
                className="rounded text-left font-medium text-indigo-300 underline underline-offset-4">{classificationText(flow)}</button></td>
              <td className="p-3">{formatTime(flow.timestamp)}</td>
              <td className="p-3 font-mono">{endpoint(flow.source_ip, flow.source_port)}<br />→ {endpoint(flow.destination_ip, flow.destination_port)} {flow.protocol}</td>
              <td className="p-3"><SeverityBadge severity={flow.severity} /></td>
              <td className="p-3">{flow.alert_generated ? 'Yes' : 'No'}</td>
            </tr>{selected === index && <tr><td colSpan={5} className="space-y-2 border-b border-slate-700 bg-slate-950/50 p-4 text-sm">
              <h4 className="font-semibold">Recorded evidence</h4>
              <p className="text-slate-300">{detectorName(flow)} · Model confidence {confidenceText(flow)} · Threat score {flow.threat_score} / 100</p>
              <p className="text-slate-300">{flow.packet_count.toLocaleString()} packets · {flow.byte_count.toLocaleString()} bytes · {flow.duration} seconds</p>
              {flow.explanation?.length > 0 ? <ul className="list-disc space-y-1 pl-5 text-slate-300">{flow.explanation.map((item, n) => <li key={n}>{item}</li>)}</ul>
                : <p className="text-slate-400">No additional evidence was recorded.</p>}
            </td></tr>}</Fragment>;
          })}</tbody>
        </table></div>}
      {pages > 1 && <nav aria-label="Capture flow pages" className="flex items-center justify-between p-4 text-sm">
        <button disabled={page === 1} onClick={() => { setPage(page - 1); setSelected(null); }} className="text-indigo-300 disabled:opacity-40">Previous</button>
        <span className="text-slate-400">Page {page} of {pages}</span>
        <button disabled={page === pages} onClick={() => { setPage(page + 1); setSelected(null); }} className="text-indigo-300 disabled:opacity-40">Next</button>
      </nav>}
    </div>
  </section>;
}

export default function PcapAnalysisPage({ onAnalyzed }) {
  const [file, setFile] = useState(null);
  const [progress, setProgress] = useState(0);
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState(null);
  const [error, setError] = useState('');

  async function submit(event) {
    event.preventDefault();
    if (!file || loading) return;
    setLoading(true);
    setProgress(0);
    setError('');
    setReport(null);
    try {
      const result = await analyzePcapFile(file, e => {
        if (e.total > 0) setProgress(Math.round((e.loaded / e.total) * 100));
      });
      setReport(result);
      onAnalyzed?.();
    } catch (err) {
      setError(errorMessage(err, 'Could not analyze the capture. Check the API connection and try again.'));
    } finally {
      setLoading(false);
    }
  }
  return <div className="space-y-5">
    <h1 className="text-2xl font-bold">PCAP analysis</h1>
    <form onSubmit={submit} className="glass-panel space-y-3 rounded-xl p-5">
      <label className="block space-y-2 text-sm font-medium">Capture file (.pcap or .pcapng)
        <input type="file" accept=".pcap,.pcapng" required disabled={loading} onChange={e => {
          setFile(e.target.files[0] || null); setError(''); setReport(null);
        }} className="block w-full text-slate-300 file:mr-3 file:cursor-pointer file:rounded-lg file:border file:border-slate-700 file:bg-slate-800 file:px-3 file:py-2 file:text-slate-100" />
      </label>
      <button disabled={!file || loading} className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50">
        {loading ? progress >= 100 ? 'Analyzing capture…' : 'Uploading…' : 'Analyze capture'}
      </button>
      {loading && progress > 0 && progress < 100 && <span role="status" className="ml-3 text-xs text-slate-400">{progress}% uploaded</span>}
      {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
    </form>
    {report && <CaptureReport report={report} />}
  </div>;
}
