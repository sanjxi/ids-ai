import { Fragment, useState } from 'react';
import FlowEvidence from '../components/FlowEvidence';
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
  const classes = [['Unflagged', report.normal_flows], ...Object.entries(report.attack_categories).sort((a, b) => b[1] - a[1])];
  return <section className="space-y-4" aria-label="Capture report">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="min-w-0"><h2 className="break-all text-xl font-semibold">{report.filename}</h2>
        <p className="mt-1 text-xs">Uploaded PCAP · {report.file_size_bytes.toLocaleString()} bytes · Analyzed {formatTime(report.processed_at)}</p></div>
      <button onClick={() => downloadReport(report)} className="rounded-lg border border-neutral-500 px-3 py-2 text-sm font-medium hover:bg-neutral-100">Download JSON report</button>
    </div>
    <dl className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6">
      {stats.map(([label, count]) => <div key={label} className="panel rounded-lg p-3">
        <dt className="text-xs">{label}</dt><dd className="mt-1 text-xl font-bold">{count.toLocaleString()}</dd></div>)}
    </dl>
    {report.skipped_packets > 0 && <p className="text-sm">Skipped records lacked a supported, timestamped IP header.</p>}
    <div className="panel space-y-2 rounded-xl p-4">
      <h3 className="font-semibold">Flow classifications</h3>
      {report.total_flows ? <>
        <ul className="flex flex-wrap gap-2 text-sm">{classes.map(([name, count]) =>
          <li key={name} className="rounded-md border border-neutral-400 px-2.5 py-1">{name} <strong className="ml-1">{count.toLocaleString()}</strong></li>)}</ul>
        <p className="text-xs leading-6">Highest flow severity <SeverityBadge severity={report.overall_severity} /> · Highest threat score {report.overall_threat_score} / 100</p>
      </> : <p className="text-sm">This capture contained no analyzable flows.</p>}
    </div>
    <div className="panel overflow-hidden rounded-xl">
      <div className="flex flex-wrap items-center justify-between gap-2 p-4">
        <h3 className="font-semibold">Flow evidence</h3>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={flaggedOnly}
          onChange={e => { setFlaggedOnly(e.target.checked); setPage(1); setSelected(null); }} />Flagged flows only</label>
      </div>
      {flows.length === 0 ? <p className="px-4 pb-4 text-sm">No flows match this view.</p> :
        <div className="overflow-x-auto"><table className="w-full min-w-[680px] text-left text-xs">
          <thead className="border-y border-neutral-200"><tr>{['Classification', 'Capture time', 'Source → destination', 'Severity', 'Alert created'].map(label =>
            <th key={label} className="p-3" scope="col">{label}</th>)}</tr></thead>
          <tbody>{flows.slice(start, start + pageSize).map((flow, i) => {
            const index = start + i;
            return <Fragment key={index}><tr className="border-b border-neutral-200 align-top">
              <td className="p-3"><button aria-expanded={selected === index} onClick={() => setSelected(selected === index ? null : index)}
                className="rounded text-left font-medium underline underline-offset-4">{classificationText(flow)}</button></td>
              <td className="p-3">{formatTime(flow.timestamp)}</td>
              <td className="p-3 font-mono">{endpoint(flow.source_ip, flow.source_port)}<br />→ {endpoint(flow.destination_ip, flow.destination_port)} {flow.protocol}</td>
              <td className="p-3"><SeverityBadge severity={flow.severity} /></td>
              <td className="p-3">{flow.alert_generated ? 'Yes' : 'No'}</td>
            </tr>{selected === index && <tr><td colSpan={5} className="space-y-2 border-b border-neutral-400 bg-white p-4 text-sm">
              <FlowEvidence item={flow} />
              <h4 className="font-semibold">Recorded evidence</h4>
              <p>{detectorName(flow)} · Model confidence {confidenceText(flow)} · Threat score {flow.threat_score} / 100</p>
              <p>{flow.packet_count.toLocaleString()} packets · {flow.byte_count.toLocaleString()} bytes · {flow.duration} seconds</p>
              {flow.explanation?.length > 0 ? <ul className="list-disc space-y-1 pl-5">{flow.explanation.map((item, n) => <li key={n}>{item}</li>)}</ul>
                : <p>No additional evidence was recorded.</p>}
            </td></tr>}</Fragment>;
          })}</tbody>
        </table></div>}
      {pages > 1 && <nav aria-label="Capture flow pages" className="flex items-center justify-between p-4 text-sm">
        <button disabled={page === 1} onClick={() => { setPage(page - 1); setSelected(null); }} className="disabled:opacity-40">Previous</button>
        <span>Page {page} of {pages}</span>
        <button disabled={page === pages} onClick={() => { setPage(page + 1); setSelected(null); }} className="disabled:opacity-40">Next</button>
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
    <form onSubmit={submit} className="panel space-y-3 rounded-xl p-5">
      <label className="block space-y-2 text-sm font-medium">Capture file (.pcap or .pcapng)
        <input type="file" accept=".pcap,.pcapng" required disabled={loading} onChange={e => {
          setFile(e.target.files[0] || null); setError(''); setReport(null);
        }} className="block w-full file:mr-3 file:cursor-pointer file:rounded-lg file:border file:border-neutral-400 file:bg-white file:px-3 file:py-2 file:text-black" />
      </label>
      <button disabled={!file || loading} className="rounded-lg primary-action px-4 py-2 text-sm font-semibold disabled:opacity-50">
        {loading ? progress >= 100 ? 'Analyzing capture…' : 'Uploading…' : 'Analyze capture'}
      </button>
      {loading && progress > 0 && progress < 100 && <span role="status" className="ml-3 text-xs">{progress}% uploaded</span>}
      {error && <p role="alert" className="text-sm">{error}</p>}
    </form>
    {report && <CaptureReport report={report} />}
  </div>;
}
