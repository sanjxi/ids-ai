import { Fragment, useEffect, useState } from 'react';
import FlowEvidence from '../components/FlowEvidence';
import { downloadCsv, deleteTrafficFlow, deleteTrafficHistory, fetchLiveTimeline, fetchTrafficFlows } from '../services/api';
import { BarChart, Bar, CartesianGrid, ResponsiveContainer, XAxis, YAxis, Tooltip } from 'recharts';
import { SelectFilter, SourceFilter, TimeFilter } from '../components/InvestigationFilters';
import { classificationText, confidenceText, detectorName, endpoint, errorMessage, formatTime, sourceName } from '../components/investigation';

const pageSize = 25;
const classes = ['BENIGN', 'No rule matched', 'Brute Force', 'Botnet', 'DoS', 'DDoS', 'Port Scan', 'SYN burst', 'UDP Flood', 'ICMP Flood', 'Web Attack', 'Infiltration', 'Other'];
const protocols = ['TCP', 'UDP', 'ICMP', 'ICMPv6'];

function LiveActivity({liveCount, historyVersion}) {
  const [points, setPoints] = useState(null);
  const [recent, setRecent] = useState([]);
  const [failed, setFailed] = useState(false);
  const [metric, setMetric] = useState('flows');
  const [exportError, setExportError] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    let timer;
    async function update() {
      try {
        const [data, latest] = await Promise.all([fetchLiveTimeline(controller.signal),
          fetchTrafficFlows({source: 'live', limit: 8}, controller.signal)]);
        if (!controller.signal.aborted) { setPoints(data); setRecent(latest.items); setFailed(false); }
      } catch {
        if (!controller.signal.aborted) setFailed(true);
      } finally {
        if (!controller.signal.aborted) timer = setTimeout(update, 5000);
      }
    }
    update();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [liveCount, historyVersion]);
  return <section className="panel space-y-3 rounded-xl p-4">
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div><h2 className="font-semibold">Live capture activity</h2>
        <p className="text-xs">Last 15 minutes · per minute · UTC</p></div>
      <SelectFilter label="Graph metric" value={metric} onChange={setMetric}
        options={[['flows','Flows'], ['packets','Packets'], ['bytes','Bytes']]} />
    </div>
    {failed ? <p role="alert">Could not load live activity. Retrying…</p> : !points ? <p>Loading…</p> :
      <><ResponsiveContainer width="100%" height={180}><BarChart data={points}>
        <CartesianGrid stroke="#e5e5e5" vertical={false}/><XAxis dataKey="time" stroke="#000" minTickGap={20}/>
        <YAxis stroke="#000" allowDecimals={false}/><Tooltip cursor={{ fill: '#f5f5f5' }} itemStyle={{ color: '#000' }}/>
        <Bar dataKey={metric} fill="#0369a1" isAnimationActive={false}/>
      </BarChart></ResponsiveContainer>
      <p className="text-xs">{points.reduce((sum, p) => sum + p[metric], 0).toLocaleString()} {metric} recorded in this window.</p></>}
    <h3 className="font-semibold">Latest live flows</h3>
    {liveCount !== null && <p role="status" className="text-xs">{liveCount === 0 ? 'Capture running · waiting for traffic on the selected adapter' : `Capture running · ${liveCount} flows in this session`}</p>}
    {!failed && points && (recent.length ? <div className="overflow-x-auto"><table className="w-full text-left text-xs">
      <caption className="sr-only">Eight most recent saved live flows, newest first</caption>
      <thead><tr>{['Time', 'Source → destination', 'Protocol', 'Packets', 'Classification'].map(title =>
        <th key={title} scope="col" className="p-2">{title}</th>)}</tr></thead>
      <tbody>{recent.map(flow => <tr key={flow.id} className="border-t border-neutral-200">
        <td className="p-2">{formatTime(flow.timestamp)}</td>
        <td className="p-2 font-mono">{endpoint(flow.source_ip, flow.source_port)} → {endpoint(flow.destination_ip, flow.destination_port)}</td>
        <td className="p-2">{flow.protocol}</td><td className="p-2">{flow.packet_count.toLocaleString()}</td>
        <td className="p-2">{classificationText(flow)}
          <span className="block">{detectorName(flow)}{flow.detection_method === 'model' && ` · ${confidenceText(flow)}`}</span>
        </td></tr>)}</tbody>
    </table></div> : <p className="text-sm">No live flows have been recorded yet.</p>)}
    <details><summary className="cursor-pointer text-sm">Use live flows for ML training</summary>
      <p className="my-2 text-sm">Export up to 5,000 recent live records with retained measurements. Fill the label column using verified evidence and remove unreviewed rows before training. Flow IDs match the table below.</p>
      <button className="text-sm underline" onClick={() => {
        setExportError(false);
        downloadCsv('/traffic/live/training.csv', 'live-flows.csv').catch(() => setExportError(true));
      }}>Download training CSV</button>
      {exportError && <p role="alert">Could not download the training data.</p>}
    </details>
  </section>;
}

function FlowResults({ source, hours, protocol, prediction, search, refreshKey, onDeleted }) {
  const [page, setPage] = useState(1);
  const [response, setResponse] = useState(null);
  const [error, setError] = useState('');
  const [attempt, setAttempt] = useState(0);
  const [selected, setSelected] = useState(null);
  const [deleting, setDeleting] = useState(null);
  const [message, setMessage] = useState('');

  async function clearHistory() {
    if (!window.confirm('Permanently delete all saved traffic flows from every source and page, including flows hidden by filters? This also removes their live graph and training export data. Existing alerts are kept.')) return;
    setDeleting('all');
    try {
      const {deleted} = await deleteTrafficHistory();
      setSelected(null);
      setPage(1);
      setResponse(null);
      setMessage(`Deleted ${deleted.toLocaleString()} traffic ${deleted === 1 ? 'flow' : 'flows'}.`);
      onDeleted();
    } catch (err) {
      setMessage(errorMessage(err, 'Could not clear traffic history. Please retry.'));
    } finally {
      setDeleting(null);
      setAttempt(n => n + 1);
    }
  }

  async function remove(flow) {
    if (!window.confirm(`Permanently delete flow #${flow.id} from traffic history?`)) return;
    setDeleting(flow.id);
    try {
      await deleteTrafficFlow(flow);
      setSelected(null);
      setMessage(`Deleted flow #${flow.id}.`);
      onDeleted();
    } catch (err) {
      setMessage(errorMessage(err, 'Could not delete the flow. Please retry.'));
    } finally {
      setDeleting(null);
      setAttempt(n => n + 1);
    }
  }

  useEffect(() => {
    const controller = new AbortController();
    let timer;
    async function load() {
      try {
        const result = await fetchTrafficFlows({source: source || undefined, hours: hours || undefined,
          protocol, prediction, search, page, limit: pageSize}, controller.signal);
        if (controller.signal.aborted) return;
        if (page > result.total_pages) {
          setPage(result.total_pages);
          return;
        }
        setResponse(result);
        setError('');
      } catch (err) {
        if (!controller.signal.aborted) setError(errorMessage(err, 'Traffic records could not be loaded.'));
      } finally {
        if (!controller.signal.aborted) timer = setTimeout(load, 15000);
      }
    }
    load();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [page, source, hours, protocol, prediction, search, refreshKey, attempt]);

  function navigate(next) {
    setResponse(null);
    setError('');
    setSelected(null);
    setPage(next);
  }

  return <section aria-label="Traffic flows" className="panel overflow-hidden rounded-xl">
    <div className="flex items-center justify-between gap-3 p-4">
      <h2 className="font-semibold">Traffic flows</h2>
      {response && !error && <span className="text-xs">{response.total.toLocaleString()} matching</span>}
      <button type="button" disabled={deleting !== null} onClick={clearHistory}
        className="rounded border border-rose-800 px-3 py-1.5 text-sm disabled:opacity-50">
        {deleting === 'all' ? 'Deleting history…' : 'Delete all history'}
      </button>
    </div>
    {message && <p role="status" className="px-4 pb-2 text-sm">{message}</p>}
    {error ? <p role="alert" className="px-4 pb-4 text-sm">{error} <button type="button" className="underline" onClick={() => setAttempt(n => n + 1)}>Retry</button></p>
      : !response ? <p role="status" className="px-4 pb-4 text-sm">Loading traffic…</p>
      : !response.items.length ? <p className="px-4 pb-4 text-sm">No flows match these filters.</p>
      : <div className="overflow-x-auto"><table className="w-full min-w-[720px] text-left text-xs">
        <thead className="border-y border-neutral-200"><tr>{['Classification', 'Event time', 'Source → destination', 'Protocol', 'Data source', 'Threat score', 'Actions'].map(label =>
          <th scope="col" key={label} className="p-3">{label}</th>)}</tr></thead>
        <tbody>{response.items.map(flow => <Fragment key={flow.id}>
          <tr className="border-b border-neutral-200 align-top">
            <td className="p-3"><button className="font-semibold underline underline-offset-4" aria-expanded={selected === flow.id}
              onClick={() => setSelected(id => id === flow.id ? null : flow.id)}>{classificationText(flow)}</button></td>
            <td className="p-3">{formatTime(flow.timestamp)}</td>
            <td className="p-3 font-mono">{endpoint(flow.source_ip, flow.source_port)}<br />→ {endpoint(flow.destination_ip, flow.destination_port)}</td>
            <td className="p-3">{flow.protocol}</td><td className="p-3">{sourceName(flow.source)}</td>
            <td className="p-3">{flow.threat_score} / 100</td>
            <td className="p-3"><button type="button" disabled={deleting !== null} aria-label={`Delete flow #${flow.id}`}
              onClick={() => remove(flow)} className="underline decoration-rose-600 underline-offset-2 disabled:opacity-50">{deleting === flow.id ? 'Deleting…' : 'Delete'}</button></td>
          </tr>
          {selected === flow.id && <tr><td colSpan={7} className="space-y-1 bg-white p-4 text-sm">
            <h3 className="font-semibold">Flow #{flow.id}</h3>
            <p>{flow.packet_count.toLocaleString()} packets · {flow.byte_count.toLocaleString()} bytes · {flow.duration} seconds</p>
            <p>Data source · {sourceName(flow.source)}</p>
            <p>Detector · {detectorName(flow)} · Model confidence {confidenceText(flow)}</p>
            <FlowEvidence item={flow} />
          </td></tr>}
        </Fragment>)}</tbody>
      </table></div>}
    {response && !error && response.total_pages > 1 && <nav aria-label="Traffic pages" className="flex items-center justify-between gap-2 border-t border-neutral-200 p-4 text-xs">
      <button disabled={page <= 1} onClick={() => navigate(page - 1)} className="rounded border border-neutral-400 px-3 py-1.5 disabled:opacity-40">Previous</button>
      <span>Page {page} of {response.total_pages}</span>
      <button disabled={page >= response.total_pages} onClick={() => navigate(page + 1)} className="rounded border border-neutral-400 px-3 py-1.5 disabled:opacity-40">Next</button>
    </nav>}
  </section>;
}

export default function TrafficPage({ search = '', refreshKey, liveCount = null }) {
  const [source, setSource] = useState('');
  const [hours, setHours] = useState('');
  const [protocol, setProtocol] = useState('');
  const [prediction, setPrediction] = useState('');
  const filters = {source, hours, protocol, prediction, search};
  const [historyVersion, setHistoryVersion] = useState(0);

  return <div className="space-y-4">
    <h1 className="text-2xl font-bold">Network traffic</h1>
    <LiveActivity liveCount={liveCount} historyVersion={historyVersion} />
    <div className="panel flex flex-wrap items-end gap-3 rounded-xl p-4">
      <SourceFilter value={source} onChange={setSource} />
      <TimeFilter value={hours} onChange={setHours} />
      <SelectFilter label="Protocol" value={protocol} onChange={setProtocol} options={[['', 'All protocols'], ...protocols.map(name => [name, name])]} />
      <label className="flex flex-col gap-1.5 text-xs font-medium">Classification
        <input value={prediction} onChange={event => setPrediction(event.target.value)} list="flow-classifications" placeholder="All classifications"
          className="rounded-lg border border-neutral-400 bg-white px-3 py-2 text-sm focus-visible:outline-black" />
        <datalist id="flow-classifications">{classes.map(name => <option key={name} value={name} />)}</datalist>
      </label>
    </div>
    <FlowResults key={JSON.stringify(filters)} {...filters} refreshKey={`${refreshKey}-${liveCount}`}
      onDeleted={() => setHistoryVersion(n => n + 1)} />
  </div>;
}
