import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { ArrowUpRight } from 'lucide-react';
import { SourceFilter, TimeFilter } from '../components/InvestigationFilters';
import { sourceName } from '../components/investigation';
import AlertTable from '../components/AlertTable';

function FlowRanking({ title, entries }) {
  return <section className="panel rounded-xl p-5">
    <h2 className="mb-3 text-sm font-semibold">{title}</h2>
    {!entries.length ? <p className="text-sm">No flows in this view.</p>
      : <ol className="divide-y divide-neutral-200 text-xs">{entries.map(entry => (
        <li key={entry.name} className="flex items-center justify-between gap-3 py-2">
          <span className="break-all font-mono">{entry.name}</span>
          <span className="whitespace-nowrap">{entry.count.toLocaleString()} flows</span>
        </li>))}</ol>}
  </section>;
}

export default function DashboardPage({ data, onSelectAlert, setActiveTab, onViewAlerts, source = '', onSourceChange, hours = '', onHoursChange }) {
  const summary = data?.summary;
  const attackTypes = [...(data?.attack_distribution || [])].sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
  const sourceCounts = Object.entries(data?.source_counts || {}).filter(([, count]) => count > 0);
  const cards = summary ? [
    ['Total traffic volume', (summary.total_traffic_bytes / 1048576).toFixed(2) + ' MiB', summary.total_flows.toLocaleString() + ' flows'],
    ['Unflagged flows', summary.normal_traffic_count.toLocaleString(), 'Benign or no rule matched'],
    ['Flagged flows', summary.malicious_traffic_count.toLocaleString(), 'Classified as suspicious'],
    ['Open critical alerts', summary.critical_alerts_count.toLocaleString(), (summary.open_alert_count ?? 0).toLocaleString() + ' open across all severities'],
  ] : [];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-bold tracking-wide">SOC Overview Dashboard</h1>
        <button onClick={() => setActiveTab('pcap')}
          className="flex items-center gap-1.5 rounded-lg primary-action px-4 py-2 text-sm font-semibold">
          Analyze PCAP <ArrowUpRight className="size-4" aria-hidden="true" />
        </button>
      </div>

      <div className="panel flex flex-wrap items-end gap-x-4 gap-y-3 rounded-xl p-4">
        <SourceFilter value={source} onChange={onSourceChange} />
        <TimeFilter value={hours} onChange={onHoursChange} />
        {sourceCounts.length > 0 && <div className="min-w-36 flex-1 text-xs leading-relaxed">
          <p className="font-medium">All sources in this time range</p>
          <p>{sourceCounts.map(([name, count]) => sourceName(name) + ' (' + count.toLocaleString() + ')').join(' · ')}</p>
        </div>}
      </div>

      {!summary ? <p role="status" className="p-6 text-sm">Loading dashboard metrics…</p> : <>
        <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
          {cards.map(([label, value, note]) => <div key={label} className="panel rounded-xl p-4">
            <h2 className="text-xs font-medium">{label}</h2>
            <p className="mt-1 text-2xl font-bold">{value}</p>
            <p className="mt-1 text-xs">{note}</p>
          </div>)}
        </div>

        <section className="panel rounded-xl p-5">
          <h2 className="text-lg font-semibold">Reported attack types</h2>
          {attackTypes.length ? <>
            <p className="mt-1 text-xs">Select a category to investigate its alerts.</p>
            <ul className="mt-4 grid gap-x-5 gap-y-2 md:grid-cols-2 xl:grid-cols-3">
              {attackTypes.map(item => <li key={item.name}>
                <button onClick={() => onViewAlerts(item.name)} className="w-full rounded-md border border-neutral-200 p-2.5 text-sm hover:bg-neutral-100 focus-visible:outline-black">
                  <span className="mb-2 flex items-center justify-between gap-2">
                    <span className="text-left font-medium">{item.name}</span>
                    <span className="whitespace-nowrap text-xs">{item.count.toLocaleString()} {item.count === 1 ? 'alert' : 'alerts'} ↗</span>
                  </span>
                  <span aria-hidden="true" className="block h-1 overflow-hidden rounded-full bg-neutral-200">
                    <span className="block h-full rounded-full bg-neutral-800" style={{ width: (item.count / attackTypes[0].count * 100) + '%' }} />
                  </span>
                </button>
              </li>)}
            </ul>
          </> : <p className="mt-2 text-sm">No attack types were reported for this source and time range.</p>}
        </section>

        <section className="panel overflow-hidden rounded-xl">
          <div className="flex flex-wrap items-center justify-between gap-2 p-5">
            <h2 className="text-lg font-semibold">Recent alerts</h2>
            <button onClick={() => onViewAlerts('')} className="rounded text-sm font-medium hover:underline">View all alerts →</button>
          </div>
          <AlertTable alerts={data.recent_alerts} onSelectAlert={onSelectAlert} emptyMessage="No alerts were recorded in this view." />
        </section>

        <div className="grid gap-4 xl:grid-cols-2">
          <section className="panel min-w-0 rounded-xl p-5">
            <h2 className="text-sm font-semibold">Traffic over time</h2>
            <p className="my-2 text-xs">Hourly flow counts (UTC) · <span className="inline-flex items-center gap-1"><span className="size-2 rounded-full bg-emerald-600" />Unflagged</span> / <span className="inline-flex items-center gap-1"><span className="size-2 rounded-full bg-rose-600" />Flagged</span></p>
            {data.traffic_timeline.length ? <div className="h-52">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data.traffic_timeline} margin={{ left: -20, right: 5, top: 10 }}>
                  <XAxis dataKey="timestamp" fontSize={10} stroke="#000" />
                  <YAxis allowDecimals={false} fontSize={10} stroke="#000" />
                  <Tooltip itemStyle={{ color: '#000' }} />
                  <Area dataKey="normal_flows" name="Unflagged" stroke="#059669" fill="#059669" fillOpacity={0.16} />
                  <Area dataKey="malicious_flows" name="Flagged" stroke="#e11d48" fill="#e11d48" fillOpacity={0.16} />
                </AreaChart>
              </ResponsiveContainer>
            </div> : <p className="mt-4 text-sm">No flows in this view.</p>}
          </section>
          <div className="grid gap-4 sm:grid-cols-2">
            <FlowRanking title="Sources by flow count" entries={data.top_source_ips} />
            <FlowRanking title="Destination ports by flow count" entries={data.top_dest_ports} />
          </div>
        </div>
      </>}
    </div>
  );
}
