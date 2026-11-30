import { useEffect, useState } from 'react';
import { fetchAlerts } from '../services/api';
import AlertDetail from '../components/AlertDetail';
import AlertTable from '../components/AlertTable';
import { SelectFilter, SourceFilter, TimeFilter } from '../components/InvestigationFilters';

const pageSize = 25;
const statuses = ['New', 'Investigating', 'Resolved', 'False Positive'];
const severities = ['Critical', 'High', 'Medium', 'Low', 'Normal'];

function filterOptions(allLabel, values) {
  return [['', allLabel], ...values.map(value => [value, value])];
}

function AlertResults({ source, hours, severity, status, attackType, search, refresh, onSelectAlert }) {
  const [page, setPage] = useState(1);
  const [result, setResult] = useState(null);
  const [failed, setFailed] = useState(false);
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    let active = true;
    let nextPoll;
    async function load() {
      try {
        const response = await fetchAlerts({
          source: source || undefined, hours: hours || undefined,
          severity, status, attack_type: attackType, search, page, limit: pageSize,
        });
        if (!active) return;
        if (page > response.total_pages) {
          setPage(response.total_pages);
          return;
        }
        setResult(response);
        setFailed(false);
      } catch {
        if (active) setFailed(true);
      } finally {
        if (active) nextPoll = setTimeout(load, 15000);
      }
    }
    load();
    return () => {
      active = false;
      clearTimeout(nextPoll);
    };
  }, [source, hours, severity, status, attackType, search, page, refresh, retry]);

  function goToPage(number) {
    setResult(null);
    setFailed(false);
    setPage(number);
  }

  return <section aria-label="Filtered alert list" className="glass-panel overflow-hidden rounded-xl">
    <div className="flex items-center justify-between gap-2 p-4">
      <h2 className="font-semibold text-slate-100">Matching alerts</h2>
      {result && !failed && <span className="text-sm text-slate-400">{result.total.toLocaleString()} total</span>}
    </div>
    {failed ? <p role="alert" className="px-4 pb-4 text-sm text-rose-300">
      Could not load the alert list. <button onClick={() => setRetry(retry + 1)} className="underline">Retry</button>
    </p> : !result ? <p role="status" className="px-4 pb-4 text-sm text-slate-400">Loading alerts…</p>
      : <>
        <AlertTable alerts={result.items} onSelectAlert={onSelectAlert} emptyMessage="No alerts match these filters." />
        {result.total_pages > 1 && <nav aria-label="Alert list pages" className="flex items-center justify-between gap-2 border-t border-slate-800 p-4 text-xs text-slate-300">
          <button disabled={page <= 1} onClick={() => goToPage(page - 1)} className="rounded border border-slate-700 px-3 py-1.5 disabled:opacity-40">Previous</button>
          <span>Page {page} of {result.total_pages}</span>
          <button disabled={page >= result.total_pages} onClick={() => goToPage(page + 1)} className="rounded border border-slate-700 px-3 py-1.5 disabled:opacity-40">Next</button>
        </nav>}
      </>}
  </section>;
}

export default function AlertsPage({
  search = '', selectedAlert, onSelectAlert, attackTypes = [], initialAttackType = '',
  initialSource = '', initialHours = '', refreshKey, onChanged,
}) {
  const [source, setSource] = useState(initialSource);
  const [hours, setHours] = useState(initialHours);
  const [attackType, setAttackType] = useState(initialAttackType);
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const categoryOptions = [...new Set([...attackTypes, attackType].filter(Boolean))].sort();
  const filters = { source, hours, severity, status, attackType, search };

  return (
    <div className="space-y-5">
      <h1 className="text-2xl font-bold tracking-wide text-slate-100">Alert investigation</h1>
      {selectedAlert?.id != null && <AlertDetail key={selectedAlert.id} id={selectedAlert.id} refreshKey={refreshKey}
        onClose={() => onSelectAlert(null)} onStatusChange={onChanged} />}
      <div className="glass-panel flex flex-wrap items-end gap-3 rounded-xl p-4">
        <SourceFilter value={source} onChange={setSource} />
        <TimeFilter value={hours} onChange={setHours} />
        <SelectFilter label="Attack type" value={attackType} onChange={setAttackType} options={filterOptions('All attack types', categoryOptions)} />
        <SelectFilter label="Severity" value={severity} onChange={setSeverity} options={filterOptions('All severities', severities)} />
        <SelectFilter label="Status" value={status} onChange={setStatus} options={filterOptions('All statuses', statuses)} />
      </div>
      <AlertResults key={JSON.stringify(filters)} {...filters} refresh={refreshKey} onSelectAlert={onSelectAlert} />
    </div>
  );
}
