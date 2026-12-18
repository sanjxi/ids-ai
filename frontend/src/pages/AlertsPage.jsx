import { useEffect, useMemo, useRef, useState } from 'react';
import { Trash2 } from 'lucide-react';
import { deleteAlert, deleteMatchingAlerts, downloadCsv, fetchAlerts, previewAlertDeletion } from '../services/api';
import AlertDetail from '../components/AlertDetail';
import AlertTable from '../components/AlertTable';
import { SelectFilter, SourceFilter, TimeFilter } from '../components/InvestigationFilters';

const pageSize = 25;
const statuses = ['New', 'Investigating', 'Resolved', 'False Positive'];
const severities = ['Critical', 'High', 'Medium', 'Low', 'Normal'];

function filterOptions(allLabel, values) {
  return [['', allLabel], ...values.map(value => [value, value])];
}

function ConfirmDeletion({ pending, filtered, deleting, onCancel, onConfirm }) {
  const dialog = useRef(null);
  useEffect(() => {
    const element = dialog.current;
    element.showModal();
    return () => element.close();
  }, []);

  const { alert, preview } = pending;
  const count = alert ? 1 : preview.count;
  const quantity = `${count.toLocaleString()} ${count === 1 ? 'alert' : 'alerts'}`;
  return <dialog ref={dialog} aria-labelledby="delete-alert-title" aria-describedby="delete-alert-scope"
    onCancel={event => { event.preventDefault(); if (!deleting) onCancel(); }}
    className="fixed inset-0 m-auto w-[min(28rem,92vw)] space-y-4 rounded-2xl border border-neutral-300 bg-white p-6 shadow-xl backdrop:bg-black/30">
    <h2 id="delete-alert-title" className="text-lg font-semibold">
      {alert ? `Delete alert #${alert.id}?` : `Delete ${filtered ? '' : 'all '}${quantity}?`}
    </h2>
    <p id="delete-alert-scope" className="text-sm leading-6">
      {alert ? `${alert.attack_type} · ${alert.source_ip} → ${alert.destination_ip}.`
        : filtered ? 'This removes the alerts matching your current filters and search across all pages.'
          : 'This removes alerts from every source and page.'}
      {' '}Traffic flow history is kept. This action cannot be undone.
    </p>
    <div className="flex justify-end gap-3 text-sm">
      <button type="button" disabled={deleting} onClick={onCancel}
        className="rounded-lg border border-neutral-400 px-3 py-2 hover:bg-neutral-100">Cancel</button>
      <button type="button" disabled={deleting} onClick={onConfirm}
        className="rounded-lg border border-rose-700 px-3 py-2 font-semibold hover:bg-rose-50 disabled:opacity-50">
        {deleting ? 'Deleting…' : `Delete ${quantity}`}
      </button>
    </div>
  </dialog>;
}

function AlertResults({ canDelete, source, hours, severity, status, attackType, search, refresh, onSelectAlert, selectedId, onChanged }) {
  const [page, setPage] = useState(1);
  const [result, setResult] = useState(null);
  const [failed, setFailed] = useState(false);
  const [retry, setRetry] = useState(0);
  const [pending, setPending] = useState(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [deleteError, setDeleteError] = useState('');
  const filters = useMemo(() => ({
    source: source || undefined, hours: hours || undefined, severity, status, attack_type: attackType, search,
  }), [source, hours, severity, status, attackType, search]);

  async function previewMatches() {
    setBusy(true);
    setMessage('');
    setDeleteError('');
    try {
      const preview = await previewAlertDeletion(filters);
      if (preview.count) setPending({preview});
      else setMessage('No alerts match these filters anymore.');
    } catch {
      setDeleteError('Could not check matching alerts. Please try again.');
    } finally {
      setBusy(false);
    }
  }

  async function confirmDeletion() {
    setBusy(true);
    setMessage('');
    setDeleteError('');
    try {
      const {alert, preview} = pending;
      const response = alert ? await deleteAlert(alert) : await deleteMatchingAlerts(filters, preview, selectedId);
      if (alert ? alert.id === selectedId : response.selected_deleted) onSelectAlert(null);
      if (!alert) setPage(1);
      setResult(null);
      setMessage(`Deleted ${response.deleted.toLocaleString()} ${response.deleted === 1 ? 'alert' : 'alerts'}.`);
      onChanged();
    } catch (error) {
      const detail = error.response?.data?.detail;
      setDeleteError(typeof detail === 'string' ? detail : 'Could not confirm deletion. Check the refreshed list.');
    } finally {
      setPending(null);
      setBusy(false);
    }
  }

  useEffect(() => {
    if (pending || busy) return;
    const controller = new AbortController();
    let nextPoll;
    async function load() {
      try {
        const response = await fetchAlerts({...filters, page, limit: pageSize}, controller.signal);
        if (controller.signal.aborted) return;
        if (page > response.total_pages) {
          setPage(response.total_pages);
          return;
        }
        setResult(response);
        setFailed(false);
      } catch {
        if (!controller.signal.aborted) setFailed(true);
      } finally {
        if (!controller.signal.aborted) nextPoll = setTimeout(load, 15000);
      }
    }
    load();
    return () => {
      controller.abort();
      clearTimeout(nextPoll);
    };
  }, [filters, page, refresh, retry, pending, busy]);

  function goToPage(number) {
    setResult(null);
    setFailed(false);
    setPage(number);
  }

  return <section aria-label="Filtered alert list" className="panel overflow-hidden rounded-xl">
    <div className="flex flex-wrap items-center gap-3 p-4">
      <h2 className="font-semibold">Matching alerts</h2>
      <button type="button" className="text-sm underline" disabled={busy || failed || !result?.total}
        onClick={() => {
          setMessage('');
          downloadCsv('/alerts/export.csv', 'alerts.csv', filters).catch(() => setMessage('Could not export matching alerts.'));
        }}>Export CSV</button>
      {result && !failed && <span className="text-sm">{result.total.toLocaleString()} total</span>}
      {canDelete && <button type="button" onClick={previewMatches} disabled={busy || failed || !result?.total}
        className="ml-auto inline-flex items-center gap-2 rounded-lg border border-rose-700 px-3 py-1.5 text-sm hover:enabled:bg-rose-50 disabled:opacity-50">
        <Trash2 size={15} aria-hidden="true" />{busy && !pending ? 'Checking alerts…' : 'Delete matching alerts'}
      </button>}
    </div>
    {pending && <ConfirmDeletion pending={pending} filtered={Object.values(filters).some(Boolean)}
      deleting={busy} onCancel={() => setPending(null)} onConfirm={confirmDeletion} />}
    {message && <p role="status" className="px-4 pb-3 text-sm">{message}</p>}
    {deleteError && <p role="alert" className="mx-4 mb-3 text-sm">{deleteError}</p>}
    {failed ? <p role="alert" className="px-4 pb-4 text-sm">
      Could not load the alert list. <button onClick={() => setRetry(retry + 1)} className="underline">Retry</button>
    </p> : !result ? <p role="status" className="px-4 pb-4 text-sm">Loading alerts…</p>
      : <>
        <AlertTable alerts={result.items} onSelectAlert={onSelectAlert} emptyMessage="No alerts match these filters."
          deleting={busy} onDelete={canDelete ? alert => setPending({alert}) : undefined} />
        {result.total_pages > 1 && <nav aria-label="Alert list pages" className="flex items-center justify-between gap-2 border-t border-neutral-200 p-4 text-xs">
          <button disabled={page <= 1} onClick={() => goToPage(page - 1)} className="rounded border border-neutral-400 px-3 py-1.5 disabled:opacity-40">Previous</button>
          <span>Page {page} of {result.total_pages}</span>
          <button disabled={page >= result.total_pages} onClick={() => goToPage(page + 1)} className="rounded border border-neutral-400 px-3 py-1.5 disabled:opacity-40">Next</button>
        </nav>}
      </>}
  </section>;
}

export default function AlertsPage({
  search = '', selectedAlert, onSelectAlert, attackTypes = [], initialAttackType = '',
  initialSource = '', initialHours = '', refreshKey, sessionAlerts = 0, onChanged, canDelete,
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
      <h1 className="text-2xl font-bold tracking-wide">Alert investigation</h1>
      {selectedAlert?.id != null && <AlertDetail key={selectedAlert.id} id={selectedAlert.id} refreshKey={refreshKey}
        onClose={() => onSelectAlert(null)} onStatusChange={onChanged} />}
      <div className="panel flex flex-wrap items-end gap-3 rounded-xl p-4">
        <SourceFilter value={source} onChange={setSource} />
        <TimeFilter value={hours} onChange={setHours} />
        <SelectFilter label="Attack type" value={attackType} onChange={setAttackType} options={filterOptions('All attack types', categoryOptions)} />
        <SelectFilter label="Severity" value={severity} onChange={setSeverity} options={filterOptions('All severities', severities)} />
        <SelectFilter label="Status" value={status} onChange={setStatus} options={filterOptions('All statuses', statuses)} />
      </div>
      <AlertResults key={JSON.stringify(filters)} {...filters} refresh={`${refreshKey}-${sessionAlerts}`} onSelectAlert={onSelectAlert}
        selectedId={selectedAlert?.id} onChanged={onChanged} canDelete={canDelete} />
    </div>
  );
}
