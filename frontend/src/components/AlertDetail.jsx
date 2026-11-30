import { useEffect, useRef, useState } from 'react';
import { fetchAlertDetail, updateAlertStatus } from '../services/api';
import SeverityBadge from './SeverityBadge';
import AlertStatusBadge from './AlertStatusBadge';
import { categoryMeaning, confidenceText, endpoint, formatTime, sourceName } from './investigation';

const methodNames = { model: 'Machine learning model', heuristic: 'Detection rule', demo: 'Simulated demo' };

export default function AlertDetail({ id, refreshKey, onClose, onStatusChange }) {
  const title = useRef(null);
  const [alert, setAlert] = useState(null);
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');

  useEffect(() => {
    title.current?.focus();
  }, [id]);

  useEffect(() => {
    let active = true;
    fetchAlertDetail(id).then(result => {
      if (active) {
        setAlert(result);
        setFailed(false);
      }
    }).catch(() => {
      if (active) setFailed(true);
    });
    return () => { active = false; };
  }, [id, attempt, refreshKey]);

  async function changeStatus(status) {
    setSaving(true);
    setSaveError('');
    try {
      const updated = await updateAlertStatus(id, status);
      setAlert(updated);
      onStatusChange();
    } catch {
      setSaveError('Could not save the status. Try again.');
    } finally {
      setSaving(false);
    }
  }

  const facts = alert ? [
    ['Event time', formatTime(alert.timestamp)],
    ['Data source', sourceName(alert.source)],
    ['Source endpoint', endpoint(alert.source_ip, alert.source_port)],
    ['Destination endpoint', endpoint(alert.destination_ip, alert.destination_port)],
    ['Protocol', alert.protocol || 'Unavailable'],
    ['Detection method', [methodNames[alert.detection_method] || 'Unrecorded', alert.model_used].filter(Boolean).join(' · ')],
    ['Model confidence', confidenceText(alert)],
    ['Threat score', alert.threat_score == null ? 'Unavailable' : `${alert.threat_score} / 100`],
  ] : [];

  return (
    <section aria-labelledby="alert-detail-title" className="glass-panel rounded-xl border-l-2 border-l-indigo-400 p-5 sm:p-6">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="mb-1 text-xs text-slate-400">Alert #{id}</p>
          <h2 id="alert-detail-title" ref={title} tabIndex={-1} className="text-xl font-semibold text-slate-100 outline-none">
            {alert?.attack_type || 'Alert details'}
          </h2>
        </div>
        <button onClick={onClose} className="rounded-lg border border-slate-700 px-3 py-1.5 text-sm text-slate-300 hover:bg-slate-800">Close details</button>
      </div>
      {failed ? <p role="alert" className="mt-4 text-sm text-rose-300">Could not load this alert. <button onClick={() => { setFailed(false); setAttempt(attempt + 1); }} className="underline">Retry</button></p>
        : !alert ? <p role="status" className="mt-4 text-sm text-slate-400">Loading alert details…</p>
        : <>
          <div className="mt-3 flex flex-wrap gap-2"><SeverityBadge severity={alert.severity} /><AlertStatusBadge status={alert.status} /></div>
          <p className="mt-3 max-w-3xl text-sm leading-relaxed text-slate-300">{categoryMeaning(alert.attack_type)}</p>
          <dl className="my-5 grid gap-x-5 gap-y-4 rounded-lg border border-slate-800 bg-slate-950/40 p-4 text-sm sm:grid-cols-2 xl:grid-cols-4">
            {facts.map(([name, value]) => <div key={name} className="min-w-0">
              <dt className="text-xs text-slate-400">{name}</dt>
              <dd className="mt-1 break-words font-medium text-slate-100">{value}</dd>
            </div>)}
          </dl>
          <h3 className="font-semibold text-slate-100">Evidence for this alert</h3>
          {alert.source === 'demo' && <p className="mt-2 text-sm text-amber-200">This event was generated for a demonstration.</p>}
          {(alert.source === 'legacy' || !alert.source) && <p className="mt-2 text-sm text-amber-200">This historical record has unknown provenance.</p>}
          {alert.evidence?.length > 0
            ? <ul className="mt-2 list-disc space-y-1 pl-5 text-sm leading-relaxed text-slate-300">{alert.evidence.map((item, index) => <li key={index}>{item}</li>)}</ul>
            : <p className="mt-2 text-sm text-slate-400">No supporting measurements were saved with this alert.</p>}
          <div className="mt-5 border-t border-slate-800 pt-4">
            <label className="flex flex-wrap items-center gap-3 text-sm text-slate-300">
              Triage status
              <select value={alert.status} disabled={saving} onChange={e => changeStatus(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-slate-100 disabled:opacity-60">
                {['New', 'Investigating', 'Resolved', 'False Positive'].map(status => <option key={status}>{status}</option>)}
              </select>
              {saving && <span role="status">Saving…</span>}
            </label>
            {saveError && <p role="alert" className="mt-2 text-sm text-rose-300">{saveError}</p>}
          </div>
        </>}
    </section>
  );
}
