import { useEffect, useRef, useState } from 'react';
import { Radio, X } from 'lucide-react';
import api from '../services/api';

export default function MonitoringDialog({ onClose, onStart }) {
  const dialog = useRef(null);
  const [mode, setMode] = useState('live');
  const [adapters, setAdapters] = useState([]);
  const [selected, setSelected] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    const modal = dialog.current;
    modal.showModal();
    const request = new AbortController();
    api.get('/monitoring/interfaces', { signal: request.signal }).then(({ data }) => {
      setAdapters(data.interfaces);
    }).catch((err) => {
      if (!request.signal.aborted) {
        setError(err.response?.data?.detail || 'Unable to list network interfaces. Check that the local API is online.');
      }
    }).finally(() => {
      if (!request.signal.aborted) setLoading(false);
    });
    return () => {
      request.abort();
      modal.close();
    };
  }, []);

  return (
    <dialog ref={dialog} onCancel={onClose} aria-labelledby="monitor-title"
      className="fixed inset-0 m-auto w-[min(28rem,92vw)] rounded-2xl border border-slate-700 bg-[#111923] p-0 text-slate-100 shadow-2xl backdrop:bg-black/65">
      <form className="space-y-5 p-6" onSubmit={(event) => {
        event.preventDefault();
        if (mode === 'live' && !selected) return;
        onStart(mode === 'live' ? { mode, interface: selected } : { mode });
        onClose();
      }}>
        <div className="flex items-center justify-between gap-3">
          <h2 id="monitor-title" className="text-lg font-semibold">Start monitoring</h2>
          <button type="button" aria-label="Close monitoring options" onClick={onClose}
            className="rounded p-1 text-slate-400 hover:text-white"><X size={18} /></button>
        </div>
        <fieldset className="space-y-2">
          <legend className="mb-2 text-sm font-medium text-slate-300">Traffic source</legend>
          {[
            ['live', 'Local interface', 'Passively observe IP traffic visible to a network adapter.'],
            ['demo', 'Simulated traffic', 'Generate sample flow records to explore detections.'],
          ].map(([key, title, description]) => (
            <label key={key} className={`flex cursor-pointer gap-3 rounded-lg border p-3 ${mode === key ? 'border-cyan-500/70 bg-cyan-500/5' : 'border-slate-700'}`}>
              <input className="mt-1 self-start accent-cyan-400" type="radio" name="monitor-source"
                value={key} checked={mode === key} onChange={() => setMode(key)} />
              <span><span className="block text-sm font-semibold">{title}</span>
                <span className="block text-xs leading-5 text-slate-400">{description}</span></span>
            </label>
          ))}
        </fieldset>
        {mode === 'live' && (
          <div className="space-y-2">
            <label htmlFor="capture-interface" className="text-sm font-medium text-slate-300">Network interface</label>
            <select id="capture-interface" value={selected} onChange={(e) => setSelected(e.target.value)}
              disabled={loading || !adapters.length} required
              className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm disabled:opacity-70">
              <option value="">{loading ? 'Loading interfaces…' : 'Select an interface'}</option>
              {adapters.map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
            </select>
            {error && <p role="alert" className="text-xs text-amber-300">{error}</p>}
            {!loading && !error && !adapters.length && <p className="text-xs text-amber-300">No capture interfaces available.</p>}
            <p className="text-xs leading-5 text-slate-400">Flow records include addresses, ports, timing and byte counts. Packet contents are discarded.</p>
          </div>
        )}
        <div className="flex items-center justify-between gap-3 border-t border-slate-700 pt-4">
          <p className="text-xs text-slate-400">Up to 15 minutes</p>
          <button type="submit" disabled={mode === 'live' && !selected}
            className="flex items-center gap-2 rounded-lg bg-cyan-300 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-200 disabled:cursor-not-allowed disabled:opacity-40">
            <Radio size={15} />{mode === 'live' ? 'Start capture' : 'Start demo'}
          </button>
        </div>
      </form>
    </dialog>
  );
}
