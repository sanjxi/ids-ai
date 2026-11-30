import { useEffect, useState } from 'react';
import api from '../services/api';

export default function SettingsPage() {
  const [policy, setPolicy] = useState(null);
  const [message, setMessage] = useState('');
  const [saving, setSaving] = useState(false);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    api.get('/settings/alerts', {signal: controller.signal}).then(({data}) => setPolicy(data))
      .catch(() => { if (!controller.signal.aborted) setMessage('Could not load the saved settings.'); });
    return () => controller.abort();
  }, [attempt]);

  async function save(event) {
    event.preventDefault();
    setSaving(true);
    try {
      const {data} = await api.put('/settings/alerts', policy);
      setPolicy(data);
      setMessage('Saved. New flows will use this alert policy.');
    } catch { setMessage('Could not save the policy. Please try again.'); }
    finally { setSaving(false); }
  }
  function edit(change) { setPolicy({...policy, ...change}); setMessage(''); }
  return <section className="max-w-2xl space-y-5">
    <h1 className="text-2xl font-bold">Alert settings</h1>
    {policy ? <form className="glass-panel space-y-6 rounded-xl p-6" onSubmit={save}>
      <fieldset disabled={saving} className="space-y-6">
        <label className="flex items-center gap-3 font-medium"><input type="checkbox" checked={policy.enabled}
          onChange={e => edit({enabled: e.target.checked})} />Create alerts for flagged flows</label>
        <label className="block text-sm">Minimum threat score <strong>{policy.threshold} / 100</strong>
          <input className="mt-3 w-full accent-indigo-500" type="range" min="0" max="100" value={policy.threshold}
            onChange={e => edit({threshold: Number(e.target.value)})} /></label>
        <p className="text-sm text-slate-400">The policy applies to new captures, imports, simulations and manual predictions. All analyzed flows are saved to Network Traffic.</p>
        <button className="rounded-lg bg-indigo-600 px-4 py-2 font-medium" type="submit">{saving ? 'Saving…' : 'Save settings'}</button>
      </fieldset>
    </form> : !message && <p>Loading settings…</p>}
    {message && <p role="status" className="text-sm text-slate-300">{message} {!policy && <button className="underline" onClick={() => { setMessage(''); setAttempt(n => n + 1); }}>Retry</button>}</p>}
  </section>;
}
