import SeverityBadge from './SeverityBadge';
import AlertStatusBadge from './AlertStatusBadge';
import { endpoint, formatTime, sourceName } from './investigation';

export default function AlertTable({ alerts, onSelectAlert, emptyMessage }) {
  if (!alerts.length) return <p className="p-6 text-sm text-slate-400">{emptyMessage}</p>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[720px] text-left text-xs">
        <thead className="border-y border-slate-800 bg-slate-900/60 text-slate-400">
          <tr>
            {['Reported attack', 'Event time', 'Source → destination', 'Severity', 'Status'].map(label =>
              <th key={label} scope="col" className="px-4 py-2.5 font-medium">{label}</th>)}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800/70">
          {alerts.map(alert => (
            <tr key={alert.id} className="align-top hover:bg-slate-800/30">
              <td className="px-4 py-3">
                <button onClick={() => onSelectAlert(alert)} aria-label={`Inspect ${alert.attack_type} alert #${alert.id}`}
                  className="rounded font-semibold text-indigo-300 underline decoration-indigo-400/50 underline-offset-4 hover:text-indigo-200 focus-visible:outline-indigo-400">
                  {alert.attack_type}
                </button>
                <p className="mt-1.5 text-slate-400">{sourceName(alert.source)}</p>
              </td>
              <td className="max-w-44 px-4 py-3 text-slate-300">{formatTime(alert.timestamp)}</td>
              <td className="px-4 py-3 font-mono text-slate-300">
                <div>{endpoint(alert.source_ip, alert.source_port)}</div>
                <div className="mt-1 text-slate-400">→ {endpoint(alert.destination_ip, alert.destination_port)} {alert.protocol}</div>
              </td>
              <td className="px-4 py-3"><SeverityBadge severity={alert.severity} /></td>
              <td className="px-4 py-3"><AlertStatusBadge status={alert.status} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
