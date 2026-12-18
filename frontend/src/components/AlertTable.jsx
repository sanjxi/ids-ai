import SeverityBadge from './SeverityBadge';
import AlertStatusBadge from './AlertStatusBadge';
import { endpoint, formatTime, sourceName } from './investigation';

export default function AlertTable({ alerts, onSelectAlert, emptyMessage, onDelete, deleting }) {
  if (!alerts.length) return <p className="p-6 text-sm">{emptyMessage}</p>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[720px] text-left text-xs">
        <thead className="border-y border-neutral-200">
          <tr>
            {['Reported attack', 'Event time', 'Source → destination', 'Severity', 'Status'].map(label =>
              <th key={label} scope="col" className="px-4 py-2.5 font-medium">{label}</th>)}
            {onDelete && <th scope="col" className="px-4 py-2.5 font-medium">Actions</th>}
          </tr>
        </thead>
        <tbody className="divide-y divide-neutral-200">
          {alerts.map(alert => (
            <tr key={alert.id} className="align-top hover:bg-neutral-50">
              <td className="px-4 py-3">
                <button onClick={() => onSelectAlert(alert)} aria-label={`Inspect ${alert.attack_type} alert #${alert.id}`}
                  className="rounded font-semibold underline decoration-neutral-500 underline-offset-4 hover:decoration-black focus-visible:outline-black">
                  {alert.attack_type}
                </button>
                <p className="mt-1.5">{sourceName(alert.source)} · {alert.count} {alert.count === 1 ? 'event' : 'events'}</p>
              </td>
              <td className="max-w-48 px-4 py-3">{alert.count > 1 && <div>First · {formatTime(alert.first_seen)}</div>}
                {alert.count > 1 && 'Last · '}{formatTime(alert.last_seen || alert.timestamp)}</td>
              <td className="px-4 py-3 font-mono">
                <div>{endpoint(alert.source_ip, alert.source_port)}</div>
                <div className="mt-1">→ {endpoint(alert.destination_ip, alert.destination_port)} {alert.protocol}</div>
              </td>
              <td className="px-4 py-3"><SeverityBadge severity={alert.severity} /></td>
              <td className="px-4 py-3"><AlertStatusBadge status={alert.status} /></td>
              {onDelete && <td className="px-4 py-3">
                <button type="button" disabled={deleting} aria-label={`Delete alert #${alert.id}`}
                  className="underline decoration-rose-600 underline-offset-2 disabled:opacity-50"
                  onClick={() => onDelete(alert)}>Delete</button>
              </td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
