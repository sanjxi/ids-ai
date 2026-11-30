import { sourceNames } from './investigation';

export function SelectFilter({ label, value, onChange, options }) {
  return (
    <label className="flex min-w-0 flex-col gap-1.5 text-xs font-medium text-slate-400">
      {label}
      <select value={value} onChange={event => onChange(event.target.value)}
        className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-100 focus-visible:outline-indigo-400">
        {options.map(([key, name]) => <option key={key} value={key}>{name}</option>)}
      </select>
    </label>
  );
}

export function SourceFilter({ value, onChange }) {
  return <SelectFilter label="Data source" value={value} onChange={onChange}
    options={[[ '', 'All sources' ], ...Object.entries(sourceNames)]} />;
}

export function TimeFilter({ value, onChange }) {
  return <SelectFilter label="Time range" value={value} onChange={onChange}
    options={[[ '', 'All time' ], ['1', 'Last hour'], ['24', 'Last 24 hours'], ['168', 'Last 7 days']]} />;
}
