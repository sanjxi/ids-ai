import { sourceNames } from './investigation';

export function SelectFilter({ label, value, onChange, options }) {
  return (
    <label className="flex min-w-0 flex-col gap-1.5 text-xs font-medium">
      {label}
      <select value={value} onChange={event => onChange(event.target.value)}
        className="rounded-lg border border-neutral-400 bg-white px-3 py-2 text-sm focus-visible:outline-black">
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
