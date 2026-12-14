import { useState } from 'react';
import { Menu, Radio, RefreshCw, Search, Shield } from 'lucide-react';
import MonitoringDialog from './MonitoringDialog';

export default function Navbar({
  health, onRefresh, isMonitoring, monitoringMode, monitoringPending, monitoringStats,
  toggleMonitoring, search, setSearch, onOpenMenu,
}) {
  const [showOptions, setShowOptions] = useState(false);
  const isHealthy = health?.status === 'online';
  const activeModel = health?.model_loaded ? (health.degraded ? 'Model degraded' : health.active_model) : 'Rule engine';
  const stopLabel = monitoringMode === 'demo' ? 'Stop demo' : 'Stop capture';
  const buttonLabel = monitoringPending ? 'Cancel connection' : isMonitoring ? stopLabel : 'Start monitoring';

  return (
    <header className="sticky top-0 z-20 flex flex-wrap items-center gap-2 border-b border-slate-800 bg-[#0b0f17]/95 px-3 py-3 backdrop-blur-md sm:flex-nowrap sm:gap-3 lg:px-6">
      {onOpenMenu && <button onClick={onOpenMenu} aria-label="Open navigation"
        className="rounded p-1.5 text-slate-300 hover:bg-slate-800 md:hidden"><Menu size={19} /></button>}
      <label className="relative min-w-[9rem] flex-1 sm:max-w-80">
        <span className="sr-only">Search alerts by IP or attack type</span>
        <Search size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
        <input type="search" value={search} onChange={(e) => setSearch(e.target.value)}
          placeholder="Search IP or attack type"
          className="w-full rounded-lg border border-slate-700 bg-slate-900/80 py-2 pl-9 pr-2 text-xs text-slate-200 placeholder-slate-500 focus:border-cyan-500 focus:outline-none sm:text-sm" />
      </label>
      <div className="ml-auto flex items-center gap-2">
        {isMonitoring && monitoringStats && (
          <span className="hidden text-right text-xs text-slate-300 lg:block">
            {monitoringStats.flows || 0} session flows
            {!!monitoringStats.dropped && <span className="block text-amber-300">{monitoringStats.dropped} dropped packets</span>}
          </span>
        )}
        <button type="button" onClick={() => isMonitoring || monitoringPending ? toggleMonitoring() : setShowOptions(true)}
          className={`flex items-center gap-2 whitespace-nowrap rounded-lg border px-3 py-2 text-xs font-semibold ${isMonitoring ? 'border-emerald-600/60 bg-emerald-900/30 text-emerald-200' : 'border-slate-600 bg-slate-800 text-slate-100 hover:bg-slate-700'}`}>
          <Radio size={15} />{buttonLabel}
        </button>
        <button type="button" onClick={onRefresh} title="Refresh data" aria-label="Refresh data"
          className="rounded p-2 text-slate-400 hover:bg-slate-800 hover:text-white"><RefreshCw size={16} /></button>
        <span className="hidden items-center gap-1.5 rounded-lg border border-slate-800 px-2 py-1 text-xs text-slate-300 xl:inline-flex">
          <Shield size={14} className="text-cyan-400" />{isHealthy ? activeModel : 'Model unavailable'}
        </span>
        <span role="status" className={`inline-flex items-center gap-1.5 text-xs font-semibold ${isHealthy ? 'text-emerald-300' : 'text-amber-300'}`}>
          <span className="h-2 w-2 rounded-full bg-current" />{isHealthy ? 'Online' : 'Offline'}
        </span>
      </div>
      {showOptions && <MonitoringDialog onClose={() => setShowOptions(false)} onStart={toggleMonitoring} />}
    </header>
  );
}
