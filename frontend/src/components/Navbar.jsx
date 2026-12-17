import { useState } from 'react';
import { Menu, Radio, RefreshCw, Search, Shield } from 'lucide-react';
import MonitoringDialog from './MonitoringDialog';

export default function Navbar({
  user, logout,
  health, onRefresh, isMonitoring, monitoringMode, monitoringPending, monitoringStats,
  toggleMonitoring, search, setSearch, onOpenMenu,
}) {
  const [showOptions, setShowOptions] = useState(false);
  const isHealthy = health?.status === 'online';
  const activeModel = health?.model_loaded ? (health.degraded ? 'Model degraded' : health.active_model) : 'Rule engine';
  const stopLabel = monitoringMode === 'demo' ? 'Stop demo' : 'Stop capture';
  const buttonLabel = monitoringStats?.stopping ? 'Stopping…' : monitoringPending ? 'Cancel connection' : isMonitoring ? stopLabel : 'Start monitoring';

  return (
    <header className="sticky top-0 z-20 flex flex-wrap items-center gap-2 border-b border-neutral-200 bg-white px-3 py-3 sm:flex-nowrap sm:gap-3 lg:px-6">
      {onOpenMenu && <button onClick={onOpenMenu} aria-label="Open navigation"
        className="rounded p-1.5 hover:bg-neutral-100 md:hidden"><Menu size={19} /></button>}
      <label className="relative min-w-[9rem] flex-1 sm:max-w-80">
        <span className="sr-only">Search alerts by IP or attack type</span>
        <Search size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2" />
        <input type="search" value={search} onChange={(e) => setSearch(e.target.value)}
          placeholder="Search IP or attack type"
          className="w-full rounded-lg border border-neutral-400 bg-white py-2 pl-9 pr-2 text-xs focus:border-black sm:text-sm" />
      </label>
      <div className="ml-auto flex flex-wrap items-center gap-2">
        <button type="button" className="text-xs underline" onClick={logout} title={user.name}>Sign out · {user.role}</button>
        {isMonitoring && monitoringStats && (
          <span className="hidden text-right text-xs lg:block">
            <span>{monitoringStats.flows || 0} session flows</span>
            <span className="block">{monitoringStats.alerts} alerts generated</span>
            {!!monitoringStats.dropped && <span className="block">{monitoringStats.dropped} dropped packets</span>}
          </span>
        )}
        <button type="button" disabled={monitoringStats?.stopping} onClick={() => isMonitoring || monitoringPending ? toggleMonitoring() : setShowOptions(true)}
          className={`flex items-center gap-2 whitespace-nowrap rounded-lg border px-3 py-2 text-xs font-semibold ${isMonitoring ? 'border-emerald-600 bg-emerald-50' : 'border-black bg-white hover:bg-neutral-100'}`}>
          <Radio size={15} />{buttonLabel}
        </button>
        <button type="button" onClick={onRefresh} title="Refresh data" aria-label="Refresh data"
          className="rounded p-2 hover:bg-neutral-100"><RefreshCw size={16} /></button>
        <span className="hidden items-center gap-1.5 rounded-lg border border-neutral-200 px-2 py-1 text-xs xl:inline-flex">
          <Shield size={14} />{isHealthy ? activeModel : 'Model unavailable'}
        </span>
        <span role="status" className="inline-flex items-center gap-1.5 text-xs font-semibold">
          <span className={`h-2 w-2 rounded-full ${isHealthy ? 'bg-emerald-600' : 'bg-amber-500'}`} />{isHealthy ? 'Online' : 'Offline'}
        </span>
      </div>
      {showOptions && <MonitoringDialog onClose={() => setShowOptions(false)} onStart={toggleMonitoring} />}
    </header>
  );
}
