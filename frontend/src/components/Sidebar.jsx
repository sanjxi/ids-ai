import React from 'react';
import { 
  ShieldAlert, 
  LayoutDashboard, 
  Activity, 
  AlertTriangle, 
  Radar, 
  BarChart3, 
  Cpu, 
  FileSearch, 
  Settings
} from 'lucide-react';

export default function Sidebar({ activeTab, setActiveTab, isMonitoring, monitoringMode }) {
  const navItems = [
    { id: 'dashboard', label: 'SOC Dashboard', icon: LayoutDashboard },
    { id: 'traffic', label: 'Network Traffic', icon: Activity },
    { id: 'alerts', label: 'Attack investigations', icon: AlertTriangle },
    { id: 'detections', label: 'ML Detections', icon: Radar },
    { id: 'analytics', label: 'Threat Analytics', icon: BarChart3 },
    { id: 'models', label: 'ML Models', icon: Cpu },
    { id: 'pcap', label: 'PCAP Analysis', icon: FileSearch },
    { id: 'settings', label: 'System Settings', icon: Settings },
  ];

  return (
    <aside className="w-64 bg-white border-r border-neutral-200 flex flex-col justify-between h-screen overflow-y-auto sticky top-0 z-30">
      <div>
        {/* Brand Header */}
        <div className="p-5 flex items-center gap-3 border-b border-neutral-200">
          <div className="p-2.5 rounded-xl border border-black">
            <ShieldAlert className="w-6 h-6" />
          </div>
          <div>
            <h1 className="font-bold text-lg tracking-wider">AI-NIDS</h1>
            <p className="text-xs font-medium">SOC Defense Platform</p>
          </div>
        </div>

        {/* Live Status Pill */}
        <div className="px-4 py-3 border-b border-neutral-200 bg-white">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider">Monitor</span>
            <div className="flex items-center gap-2">
              <span className={`w-2 h-2 rounded-full ${isMonitoring ? 'bg-emerald-400 animate-ping' : 'bg-neutral-400'}`}></span>
              <span className="text-xs font-semibold">
                {isMonitoring ? (monitoringMode === 'demo' ? 'SIMULATION' : 'CAPTURING') : 'IDLE'}
              </span>
            </div>
          </div>
        </div>

        {/* Navigation Items */}
        <nav className="p-3 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                aria-current={isActive ? 'page' : undefined}
                onClick={() => setActiveTab(item.id)}
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg font-medium text-sm transition-all duration-150 ${
                  isActive
                    ? 'bg-neutral-100 font-semibold ring-1 ring-inset ring-neutral-300'
                    : 'hover:bg-neutral-50'
                }`}
              >
                <Icon className="w-4 h-4" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      {/* Footer Info */}
      <div className="p-4 border-t border-neutral-200 bg-white text-xs">
        <p className="font-semibold">Authorized Lab Use Only</p>
        <p className="mt-0.5">Defensive NIDS Engine v1.0.0</p>
      </div>
    </aside>
  );
}
