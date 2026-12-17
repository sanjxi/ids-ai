import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react';
import Sidebar from './components/Sidebar';
import Navbar from './components/Navbar';
import { fetchHealth, fetchDashboard, signIn, signOut } from './services/api';
import { openMonitor } from './services/websocket';

const DashboardPage = lazy(() => import('./pages/DashboardPage'));
const TrafficPage = lazy(() => import('./pages/TrafficPage'));
const AlertsPage = lazy(() => import('./pages/AlertsPage'));
const DetectionsPage = lazy(() => import('./pages/DetectionsPage'));
const AnalyticsPage = lazy(() => import('./pages/AnalyticsPage'));
const ModelsPage = lazy(() => import('./pages/ModelsPage'));
const PcapAnalysisPage = lazy(() => import('./pages/PcapAnalysisPage'));
const SettingsPage = lazy(() => import('./pages/SettingsPage'));

export default function App() {
  const [user, setUser] = useState(null);
  const [message, setMessage] = useState('');
  const [waiting, setWaiting] = useState(false);
  const logout = useCallback(() => {
    signOut();
    setUser(null);
  }, []);
  useEffect(() => {
    window.addEventListener('ids-session-expired', logout);
    return () => window.removeEventListener('ids-session-expired', logout);
  }, [logout]);
  async function login(event) {
    event.preventDefault();
    setWaiting(true);
    setMessage('');
    try {
      setUser(await signIn(event.currentTarget.elements.apiKey.value.trim()));
    } catch (error) {
      setMessage(error.response?.status === 401 ? 'Invalid key. Check your API key and try again.' : 'Could not reach the API.');
    } finally {
      setWaiting(false);
    }
  }
  if (user) return <Workspace user={user} logout={logout} />;
  return <main className="grid min-h-screen place-items-center p-6">
    <form onSubmit={login} className="panel w-full max-w-md space-y-5 rounded-xl p-6">
      <h1 className="text-xl font-bold">AI-NIDS · Sign in</h1>
      <label className="block text-sm">API key
        <input name="apiKey" type="password" autoComplete="off" pattern="[A-Za-z0-9_\-]+" required
          className="mt-2 block w-full rounded border border-neutral-400 p-2" />
      </label>
      <p className="text-xs">Use the key issued by your administrator. Refreshing the page signs you out.</p>
      {message && <p role="alert">{message}</p>}
      <button className="primary-action w-full rounded p-2" disabled={waiting}>{waiting ? 'Signing in…' : 'Sign in'}</button>
    </form>
  </main>;
}

function Workspace({ user, logout }) {
  const [activeTab, setActiveTab] = useState('dashboard');
  const [menu, setMenu] = useState(false);
  const [health, setHealth] = useState(null);
  const [dashboard, setDashboard] = useState(null);
  const [loadError, setLoadError] = useState('');
  const [revision, setRevision] = useState(0);
  const [source, setSource] = useState('');
  const [hours, setHours] = useState('');
  const [search, setSearch] = useState('');
  const [alertFilters, setAlertFilters] = useState({});
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [session, setSession] = useState(null);
  const [notice, setNotice] = useState('');
  const socketRef = useRef(null);
  const refresh = useCallback(() => setRevision(v => v + 1), []);
  const needsDashboard = activeTab === 'dashboard' || activeTab === 'alerts';

  useEffect(() => {
    const controller = new AbortController();
    let busy = false;
    async function load() {
      if (busy) return;
      busy = true;
      try {
        const [h, data] = await Promise.all([fetchHealth(controller.signal),
          needsDashboard ? fetchDashboard({source: source || undefined, hours: hours || undefined}, controller.signal) : null]);
        if (!controller.signal.aborted) {
          setHealth(h);
          if (data) setDashboard({source, hours, data});
          setLoadError('');
        }
      } catch {
        if (!controller.signal.aborted) {
          setHealth(null);
          setLoadError('Could not refresh the dashboard. Check the local API connection and try again.');
        }
      } finally {
        busy = false;
      }
    }
    load();
    const timer = setInterval(load, 10000);
    return () => { clearInterval(timer); controller.abort(); };
  }, [source, hours, revision, needsDashboard]);

  useEffect(() => () => {
    const socket = socketRef.current;
    socketRef.current = null;
    socket?.close();
  }, []);

  function toggleMonitoring(options) {
    if (socketRef.current) {
      const socket = socketRef.current;
      // Let the backend commit the final partial window before refreshing history.
      if (socket.readyState === WebSocket.OPEN) {
        setSession(previous => previous && {...previous, stopping: true});
        socket.send('stop');
      } else {
        socketRef.current = null;
        setSession(null);
        socket.close();
      }
      return;
    }
    if (!options?.mode) return;
    setNotice('');
    let stats = {mode: options.mode, pending: true, flows: 0, alerts: 0, dropped: 0};
    setSession(stats);
    try {
      const socket = openMonitor(options, ({type, data}) => {
        if (socketRef.current !== socket) return;
        if (type === 'MONITOR_STATUS' && data.state === 'running') {
          stats = {...stats, pending: false};
          setSession(stats);
          if (options.mode === 'live') navigate('traffic');
        } else if (type === 'TRAFFIC_FLOW') {
          stats = {...stats, flows: stats.flows + data.batch_flow_count,
            alerts: stats.alerts + (data.batch_alert_count ?? 0), dropped: data.dropped_packets ?? 0};
          setSession(previous => previous && {...previous, ...stats});
        } else if (type === 'MONITOR_ERROR' || data.state === 'complete') {
          setNotice(data.detail);
        }
      }, event => {
        if (socketRef.current !== socket) return;
        socketRef.current = null;
        setSession(null);
        if (event.code !== 1000) setNotice(value => value || 'Monitoring disconnected. Check the local API and try again.');
        else if (!stats.pending) {
          const label = options.mode === 'live' ? 'Capture stopped.' : 'Demo stopped.';
          const drops = options.mode === 'live' ? ` · ${stats.dropped} dropped packets` : '';
          setNotice(value => `${value || label} ${stats.flows} flows saved · ${stats.alerts} alerts generated${drops}`);
        }
        refresh();
      });
      socketRef.current = socket;
    } catch {
      setSession(null);
      setNotice('Could not open the monitoring connection.');
    }
  }

  function navigate(page) {
    setActiveTab(page);
    setMenu(false);
    setSelectedAlert(null);
    setAlertFilters({});
    setSearch('');
  }
  function viewAlerts(attackType = '', alert = null) {
    navigate('alerts');
    setAlertFilters({initialAttackType: attackType, initialSource: source, initialHours: hours});
    setSelectedAlert(alert);
  }
  const visibleData = dashboard?.source === source && dashboard?.hours === hours ? dashboard.data : null;

  return <div className="flex min-h-screen bg-white font-sans">
    {menu && <button aria-label="Close navigation" onClick={() => setMenu(false)} className="fixed inset-0 z-20 bg-black/30 md:hidden" />}
    <div className={menu ? 'fixed inset-y-0 left-0 z-30 md:static' : 'hidden md:block'}>
      <Sidebar activeTab={activeTab} setActiveTab={navigate} isMonitoring={Boolean(session && !session.pending)} monitoringMode={session?.mode} />
    </div>
    <div className="flex min-w-0 flex-1 flex-col">
      <Navbar user={user} logout={logout} health={health} onRefresh={refresh} onOpenMenu={() => setMenu(value => !value)}
        isMonitoring={Boolean(session && !session.pending)} monitoringPending={Boolean(session?.pending)}
        monitoringMode={session?.mode} monitoringStats={session} toggleMonitoring={toggleMonitoring}
        search={search} setSearch={value => { if (activeTab !== 'traffic' && activeTab !== 'alerts') navigate('alerts'); setSearch(value); }} />
      <main className="min-w-0 flex-1 p-3 sm:p-6">
        {loadError && <p role="alert" className="mb-4 rounded-lg border border-amber-700 p-3 text-sm">{loadError} <button className="underline" onClick={refresh}>Retry</button></p>}
        {notice && <div role="status" className="mb-4 flex justify-between gap-3 rounded-lg bg-white p-3 text-sm">{notice}<button onClick={() => setNotice('')}>Dismiss</button></div>}
        <Suspense fallback={<p role="status">Loading page…</p>}>
        {activeTab === 'dashboard' && <DashboardPage data={visibleData} source={source} onSourceChange={setSource} hours={hours} onHoursChange={setHours}
          onSelectAlert={alert => viewAlerts('', alert)} setActiveTab={navigate} onViewAlerts={viewAlerts} />}
        {activeTab === 'alerts' && <AlertsPage canDelete={user.role === 'admin'} search={search} {...alertFilters} selectedAlert={selectedAlert} onSelectAlert={setSelectedAlert}
          attackTypes={dashboard?.data.known_attack_types || []} refreshKey={revision}
          sessionAlerts={session?.alerts ?? 0} onChanged={refresh} />}
        {activeTab === 'traffic' && <TrafficPage search={search} refreshKey={revision}
          liveCount={session?.mode === 'live' && !session.pending ? session.flows : null} />}
        {activeTab === 'pcap' && <PcapAnalysisPage onAnalyzed={refresh} />}
        {activeTab === 'detections' && <DetectionsPage onAnalyzed={refresh} />}
        {activeTab === 'analytics' && <AnalyticsPage key={revision} />}
        {activeTab === 'models' && <ModelsPage key={revision} />}
        {activeTab === 'settings' && <SettingsPage />}
        </Suspense>
      </main>
    </div>
  </div>;
}
