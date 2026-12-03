import React, { useCallback, useEffect, useState } from "react";
import {
  Bell,
  Globe2,
  Inbox,
  LayoutDashboard,
  Plus,
  Radio,
  Settings,
  Shield,
  ShieldAlert,
  Zap,
} from "lucide-react";
import { api } from "./api";
import { DashboardView } from "./components/DashboardView";
import { EmailInboxView } from "./components/EmailInboxView";
import { ThreatMap } from "./components/ThreatMap";
import { ForensicDetailModal } from "./components/ForensicDetailModal";
import { AnalyzeModal } from "./components/AnalyzeModal";
import { SettingsView } from "./components/SettingsView";

export default function App() {
  const [activeTab, setActiveTab] = useState("dashboard");
  const [stats, setStats] = useState(null);
  const [emails, setEmails] = useState([]);
  const [markers, setMarkers] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [filter, setFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [selectedEmail, setSelectedEmail] = useState(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [analyzeOpen, setAnalyzeOpen] = useState(false);
  const [alertsOpen, setAlertsOpen] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [toast, setToast] = useState(null);
  const [simulating, setSimulating] = useState(false);

  const loadAll = useCallback(async () => {
    try {
      const [s, e, m, a] = await Promise.all([
        api.getStats(),
        api.getEmails({ classification: filter, search }),
        api.getMapMarkers(),
        api.getAlerts(),
      ]);
      setStats(s);
      setEmails(e);
      setMarkers(m);
      setAlerts(a);
    } catch (err) {
      console.error("Failed to fetch dashboard data:", err);
    }
  }, [filter, search]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  // WebSocket real-time alerts
  useEffect(() => {
    const apiBase = (import.meta.env.VITE_API_BASE || "").replace(/\/+$/, "");
    let wsUrl;
    if (apiBase) {
      const wsBase = apiBase.replace(/^https:/i, "wss:").replace(/^http:/i, "ws:");
      wsUrl = `${wsBase}/ws/alerts`;
    } else {
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      wsUrl = `${proto}//${window.location.host}/ws/alerts`;
    }
    let ws;
    let reconnectTimer;

    const connect = () => {
      ws = new WebSocket(wsUrl);
      ws.onopen = () => setWsConnected(true);
      ws.onclose = () => {
        setWsConnected(false);
        reconnectTimer = setTimeout(connect, 4000);
      };
      ws.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          if (data.type === "email_analyzed") {
            loadAll();
            if (data.alert) {
              setToast(data.alert);
              setTimeout(() => setToast(null), 6000);
            }
          }
        } catch {
          // ignore malformed messages
        }
      };
    };

    connect();
    return () => {
      clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, [loadAll]);

  const handleSelectEmail = async (id) => {
    setLoadingDetail(true);
    setSelectedEmail({});
    try {
      const detail = await api.getEmailDetail(id);
      setSelectedEmail(detail);
    } catch (err) {
      console.error(err);
      setSelectedEmail(null);
    } finally {
      setLoadingDetail(false);
    }
  };

  const handleDeleteEmail = async (id) => {
    await api.deleteEmail(id);
    if (selectedEmail?.id === id) setSelectedEmail(null);
    loadAll();
  };

  const handleSimulate = async () => {
    setSimulating(true);
    try {
      const detail = await api.simulateIncoming();
      await loadAll();
      setSelectedEmail(detail);
    } finally {
      setSimulating(false);
    }
  };

  const handleMarkAllRead = async () => {
    await api.markAllAlertsRead();
    loadAll();
  };

  const unreadCount = alerts.filter((a) => !a.is_read).length;

  return (
    <div className="min-h-screen bg-[#060d1f] text-slate-100 flex flex-col">
      {/* Top Navbar */}
      <header className="sticky top-0 z-50 bg-[#060d1f]/90 backdrop-blur-md border-b border-slate-800/90">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-cyan-400 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
              <Shield className="w-5 h-5 text-slate-950 stroke-[2.5]" />
            </div>
            <div>
              <h1 className="text-sm sm:text-base font-extrabold tracking-tight text-white flex items-center gap-2">
                Email Threat <span className="text-cyan-400">Detection</span>
                <span className="hidden md:inline-flex items-center gap-1 text-[10px] font-mono px-2 py-0.5 rounded-full bg-slate-900 border border-slate-700 text-slate-300">
                  <Radio className={`w-2.5 h-2.5 ${wsConnected ? "text-emerald-400" : "text-slate-500"}`} />
                  {wsConnected ? "LIVE STREAM" : "RECONNECTING"}
                </span>
              </h1>
              <p className="text-[11px] text-slate-400 hidden sm:block">
                AI-Powered Geolocation & Digital Forensics Platform
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleSimulate}
              disabled={simulating}
              className="px-3 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-semibold text-amber-300 inline-flex items-center gap-1.5 transition cursor-pointer disabled:opacity-50"
            >
              <Zap className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">{simulating ? "Simulating..." : "Simulate Threat"}</span>
            </button>

            <button
              type="button"
              onClick={() => setAnalyzeOpen(true)}
              className="px-3.5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-bold inline-flex items-center gap-1.5 transition shadow-lg shadow-cyan-500/20 cursor-pointer"
            >
              <Plus className="w-4 h-4" />
              Analyze Email
            </button>

            {/* Alerts Bell */}
            <div className="relative">
              <button
                type="button"
                onClick={() => setAlertsOpen((v) => !v)}
                className="p-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 relative cursor-pointer"
              >
                <Bell className="w-4 h-4" />
                {unreadCount > 0 && (
                  <span className="absolute -top-1 -right-1 w-4 h-4 rounded-full bg-rose-500 text-white text-[10px] font-bold flex items-center justify-center">
                    {unreadCount}
                  </span>
                )}
              </button>

              {alertsOpen && (
                <div className="absolute right-0 mt-2 w-80 sm:w-96 bg-[#0b1630] border border-slate-700 rounded-2xl shadow-2xl p-4 z-50">
                  <div className="flex items-center justify-between mb-3">
                    <span className="text-xs font-bold uppercase tracking-wider text-white">
                      Security Push Alerts
                    </span>
                    <button
                      type="button"
                      onClick={handleMarkAllRead}
                      className="text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
                    >
                      Mark all read
                    </button>
                  </div>
                  <div className="space-y-2 max-h-72 overflow-y-auto">
                    {alerts.length === 0 ? (
                      <p className="text-xs text-slate-500 py-4 text-center">No alerts generated.</p>
                    ) : (
                      alerts.map((al) => (
                        <button
                          key={al.id}
                          type="button"
                          onClick={() => {
                            setAlertsOpen(false);
                            handleSelectEmail(al.email_id);
                          }}
                          className={`w-full text-left p-2.5 rounded-xl border text-xs transition cursor-pointer ${
                            al.is_read
                              ? "bg-slate-950/50 border-slate-800 text-slate-400"
                              : "bg-rose-500/10 border-rose-500/35 text-slate-100"
                          }`}
                        >
                          <p className="font-semibold flex items-center gap-1.5">
                            <ShieldAlert className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                            {al.title}
                          </p>
                          <p className="text-[11px] opacity-80 mt-0.5 line-clamp-2">{al.message}</p>
                        </button>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Sub-Nav Tabs */}
        <div className="max-w-7xl mx-auto px-4 sm:px-6 flex items-center gap-2 overflow-x-auto border-t border-slate-800/60">
          {[
            { id: "dashboard", label: "SOC Overview", icon: LayoutDashboard },
            { id: "inbox", label: `Email Queue (${emails.length})`, icon: Inbox },
            { id: "map", label: "Geolocation Threat Map", icon: Globe2 },
            { id: "settings", label: "Gmail / IMAP & APIs", icon: Settings },
          ].map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`px-3.5 py-2.5 text-xs font-semibold inline-flex items-center gap-1.5 border-b-2 transition whitespace-nowrap cursor-pointer ${
                  active
                    ? "border-cyan-400 text-cyan-300"
                    : "border-transparent text-slate-400 hover:text-white"
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                {tab.label}
              </button>
            );
          })}
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6">
        {activeTab === "dashboard" && (
          <DashboardView
            stats={stats}
            emails={emails}
            markers={markers}
            onSelectEmail={handleSelectEmail}
          />
        )}

        {activeTab === "inbox" && (
          <EmailInboxView
            emails={emails}
            filter={filter}
            setFilter={setFilter}
            search={search}
            setSearch={setSearch}
            onSelectEmail={handleSelectEmail}
            onDeleteEmail={handleDeleteEmail}
          />
        )}

        {activeTab === "map" && (
          <div className="bg-slate-900/75 border border-slate-800/90 rounded-2xl p-5 space-y-4">
            <div>
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <Globe2 className="w-4 h-4 text-cyan-400" />
                Global Email Origin & Relay Traceroute Map
              </h2>
              <p className="text-xs text-slate-400">
                Click any marker to inspect sender IP, ISP/ASN, and open its full digital forensic report
              </p>
            </div>
            <ThreatMap markers={markers} height="560px" onSelectEmail={handleSelectEmail} />
          </div>
        )}

        {activeTab === "settings" && <SettingsView onSynced={loadAll} />}
      </main>

      {/* Real-time WebSocket Toast Notification */}
      {toast && (
        <div className="fixed bottom-5 right-5 z-[1100] max-w-sm bg-[#120b1f] border border-rose-500/60 rounded-2xl p-4 shadow-2xl animate-bounce-once">
          <div className="flex items-start gap-3">
            <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
            <div className="text-xs">
              <p className="font-bold text-rose-300">{toast.title}</p>
              <p className="text-slate-300 mt-1">{toast.message}</p>
              <button
                type="button"
                onClick={() => {
                  handleSelectEmail(toast.email_id);
                  setToast(null);
                }}
                className="mt-2 text-cyan-300 font-semibold underline cursor-pointer"
              >
                Open Forensic Investigation
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modals */}
      <ForensicDetailModal
        email={loadingDetail ? null : selectedEmail}
        loading={loadingDetail}
        onClose={() => {
          setSelectedEmail(null);
          setLoadingDetail(false);
        }}
      />

      <AnalyzeModal
        open={analyzeOpen}
        onClose={() => setAnalyzeOpen(false)}
        onAnalyzed={(detail) => {
          loadAll();
          setSelectedEmail(detail);
        }}
      />
    </div>
  );
}
