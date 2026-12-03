import React from "react";
import {
  Activity,
  AlertTriangle,
  Globe2,
  Link2,
  Mail,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
} from "lucide-react";
import { ThreatMap } from "./ThreatMap";
import { ClassificationBadge, RiskScorePill } from "./Badge";

function StatCard({ title, value, subtitle, icon: Icon, accent = "cyan" }) {
  const accentMap = {
    cyan: "text-cyan-400 bg-cyan-500/10 border-cyan-500/25",
    rose: "text-rose-400 bg-rose-500/10 border-rose-500/25",
    amber: "text-amber-300 bg-amber-500/10 border-amber-500/25",
    emerald: "text-emerald-400 bg-emerald-500/10 border-emerald-500/25",
  };
  return (
    <div className="bg-slate-900/75 border border-slate-800/90 rounded-2xl p-5 hover:border-cyan-500/35 transition">
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{title}</p>
          <p className="text-3xl font-extrabold text-white mt-2 tracking-tight">{value}</p>
          {subtitle && <p className="text-xs text-slate-400 mt-1">{subtitle}</p>}
        </div>
        <div className={`p-3 rounded-xl border ${accentMap[accent]}`}>
          <Icon className="w-5 h-5" />
        </div>
      </div>
    </div>
  );
}

export function DashboardView({ stats, emails, markers, onSelectEmail }) {
  const recentEmails = emails.slice(0, 6);

  return (
    <div className="space-y-6">
      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatCard
          title="Emails Analyzed"
          value={stats?.total_emails ?? 0}
          subtitle={`${stats?.safe_count ?? 0} verified safe`}
          icon={Mail}
          accent="cyan"
        />
        <StatCard
          title="Malicious Threats"
          value={stats?.malicious_count ?? 0}
          subtitle={`${stats?.suspicious_count ?? 0} suspicious warnings`}
          icon={ShieldAlert}
          accent="rose"
        />
        <StatCard
          title="Average Risk Score"
          value={`${stats?.avg_risk_score ?? 0}/100`}
          subtitle="AI + Forensic ensemble"
          icon={Activity}
          accent="amber"
        />
        <StatCard
          title="Threat Origins & Links"
          value={`${stats?.unique_countries ?? 0} Countries`}
          subtitle={`${stats?.malicious_urls_total ?? 0} flagged URLs`}
          icon={Globe2}
          accent="emerald"
        />
      </div>

      {/* Main Grid: Map + Classification Breakdown */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="xl:col-span-2 bg-slate-900/75 border border-slate-800/90 rounded-2xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <Globe2 className="w-4 h-4 text-cyan-400" />
                Live Sender Geolocation & Hop Intelligence Map
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Origin IPs and multi-hop Received relay paths plotted via GeoIP intelligence
              </p>
            </div>
            <span className="text-xs font-mono text-cyan-300 bg-cyan-500/10 border border-cyan-500/30 px-2.5 py-1 rounded-full">
              {markers.length} Active Traces
            </span>
          </div>
          <ThreatMap markers={markers} height="360px" onSelectEmail={onSelectEmail} />
        </div>

        {/* Threat Distribution & Country Stats */}
        <div className="bg-slate-900/75 border border-slate-800/90 rounded-2xl p-5 flex flex-col justify-between space-y-5">
          <div>
            <h2 className="text-base font-bold text-white flex items-center gap-2">
              <TrendingUp className="w-4 h-4 text-cyan-400" />
              Threat Distribution
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">AI classification breakdown</p>

            <div className="mt-4 space-y-3">
              {(stats?.classification_breakdown || []).map((item) => {
                const total = Math.max(1, stats?.total_emails || 1);
                const pct = Math.round((item.value / total) * 100);
                return (
                  <div key={item.name} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-slate-200">{item.name}</span>
                      <span className="font-mono text-slate-400">
                        {item.value} ({pct}%)
                      </span>
                    </div>
                    <div className="h-2 bg-slate-800 rounded-full overflow-hidden">
                      <div
                        className="h-full rounded-full transition-all duration-500"
                        style={{ width: `${pct}%`, backgroundColor: item.color }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="border-t border-slate-800 pt-4">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">
              Top Origin Countries
            </h3>
            <div className="space-y-2">
              {(stats?.top_countries || []).length === 0 ? (
                <p className="text-xs text-slate-500">No geolocation records yet.</p>
              ) : (
                stats.top_countries.map((c) => (
                  <div
                    key={c.country}
                    className="flex items-center justify-between text-xs bg-slate-950/60 border border-slate-800/80 rounded-lg px-3 py-2"
                  >
                    <span className="text-slate-200 font-medium">{c.country}</span>
                    <span className="font-mono text-cyan-400 font-semibold">{c.count} email(s)</span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Recent Threat Feed */}
      <div className="bg-slate-900/75 border border-slate-800/90 rounded-2xl p-5">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="text-base font-bold text-white">Recent Forensic Detections</h2>
            <p className="text-xs text-slate-400">Click any email to open its full AI explanation, URL check & PDF report</p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3.5">
          {recentEmails.map((em) => (
            <button
              key={em.id}
              type="button"
              onClick={() => onSelectEmail(em.id)}
              className="text-left bg-slate-950/70 hover:bg-slate-950 border border-slate-800 hover:border-cyan-500/45 rounded-xl p-4 transition group cursor-pointer"
            >
              <div className="flex items-center justify-between gap-2 mb-2">
                <ClassificationBadge classification={em.classification} />
                <RiskScorePill score={em.risk_score} />
              </div>
              <p className="text-sm font-semibold text-white group-hover:text-cyan-300 transition line-clamp-1">
                {em.subject}
              </p>
              <p className="text-xs text-slate-400 mt-1 truncate">{em.sender}</p>
              <div className="flex items-center justify-between mt-3 pt-2.5 border-t border-slate-800/80 text-[11px] text-slate-400">
                <span className="flex items-center gap-1 text-cyan-300/90">
                  <Globe2 className="w-3 h-3" />
                  {em.origin_city}, {em.origin_country}
                </span>
                <span className="flex items-center gap-2">
                  <span className="flex items-center gap-1">
                    <Link2 className="w-3 h-3" /> {em.url_count}
                  </span>
                </span>
              </div>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
