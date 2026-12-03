import React from "react";
import { ShieldAlert, ShieldCheck, AlertTriangle } from "lucide-react";

export function ClassificationBadge({ classification }) {
  const styles = {
    malicious: "bg-rose-500/15 text-rose-400 border-rose-500/40",
    suspicious: "bg-amber-500/15 text-amber-300 border-amber-500/40",
    safe: "bg-emerald-500/15 text-emerald-400 border-emerald-500/40",
  };
  const icons = {
    malicious: <ShieldAlert className="w-3.5 h-3.5" />,
    suspicious: <AlertTriangle className="w-3.5 h-3.5" />,
    safe: <ShieldCheck className="w-3.5 h-3.5" />,
  };
  const cls = styles[classification] || styles.safe;
  const icon = icons[classification] || icons.safe;
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border uppercase tracking-wide ${cls}`}>
      {icon}
      {classification}
    </span>
  );
}

export function RiskScorePill({ score }) {
  let color = "text-emerald-400 bg-emerald-500/10 border-emerald-500/30";
  let barColor = "bg-emerald-500";
  if (score >= 70) {
    color = "text-rose-400 bg-rose-500/10 border-rose-500/30";
    barColor = "bg-rose-500";
  } else if (score >= 38) {
    color = "text-amber-300 bg-amber-500/10 border-amber-500/30";
    barColor = "bg-amber-500";
  }
  return (
    <div className="flex items-center gap-2 min-w-[100px]">
      <span className={`px-2 py-0.5 rounded-md text-xs font-mono font-bold border ${color}`}>
        {score}/100
      </span>
      <div className="flex-1 h-1.5 bg-slate-800 rounded-full overflow-hidden max-w-[64px]">
        <div className={`h-full ${barColor} rounded-full transition-all`} style={{ width: `${score}%` }} />
      </div>
    </div>
  );
}

export function AuthResultBadge({ label, value }) {
  const v = (value || "none").toLowerCase();
  const style =
    v === "pass"
      ? "bg-emerald-500/15 text-emerald-400 border-emerald-500/30"
      : v === "fail" || v === "softfail"
      ? "bg-rose-500/15 text-rose-400 border-rose-500/30"
      : "bg-slate-700/40 text-slate-300 border-slate-600/50";
  return (
    <div className={`px-3 py-2 rounded-lg border ${style} flex items-center justify-between gap-3`}>
      <span className="text-xs font-medium uppercase tracking-wider opacity-80">{label}</span>
      <span className="text-xs font-mono font-bold uppercase">{v}</span>
    </div>
  );
}
