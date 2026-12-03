import React from "react";
import { Download, Eye, Globe2, Link2, Paperclip, Search, Trash2 } from "lucide-react";
import { ClassificationBadge, RiskScorePill } from "./Badge";
import { api } from "../api";

export function EmailInboxView({
  emails,
  filter,
  setFilter,
  search,
  setSearch,
  onSelectEmail,
  onDeleteEmail,
}) {
  return (
    <div className="bg-slate-900/75 border border-slate-800/90 rounded-2xl p-5 space-y-4">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-bold text-white">Email Triage & Investigation Queue</h2>
          <p className="text-xs text-slate-400">
            Filter inspected emails by AI threat classification or search sender/subject
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search sender, domain, subject..."
              className="bg-slate-950 border border-slate-700/80 focus:border-cyan-500 rounded-xl pl-9 pr-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 outline-none w-60"
            />
          </div>

          <div className="flex bg-slate-950 border border-slate-800 rounded-xl p-1 text-xs">
            {["all", "malicious", "suspicious", "safe"].map((cls) => (
              <button
                key={cls}
                type="button"
                onClick={() => setFilter(cls)}
                className={`px-3 py-1 rounded-lg capitalize font-medium transition cursor-pointer ${
                  filter === cls
                    ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40"
                    : "text-slate-400 hover:text-white"
                }`}
              >
                {cls}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
              <th className="py-3 px-3">Status</th>
              <th className="py-3 px-3">Risk Score</th>
              <th className="py-3 px-3">Sender & Subject</th>
              <th className="py-3 px-3">Geolocation</th>
              <th className="py-3 px-3">Artifacts</th>
              <th className="py-3 px-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70 text-xs">
            {emails.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-10 text-center text-slate-500">
                  No emails match the current filter. Try analyzing or simulating an email.
                </td>
              </tr>
            ) : (
              emails.map((em) => (
                <tr key={em.id} className="hover:bg-slate-800/35 transition">
                  <td className="py-3 px-3 whitespace-nowrap">
                    <ClassificationBadge classification={em.classification} />
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <RiskScorePill score={em.risk_score} />
                  </td>
                  <td className="py-3 px-3 max-w-md">
                    <button
                      type="button"
                      onClick={() => onSelectEmail(em.id)}
                      className="text-left group cursor-pointer"
                    >
                      <p className="font-semibold text-slate-100 group-hover:text-cyan-300 transition line-clamp-1">
                        {em.subject}
                      </p>
                      <p className="text-[11px] text-slate-400 truncate mt-0.5">
                        {em.sender_name ? `${em.sender_name} <${em.sender}>` : em.sender}
                      </p>
                    </button>
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <div className="flex items-center gap-1.5 text-slate-300">
                      <Globe2 className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                      <span>
                        {em.origin_city}, {em.origin_country}
                      </span>
                    </div>
                    {em.origin_ip && (
                      <span className="text-[10px] font-mono text-slate-500">{em.origin_ip}</span>
                    )}
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <div className="flex items-center gap-3 text-slate-400">
                      <span className="flex items-center gap-1" title="Extracted URLs">
                        <Link2 className="w-3.5 h-3.5 text-cyan-400" />
                        {em.url_count}
                        {em.malicious_url_count > 0 && (
                          <span className="text-rose-400 font-bold">({em.malicious_url_count}!)</span>
                        )}
                      </span>
                      <span className="flex items-center gap-1" title="Attachments">
                        <Paperclip className="w-3.5 h-3.5 text-slate-400" />
                        {em.attachment_count}
                      </span>
                    </div>
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => onSelectEmail(em.id)}
                        className="px-2.5 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 font-medium inline-flex items-center gap-1 transition cursor-pointer"
                      >
                        <Eye className="w-3.5 h-3.5" /> Inspect
                      </button>
                      <a
                        href={api.getPdfReportUrl(em.id)}
                        className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition"
                        title="Download PDF Forensic Report"
                      >
                        <Download className="w-3.5 h-3.5" />
                      </a>
                      <button
                        type="button"
                        onClick={() => onDeleteEmail(em.id)}
                        className="p-1.5 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 text-rose-400 border border-rose-500/20 transition cursor-pointer"
                        title="Delete record"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
