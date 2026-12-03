import React, { useState } from "react";
import {
  Brain,
  Check,
  Copy,
  Download,
  FileCode2,
  Fingerprint,
  Globe2,
  Link2,
  Paperclip,
  ShieldAlert,
  X,
} from "lucide-react";
import { AuthResultBadge, ClassificationBadge, RiskScorePill } from "./Badge";
import { ThreatMap } from "./ThreatMap";
import { api } from "../api";

export function ForensicDetailModal({ email, loading, onClose }) {
  const [activeTab, setActiveTab] = useState("ai");
  const [copiedKey, setCopiedKey] = useState("");

  if (!email && !loading) return null;

  const copyText = (key, text) => {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(""), 1800);
  };

  const singleMapMarker =
    email && email.geolocations && email.geolocations.length > 0
      ? [
          {
            email_id: email.id,
            subject: email.subject,
            sender: email.sender,
            risk_score: email.risk_score,
            classification: email.classification,
            ip_address: email.geolocations[0].ip_address,
            country: email.geolocations[0].country,
            city: email.geolocations[0].city,
            isp: email.geolocations[0].isp,
            latitude: email.geolocations[0].latitude,
            longitude: email.geolocations[0].longitude,
            hops: email.geolocations,
          },
        ]
      : [];

  return (
    <div className="fixed inset-0 z-[1000] bg-black/75 backdrop-blur-sm flex items-center justify-center p-3 md:p-6">
      <div className="bg-[#09132a] border border-slate-700/80 rounded-2xl w-full max-w-5xl max-h-[92vh] flex flex-col shadow-2xl overflow-hidden">
        {/* Top Header */}
        <div className="px-6 py-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-slate-950/60">
          <div className="min-w-0">
            {loading ? (
              <div className="h-6 w-64 bg-slate-800 rounded animate-pulse" />
            ) : (
              <>
                <div className="flex flex-wrap items-center gap-2.5">
                  <ClassificationBadge classification={email.classification} />
                  <RiskScorePill score={email.risk_score} />
                  <span className="text-[11px] font-mono text-slate-400">
                    Evidence ID: SM-{String(email.id).padStart(5, "0")}
                  </span>
                </div>
                <h2 className="text-lg font-bold text-white mt-1.5 truncate">{email.subject}</h2>
                <p className="text-xs text-slate-400 truncate">
                  From: <span className="text-slate-200">{email.sender_name} &lt;{email.sender}&gt;</span>
                  {email.reply_to && (
                    <span className="ml-3 text-amber-300">Reply-To: {email.reply_to}</span>
                  )}
                </p>
              </>
            )}
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {email && (
              <a
                href={api.getPdfReportUrl(email.id)}
                className="px-3.5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs inline-flex items-center gap-1.5 transition"
              >
                <Download className="w-4 h-4" />
                PDF Forensic Report
              </a>
            )}
            <button
              type="button"
              onClick={onClose}
              className="p-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 transition cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="px-6 pt-3 border-b border-slate-800 flex items-center gap-2 overflow-x-auto bg-slate-900/40">
          {[
            { id: "ai", label: "Explainable AI", icon: Brain },
            { id: "urls", label: `URLs & Threat Intel (${email?.urls?.length || 0})`, icon: Link2 },
            { id: "geo", label: `IP Geolocation (${email?.geolocations?.length || 0})`, icon: Globe2 },
            { id: "forensics", label: "Digital Forensics & IOCs", icon: Fingerprint },
            { id: "raw", label: "Message & Headers", icon: FileCode2 },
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
                    : "border-transparent text-slate-400 hover:text-slate-200"
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                {tab.label}
              </button>
            );
          })}
        </div>

        {/* Tab Body */}
        <div className="p-6 overflow-y-auto space-y-5 flex-1">
          {loading || !email ? (
            <div className="py-16 text-center text-slate-400 text-sm">Loading forensic dossier...</div>
          ) : (
            <>
              {activeTab === "ai" && (
                <div className="space-y-5">
                  <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
                    <div>
                      <p className="text-xs uppercase tracking-wider text-cyan-400 font-semibold">
                        AI Executive Verdict
                      </p>
                      <p className="text-sm text-slate-100 mt-1 leading-relaxed">{email.summary}</p>
                    </div>
                    <div className="shrink-0 bg-slate-900 border border-slate-800 rounded-xl px-4 py-3 text-center">
                      <p className="text-[11px] text-slate-400 uppercase">Model Confidence</p>
                      <p className="text-xl font-extrabold text-cyan-300 font-mono">
                        {(email.ai_confidence * 100).toFixed(1)}%
                      </p>
                    </div>
                  </div>

                  <div>
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">
                      Explainable Risk Indicators
                    </h3>
                    <div className="space-y-2.5">
                      {email.ai_explanation.map((item, idx) => {
                        const positive = item.impact >= 0;
                        return (
                          <div
                            key={idx}
                            className="bg-slate-950/70 border border-slate-800 rounded-xl p-3.5 flex items-start justify-between gap-4"
                          >
                            <div>
                              <div className="flex items-center gap-2">
                                <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-slate-800 text-cyan-300">
                                  {item.category}
                                </span>
                                <span className="text-sm font-semibold text-white">
                                  {item.indicator}
                                </span>
                              </div>
                              <p className="text-xs text-slate-400 mt-1">{item.detail}</p>
                            </div>
                            <span
                              className={`font-mono text-xs font-bold px-2.5 py-1 rounded-lg shrink-0 ${
                                positive
                                  ? "bg-rose-500/15 text-rose-400 border border-rose-500/30"
                                  : "bg-emerald-500/15 text-emerald-400 border border-emerald-500/30"
                              }`}
                            >
                              {positive ? `+${item.impact}` : item.impact} pts
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                </div>
              )}

              {activeTab === "urls" && (
                <div className="space-y-3">
                  {email.urls.length === 0 ? (
                    <div className="py-12 text-center text-slate-400 text-sm bg-slate-950/50 rounded-xl border border-slate-800">
                      No external URLs extracted from this email.
                    </div>
                  ) : (
                    email.urls.map((u) => (
                      <div
                        key={u.id}
                        className="bg-slate-950/75 border border-slate-800 rounded-xl p-4 space-y-2.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <ClassificationBadge classification={u.risk_level === "clean" ? "safe" : u.risk_level} />
                          <div className="flex items-center gap-2 text-[11px] font-mono">
                            <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-300">
                              VT: {u.vt_status} {u.vt_malicious_count > 0 ? `(${u.vt_malicious_count} engines)` : ""}
                            </span>
                            <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-300">
                              URLhaus: {u.urlhaus_status}
                            </span>
                          </div>
                        </div>
                        <p className="font-mono text-xs text-cyan-300 break-all">{u.url}</p>
                        {u.anchor_text && (
                          <p className="text-xs text-slate-400">
                            Visible Anchor Text: <span className="text-slate-200">{u.anchor_text}</span>
                            {u.is_anchor_mismatch && (
                              <span className="ml-2 text-rose-400 font-semibold">
                                [SPOOFED ANCHOR MISMATCH]
                              </span>
                            )}
                          </p>
                        )}
                        {u.suspicious_patterns.length > 0 && (
                          <div className="flex flex-wrap gap-1.5">
                            {u.suspicious_patterns.map((p, i) => (
                              <span
                                key={i}
                                className="text-[11px] px-2 py-0.5 rounded-md bg-amber-500/10 text-amber-300 border border-amber-500/30"
                              >
                                {p}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    ))
                  )}
                </div>
              )}

              {activeTab === "geo" && (
                <div className="space-y-4">
                  {singleMapMarker.length > 0 ? (
                    <ThreatMap
                      markers={singleMapMarker}
                      height="270px"
                      zoom={3}
                      center={[singleMapMarker[0].latitude, singleMapMarker[0].longitude]}
                    />
                  ) : (
                    <div className="py-10 text-center text-slate-400 text-sm bg-slate-950/50 rounded-xl border border-slate-800">
                      No public IP hops were found in the email Received headers.
                    </div>
                  )}

                  {email.geolocations.length > 0 && (
                    <div className="space-y-2">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                        Traceroute / Received Header Hop Chain
                      </h3>
                      {email.geolocations.map((g) => (
                        <div
                          key={g.id}
                          className="bg-slate-950/75 border border-slate-800 rounded-xl p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                        >
                          <div className="space-y-1">
                            <div className="flex items-center gap-2">
                              <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-mono font-bold">
                                {g.is_origin ? "ORIGIN" : `HOP #${g.hop_order}`}
                              </span>
                              <span className="font-mono text-white font-semibold">{g.ip_address}</span>
                              {g.is_suspicious_origin && (
                                <span className="px-2 py-0.5 rounded bg-rose-500/15 text-rose-400 border border-rose-500/30 font-semibold">
                                  High-Risk / Proxy Origin
                                </span>
                              )}
                            </div>
                            <p className="text-slate-300">
                              {g.city}, {g.region ? `${g.region}, ` : ""}
                              {g.country} ({g.country_code}) · ISP: {g.isp} {g.asn ? `(${g.asn})` : ""}
                            </p>
                          </div>
                          <div className="text-right font-mono text-[11px] text-slate-400">
                            <div>
                              {g.latitude.toFixed(4)}, {g.longitude.toFixed(4)}
                            </div>
                            <div className="text-slate-500">src: {g.lookup_source}</div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {activeTab === "forensics" && email.forensic_artifact && (
                <div className="space-y-5">
                  <div>
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2.5">
                      Email Authentication & Spoofing Checks
                    </h3>
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                      <AuthResultBadge label="SPF" value={email.forensic_artifact.spf_result} />
                      <AuthResultBadge label="DKIM" value={email.forensic_artifact.dkim_result} />
                      <AuthResultBadge label="DMARC" value={email.forensic_artifact.dmarc_result} />
                      <div className="px-3 py-2 rounded-lg border border-slate-700 bg-slate-950 flex items-center justify-between">
                        <span className="text-xs uppercase text-slate-400">Spoof Risk</span>
                        <span className="text-xs font-mono font-bold uppercase text-amber-300">
                          {email.forensic_artifact.auth_spoofing_risk}
                        </span>
                      </div>
                    </div>
                  </div>

                  {/* Attachments */}
                  <div>
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2.5 flex items-center gap-1.5">
                      <Paperclip className="w-3.5 h-3.5" /> Attachment Hashes (SHA-256 / MD5)
                    </h3>
                    {email.forensic_artifact.attachments.length === 0 ? (
                      <p className="text-xs text-slate-500 bg-slate-950/60 border border-slate-800 rounded-xl p-3">
                        No attachments in this email.
                      </p>
                    ) : (
                      <div className="space-y-2">
                        {email.forensic_artifact.attachments.map((att, i) => (
                          <div
                            key={i}
                            className="bg-slate-950/75 border border-slate-800 rounded-xl p-3.5 text-xs space-y-1.5"
                          >
                            <div className="flex items-center justify-between">
                              <span className="font-semibold text-white">
                                {att.filename}{" "}
                                <span className="text-slate-400 font-normal">
                                  ({att.content_type}, {att.size_bytes} bytes)
                                </span>
                              </span>
                              {att.is_suspicious_ext && (
                                <span className="px-2 py-0.5 rounded bg-rose-500/15 text-rose-400 border border-rose-500/30 font-semibold">
                                  Suspicious Extension
                                </span>
                              )}
                            </div>
                            <p className="font-mono text-[11px] text-cyan-300 break-all">
                              SHA-256: {att.sha256}
                            </p>
                            <p className="font-mono text-[11px] text-slate-400 break-all">
                              MD5: {att.md5}
                            </p>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* IOCs */}
                  <div>
                    <div className="flex items-center justify-between mb-2">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                        Extracted Indicators of Compromise (IOCs)
                      </h3>
                      <button
                        type="button"
                        onClick={() =>
                          copyText("iocs", JSON.stringify(email.forensic_artifact.iocs, null, 2))
                        }
                        className="text-xs text-cyan-300 hover:text-cyan-200 inline-flex items-center gap-1 cursor-pointer"
                      >
                        {copiedKey === "iocs" ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                        {copiedKey === "iocs" ? "Copied JSON" : "Copy IOCs JSON"}
                      </button>
                    </div>
                    <pre className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 text-[11px] font-mono text-slate-300 overflow-x-auto">
                      {JSON.stringify(email.forensic_artifact.iocs, null, 2)}
                    </pre>
                  </div>

                  {/* Forensic Timeline */}
                  <div>
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2.5">
                      Incident Timeline & Regulatory Alignment
                    </h3>
                    <div className="space-y-2 mb-3">
                      {email.forensic_artifact.timeline.map((ev, i) => (
                        <div
                          key={i}
                          className="bg-slate-950/60 border-l-2 border-cyan-500 pl-3 py-2 pr-3 rounded-r-lg text-xs"
                        >
                          <div className="flex items-center justify-between text-[11px]">
                            <span className="font-semibold text-cyan-300">{ev.stage}</span>
                            <span className="font-mono text-slate-500">{ev.timestamp}</span>
                          </div>
                          <p className="text-slate-300 mt-0.5">{ev.detail}</p>
                        </div>
                      ))}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {email.forensic_artifact.compliance_tags.map((tag, i) => (
                        <span
                          key={i}
                          className="text-[11px] px-2.5 py-1 rounded-full bg-slate-800/80 border border-slate-700 text-slate-300"
                        >
                          {tag}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              {activeTab === "raw" && (
                <div className="space-y-4">
                  <div>
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                      Extracted Plaintext Body
                    </h3>
                    <pre className="bg-slate-950 border border-slate-800 rounded-xl p-4 text-xs text-slate-200 whitespace-pre-wrap font-mono max-h-60 overflow-y-auto">
                      {email.body_text || "(No plaintext body; see HTML part)"}
                    </pre>
                  </div>
                  <div>
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                      Raw RFC822 Email Headers
                    </h3>
                    <pre className="bg-slate-950 border border-slate-800 rounded-xl p-4 text-[11px] text-cyan-200/90 overflow-x-auto font-mono max-h-72 overflow-y-auto">
                      {JSON.stringify(email.raw_headers, null, 2)}
                    </pre>
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
