import React, { useEffect, useState } from "react";
import { CheckCircle2, Key, Mail, RefreshCw, Shield } from "lucide-react";
import { api } from "../api";

export function SettingsView({ onSynced }) {
  const [status, setStatus] = useState(null);
  const [imap, setImap] = useState({
    host: "imap.gmail.com",
    port: 993,
    username: "",
    password: "",
    folder: "INBOX",
    limit: 5,
  });
  const [keys, setKeys] = useState({ virustotal_api_key: "", shodan_api_key: "" });
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(false);

  const loadStatus = async () => {
    try {
      const s = await api.getIngestionStatus();
      setStatus(s);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadStatus();
  }, []);

  const handleImapSync = async (e) => {
    e.preventDefault();
    setLoading(true);
    setMsg("");
    setErr("");
    try {
      const res = await api.syncImap(imap);
      setMsg(`Successfully fetched and analyzed ${res.synced_count} email(s) via IMAP.`);
      loadStatus();
      onSynced?.();
    } catch (error) {
      setErr(error.message);
    } finally {
      setLoading(false);
    }
  };

  const handleGmailSync = async () => {
    setLoading(true);
    setMsg("");
    setErr("");
    try {
      const res = await api.syncGmail();
      setMsg(`Synced ${res.synced_count} email(s) via Gmail OAuth 2.0.`);
      onSynced?.();
    } catch (error) {
      setErr(error.message);
    } finally {
      setLoading(false);
    }
  };

  const handleSaveKeys = async (e) => {
    e.preventDefault();
    setMsg("");
    setErr("");
    try {
      await api.saveApiKeys(keys);
      setMsg("Threat Intelligence API keys updated for active session.");
      loadStatus();
    } catch (error) {
      setErr(error.message);
    }
  };

  return (
    <div className="space-y-6">
      {(msg || err) && (
        <div
          className={`p-3.5 rounded-xl border text-xs ${
            err
              ? "bg-rose-500/15 border-rose-500/40 text-rose-300"
              : "bg-emerald-500/15 border-emerald-500/40 text-emerald-300"
          }`}
        >
          {err || msg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* IMAP Ingestion */}
        <form
          onSubmit={handleImapSync}
          className="bg-slate-900/75 border border-slate-800/90 rounded-2xl p-5 space-y-4"
        >
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <Mail className="w-4 h-4 text-cyan-400" />
                Live Email Ingestion (IMAP Polling)
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Connect Gmail (with App Password), Outlook, or custom IMAP inbox
              </p>
            </div>
            {status?.imap?.configured && (
              <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                Connected
              </span>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
            <div className="sm:col-span-2">
              <label className="text-slate-400 block mb-1">IMAP Host</label>
              <input
                required
                value={imap.host}
                onChange={(e) => setImap({ ...imap, host: e.target.value })}
                className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-slate-100 outline-none focus:border-cyan-500"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">Port (SSL)</label>
              <input
                type="number"
                required
                value={imap.port}
                onChange={(e) => setImap({ ...imap, port: Number(e.target.value) })}
                className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-slate-100 outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div>
              <label className="text-slate-400 block mb-1">Email Address</label>
              <input
                required
                type="email"
                value={imap.username}
                onChange={(e) => setImap({ ...imap, username: e.target.value })}
                placeholder="you@gmail.com"
                className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-slate-100 outline-none focus:border-cyan-500"
              />
            </div>
            <div>
              <label className="text-slate-400 block mb-1">App Password</label>
              <input
                required
                type="password"
                value={imap.password}
                onChange={(e) => setImap({ ...imap, password: e.target.value })}
                placeholder="16-char Google App Password"
                className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-slate-100 outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Fetch & Analyze Latest Emails
          </button>
        </form>

        {/* Gmail OAuth 2.0 + Threat Intel Keys */}
        <div className="space-y-6">
          <div className="bg-slate-900/75 border border-slate-800/90 rounded-2xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <Shield className="w-4 h-4 text-cyan-400" />
                Gmail API (OAuth 2.0)
              </h2>
              <span
                className={`text-[11px] px-2.5 py-0.5 rounded-full border ${
                  status?.gmail_oauth?.ready
                    ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                    : "bg-slate-800 text-slate-300 border-slate-700"
                }`}
              >
                {status?.gmail_oauth?.ready ? "Token Ready" : "Setup Required"}
              </span>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Place Google Cloud OAuth <code className="text-cyan-300">credentials.json</code> inside{" "}
              <code className="text-cyan-300">backend/</code> to enable OAuth 2.0 Gmail API polling with{" "}
              <code className="text-slate-300">gmail.readonly</code> scope.
            </p>
            <button
              type="button"
              onClick={handleGmailSync}
              className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 text-xs font-semibold cursor-pointer"
            >
              Sync via Gmail OAuth
            </button>
          </div>

          <form
            onSubmit={handleSaveKeys}
            className="bg-slate-900/75 border border-slate-800/90 rounded-2xl p-5 space-y-3"
          >
            <h2 className="text-base font-bold text-white flex items-center gap-2">
              <Key className="w-4 h-4 text-cyan-400" />
              Threat Intelligence API Keys
            </h2>
            <div className="text-xs space-y-2.5">
              <div>
                <label className="text-slate-400 flex items-center justify-between mb-1">
                  <span>VirusTotal API v3 Key</span>
                  {status?.threat_intel?.virustotal_configured && (
                    <span className="text-emerald-400 inline-flex items-center gap-1">
                      <CheckCircle2 className="w-3 h-3" /> Configured
                    </span>
                  )}
                </label>
                <input
                  type="password"
                  value={keys.virustotal_api_key}
                  onChange={(e) => setKeys({ ...keys, virustotal_api_key: e.target.value })}
                  placeholder="Optional — falls back to URLhaus + local heuristics"
                  className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-slate-100 outline-none focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">Shodan API Key (Optional)</label>
                <input
                  type="password"
                  value={keys.shodan_api_key}
                  onChange={(e) => setKeys({ ...keys, shodan_api_key: e.target.value })}
                  placeholder="Optional enrichment key"
                  className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-slate-100 outline-none focus:border-cyan-500"
                />
              </div>
            </div>
            <button
              type="submit"
              className="px-4 py-2 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/40 text-xs font-bold cursor-pointer"
            >
              Save API Keys
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}
