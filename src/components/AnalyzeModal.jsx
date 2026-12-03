import React, { useState } from "react";
import { FileUp, FlaskConical, Send, Sparkles, X } from "lucide-react";
import { api } from "../api";

const PHISHING_PRESET = {
  sender: "PayPal Security <security@paypa1-verify.xyz>",
  recipient: "analyst@oist-enterprise.edu",
  reply_to: "collect@mail.ru",
  subject: "URGENT: Your PayPal account is suspended - Verify Password Now",
  body: "Action Required: Unusual login attempt detected. Verify your password and credit card within 24 hours at http://paypa1-verify.xyz/secure-login or your account will be locked permanently.",
  sender_ip: "185.220.101.42",
  spf_result: "fail",
  dkim_result: "fail",
  dmarc_result: "fail",
};

const SAFE_PRESET = {
  sender: "University Exam Cell <exams@oist-enterprise.edu>",
  recipient: "students@oist-enterprise.edu",
  reply_to: "exams@oist-enterprise.edu",
  subject: "B.Tech CSE 3rd Year Practical Viva Schedule",
  body: "Hello students, please find the updated schedule for next week's minor project presentation and practical viva in the CSE seminar hall at 10:30 AM.",
  sender_ip: "103.21.58.14",
  spf_result: "pass",
  dkim_result: "pass",
  dmarc_result: "pass",
};

export function AnalyzeModal({ open, onClose, onAnalyzed }) {
  const [mode, setMode] = useState("compose");
  const [form, setForm] = useState(PHISHING_PRESET);
  const [rawText, setRawText] = useState("");
  const [emlFile, setEmlFile] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  if (!open) return null;

  const handleSubmit = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    setError("");
    try {
      let detail;
      if (mode === "compose") {
        detail = await api.analyzeCompose(form);
      } else if (mode === "raw") {
        detail = await api.analyzeRaw(rawText);
      } else {
        if (!emlFile) throw new Error("Please select a .eml file to upload.");
        detail = await api.uploadEml(emlFile);
      }
      onAnalyzed(detail);
      onClose();
    } catch (err) {
      setError(err.message || "Analysis failed");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-[1000] bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-[#09132a] border border-slate-700/80 rounded-2xl w-full max-w-2xl shadow-2xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between bg-slate-950/60">
          <div className="flex items-center gap-2">
            <FlaskConical className="w-5 h-5 text-cyan-400" />
            <h2 className="text-base font-bold text-white">Analyze Email Threat & Forensics</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="px-6 pt-3 border-b border-slate-800 flex gap-2 bg-slate-900/40">
          {[
            { id: "compose", label: "Quick Threat Lab" },
            { id: "upload", label: "Upload .eml File" },
            { id: "raw", label: "Paste Raw RFC822" },
          ].map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setMode(t.id)}
              className={`px-3 py-2 text-xs font-semibold border-b-2 transition cursor-pointer ${
                mode === t.id
                  ? "border-cyan-400 text-cyan-300"
                  : "border-transparent text-slate-400 hover:text-white"
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4 max-h-[75vh] overflow-y-auto">
          {error && (
            <div className="p-3 rounded-xl bg-rose-500/15 border border-rose-500/40 text-xs text-rose-300">
              {error}
            </div>
          )}

          {mode === "compose" && (
            <>
              <div className="flex items-center justify-between">
                <span className="text-xs text-slate-400">Load sample preset or edit fields:</span>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => setForm(PHISHING_PRESET)}
                    className="px-2.5 py-1 rounded-lg bg-rose-500/15 text-rose-300 border border-rose-500/30 text-[11px] font-semibold cursor-pointer"
                  >
                    Phishing Preset
                  </button>
                  <button
                    type="button"
                    onClick={() => setForm(SAFE_PRESET)}
                    className="px-2.5 py-1 rounded-lg bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-[11px] font-semibold cursor-pointer"
                  >
                    Safe Preset
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div>
                  <label className="text-slate-400 block mb-1">From (Name & Email)</label>
                  <input
                    required
                    value={form.sender}
                    onChange={(e) => setForm({ ...form, sender: e.target.value })}
                    className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-slate-100 outline-none focus:border-cyan-500"
                  />
                </div>
                <div>
                  <label className="text-slate-400 block mb-1">Reply-To (Optional)</label>
                  <input
                    value={form.reply_to}
                    onChange={(e) => setForm({ ...form, reply_to: e.target.value })}
                    className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-slate-100 outline-none focus:border-cyan-500"
                  />
                </div>
                <div>
                  <label className="text-slate-400 block mb-1">Sender IP (for GeoIP Trace)</label>
                  <input
                    value={form.sender_ip}
                    onChange={(e) => setForm({ ...form, sender_ip: e.target.value })}
                    placeholder="e.g. 185.220.101.42"
                    className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-slate-100 font-mono outline-none focus:border-cyan-500"
                  />
                </div>
                <div className="grid grid-cols-3 gap-2">
                  {["spf_result", "dkim_result", "dmarc_result"].map((k) => (
                    <div key={k}>
                      <label className="text-slate-400 block mb-1 uppercase text-[10px]">
                        {k.split("_")[0]}
                      </label>
                      <select
                        value={form[k]}
                        onChange={(e) => setForm({ ...form, [k]: e.target.value })}
                        className="w-full bg-slate-950 border border-slate-700 rounded-xl px-2 py-2 text-slate-100 outline-none focus:border-cyan-500"
                      >
                        <option value="pass">pass</option>
                        <option value="fail">fail</option>
                        <option value="softfail">softfail</option>
                        <option value="none">none</option>
                      </select>
                    </div>
                  ))}
                </div>
              </div>

              <div className="text-xs">
                <label className="text-slate-400 block mb-1">Subject</label>
                <input
                  required
                  value={form.subject}
                  onChange={(e) => setForm({ ...form, subject: e.target.value })}
                  className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-slate-100 outline-none focus:border-cyan-500"
                />
              </div>

              <div className="text-xs">
                <label className="text-slate-400 block mb-1">Email Body (include URLs to inspect)</label>
                <textarea
                  required
                  rows={4}
                  value={form.body}
                  onChange={(e) => setForm({ ...form, body: e.target.value })}
                  className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-slate-100 outline-none focus:border-cyan-500"
                />
              </div>
            </>
          )}

          {mode === "upload" && (
            <label className="border-2 border-dashed border-slate-700 hover:border-cyan-500/70 rounded-2xl p-8 flex flex-col items-center justify-center gap-3 cursor-pointer bg-slate-950/60 transition">
              <FileUp className="w-10 h-10 text-cyan-400" />
              <div className="text-center">
                <p className="text-sm font-semibold text-white">
                  {emlFile ? emlFile.name : "Choose an .eml or raw email file"}
                </p>
                <p className="text-xs text-slate-400 mt-1">
                  Parses headers, Received IP hops, attachments (SHA-256/MD5), URLs, and AI risk score
                </p>
              </div>
              <input
                type="file"
                accept=".eml,.txt,.msg"
                className="hidden"
                onChange={(e) => setEmlFile(e.target.files?.[0] || null)}
              />
            </label>
          )}

          {mode === "raw" && (
            <div className="text-xs">
              <label className="text-slate-400 block mb-1">
                Paste complete RFC822 raw email (Headers + Blank Line + Body)
              </label>
              <textarea
                required
                rows={10}
                value={rawText}
                onChange={(e) => setRawText(e.target.value)}
                placeholder={"From: sender@example.com\nSubject: Test\nReceived: from ... ([185.220.101.42])\n\nEmail body..."}
                className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-slate-100 font-mono outline-none focus:border-cyan-500"
              />
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Sparkles className="w-4 h-4" />
              {submitting ? "Running AI & Forensics..." : "Run Deep Inspection"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
