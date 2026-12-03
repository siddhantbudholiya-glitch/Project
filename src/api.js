const API_BASE = (import.meta.env.VITE_API_BASE || "").replace(/\/+$/, "");

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, options);
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const err = await res.json();
      msg = err.detail || msg;
    } catch {
      // ignore parse error
    }
    throw new Error(msg);
  }
  return res.json();
}

export const api = {
  getStats: () => request("/api/dashboard/stats"),
  getEmails: ({ classification = "", search = "" } = {}) => {
    const params = new URLSearchParams();
    if (classification && classification !== "all") params.set("classification", classification);
    if (search.trim()) params.set("search", search.trim());
    const qs = params.toString();
    return request(`/api/emails${qs ? `?${qs}` : ""}`);
  },
  getEmailDetail: (id) => request(`/api/emails/${id}`),
  deleteEmail: (id) => request(`/api/emails/${id}`, { method: "DELETE" }),
  getMapMarkers: () => request("/api/map/markers"),
  getAlerts: () => request("/api/alerts"),
  markAlertRead: (id) => request(`/api/alerts/${id}/read`, { method: "POST" }),
  markAllAlertsRead: () => request("/api/alerts/read-all", { method: "POST" }),
  simulateIncoming: () => request("/api/simulate/incoming", { method: "POST" }),
  analyzeRaw: (raw_email) =>
    request("/api/analyze/raw", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ raw_email, source_type: "raw_paste" }),
    }),
  analyzeCompose: (payload) =>
    request("/api/analyze/compose", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  uploadEml: (file) => {
    const fd = new FormData();
    fd.append("file", file);
    return request("/api/analyze/upload", { method: "POST", body: fd });
  },
  getIngestionStatus: () => request("/api/ingestion/status"),
  syncImap: (payload) =>
    request("/api/ingestion/imap/sync", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  syncGmail: () => request("/api/ingestion/gmail/sync", { method: "POST" }),
  saveApiKeys: (payload) =>
    request("/api/settings/apikeys", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  getPdfReportUrl: (id) => `${API_BASE}/api/emails/${id}/report.pdf`,
};
