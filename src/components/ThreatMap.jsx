import React, { useMemo } from "react";
import { MapContainer, TileLayer, CircleMarker, Popup, Polyline } from "react-leaflet";

const RISK_COLOR = {
  malicious: "#f43f5e",
  suspicious: "#f59e0b",
  safe: "#10b981",
};

export function ThreatMap({ markers = [], height = "380px", onSelectEmail, zoom = 2, center = [22, 18] }) {
  const validMarkers = useMemo(
    () => markers.filter((m) => Number.isFinite(m.latitude) && Number.isFinite(m.longitude) && (m.latitude !== 0 || m.longitude !== 0)),
    [markers]
  );

  return (
    <div className="relative rounded-xl overflow-hidden border border-slate-800/90 bg-[#081226]" style={{ height }}>
      <MapContainer
        center={center}
        zoom={zoom}
        scrollWheelZoom={true}
        style={{ height: "100%", width: "100%" }}
      >
        <TileLayer
          attribution='&copy; <a href="https://carto.com/">CARTO</a>'
          url="https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png"
        />

        {validMarkers.map((m) => {
          const color = RISK_COLOR[m.classification] || "#38bdf8";
          const hopCoords = (m.hops || [])
            .filter((h) => Number.isFinite(h.latitude) && Number.isFinite(h.longitude))
            .map((h) => [h.latitude, h.longitude]);

          return (
            <React.Fragment key={`marker-${m.email_id}-${m.ip_address}`}>
              {hopCoords.length > 1 && (
                <Polyline
                  positions={hopCoords}
                  pathOptions={{
                    color,
                    weight: 2,
                    dashArray: "5, 6",
                    opacity: 0.7,
                  }}
                />
              )}
              <CircleMarker
                center={[m.latitude, m.longitude]}
                radius={m.classification === "malicious" ? 9 : m.classification === "suspicious" ? 7 : 6}
                pathOptions={{
                  color,
                  fillColor: color,
                  fillOpacity: 0.55,
                  weight: 2,
                }}
              >
                <Popup>
                  <div className="text-xs space-y-1.5 min-w-[210px]">
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className="px-2 py-0.5 rounded font-bold uppercase text-[10px]"
                        style={{ backgroundColor: `${color}25`, color }}
                      >
                        {m.classification} · {m.risk_score}/100
                      </span>
                      <span className="font-mono text-slate-400">{m.ip_address}</span>
                    </div>
                    <p className="font-semibold text-slate-100 leading-snug">{m.subject}</p>
                    <p className="text-slate-400">From: {m.sender}</p>
                    <p className="text-cyan-300">
                      {m.city}, {m.country} · {m.isp}
                    </p>
                    {onSelectEmail && (
                      <button
                        type="button"
                        onClick={() => onSelectEmail(m.email_id)}
                        className="mt-1 w-full py-1.5 rounded bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 font-semibold border border-cyan-500/40 transition cursor-pointer"
                      >
                        Inspect Forensic Report
                      </button>
                    )}
                  </div>
                </Popup>
              </CircleMarker>
            </React.Fragment>
          );
        })}
      </MapContainer>

      {/* Map legend */}
      <div className="absolute bottom-3 left-3 z-[400] bg-slate-950/85 backdrop-blur-md border border-slate-800 rounded-lg px-3 py-2 flex items-center gap-4 text-[11px]">
        <span className="flex items-center gap-1.5 text-rose-400 font-medium">
          <span className="w-2.5 h-2.5 rounded-full bg-rose-500 inline-block" /> Malicious
        </span>
        <span className="flex items-center gap-1.5 text-amber-300 font-medium">
          <span className="w-2.5 h-2.5 rounded-full bg-amber-500 inline-block" /> Suspicious
        </span>
        <span className="flex items-center gap-1.5 text-emerald-400 font-medium">
          <span className="w-2.5 h-2.5 rounded-full bg-emerald-500 inline-block" /> Safe
        </span>
      </div>
    </div>
  );
}
