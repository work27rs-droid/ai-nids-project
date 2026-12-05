"use client";
import React, { useState, useEffect } from "react";
import { ShieldAlert, Upload, Zap, Terminal, ScanSearch, Trash2, Radio } from "lucide-react";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
const rInt = (a: number, b: number) => Math.floor(Math.random() * (b - a + 1)) + a;
const rIp = () => `${rInt(11, 220)}.${rInt(1, 254)}.${rInt(1, 254)}.${rInt(1, 254)}`;

export default function NIDSDashboard() {
  const [alerts, setAlerts] = useState<any[]>([]);
  const [totalCount, setTotalCount] = useState(0);
  const [isLive, setIsLive] = useState(true);
  const [autoDetect, setAutoDetect] = useState(true);
  const [csvReport, setCsvReport] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  const simulate = async (type: "BENIGN" | "DDOS" | "PORTSCAN") => {
    const map: any = {
      DDOS: { src_ip: rIp(), dst_ip: "192.168.1.100", features: { "Destination Port": [80, 443, 8080][rInt(0, 2)], "Flow Duration": rInt(300, 900), "Total Fwd Packets": rInt(70, 120), "Total Backward Packets": 0, "Total Length of Fwd Packets": rInt(4200, 7200), "Total Length of Bwd Packets": 0, "Fwd Packet Length Max": 60, "Fwd Packet Length Mean": 60, "Bwd Packet Length Max": 0, "Flow Bytes/s": rInt(9000000, 15000000), "Flow Packets/s": rInt(140000, 220000), "SYN Flag Count": rInt(70, 120), "ACK Flag Count": 0, "Packet Length Mean": 60, "Average Packet Size": 60 } },
      PORTSCAN: { src_ip: rIp(), dst_ip: "192.168.1.100", features: { "Destination Port": [21, 22, 23, 445, 3389][rInt(0, 4)], "Flow Duration": rInt(80, 250), "Total Fwd Packets": 2, "Total Backward Packets": 1, "Total Length of Fwd Packets": 88, "Total Length of Bwd Packets": 40, "Fwd Packet Length Max": 44, "Fwd Packet Length Mean": 44, "Bwd Packet Length Max": 40, "Flow Bytes/s": rInt(800000, 1400000), "Flow Packets/s": rInt(18000, 32000), "SYN Flag Count": 1, "ACK Flag Count": 1, "Packet Length Mean": 42.6, "Average Packet Size": 56.8 } },
      BENIGN: { src_ip: `192.168.1.${rInt(2, 50)}`, dst_ip: rIp(), features: { "Destination Port": [443, 80, 53][rInt(0, 2)], "Flow Duration": rInt(90000, 250000), "Total Fwd Packets": rInt(10, 25), "Total Backward Packets": randBwd(), "Total Length of Fwd Packets": rInt(1200, 3500), "Total Length of Bwd Packets": rInt(5000, 15000), "Fwd Packet Length Max": 512, "Fwd Packet Length Mean": 120.8, "Bwd Packet Length Max": 1460, "Flow Bytes/s": rInt(40000, 120000), "Flow Packets/s": rInt(120, 300), "SYN Flag Count": 1, "ACK Flag Count": rInt(15, 40), "Packet Length Mean": 398.1, "Average Packet Size": 413.4 } }
    };
    await fetch(`${API_BASE}/predict-flow`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(map[type]) });
  };

  const randBwd = () => rInt(10, 30);

  useEffect(() => {
    if (!isLive) return;
    const fetchFeed = async () => {
      try {
        const res = await fetch(`${API_BASE}/live-feed`);
        const data = await res.json();
        if (data.alerts) setAlerts(data.alerts);
        if (typeof data.total_count === "number") setTotalCount(data.total_count);
      } catch {}
    };
    fetchFeed();
    const id = setInterval(fetchFeed, 2000);
    return () => clearInterval(id);
  }, [isLive]);

  useEffect(() => {
    if (!autoDetect) return;
    const run = () => { const r = Math.random(); simulate(r < 0.6 ? "BENIGN" : r < 0.82 ? "PORTSCAN" : "DDOS"); };
    run();
    const sid = setInterval(run, 2500);
    return () => clearInterval(sid);
  }, [autoDetect]);

  const clearLogs = async () => {
    try { await fetch(`${API_BASE}/clear-feed`, { method: "POST" }); setAlerts([]); setTotalCount(0); } catch {}
  };

  const uploadCsv = async (e: React.ChangeEvent<HTMLInputElement>) => {
    if (!e.target.files?.[0]) return;
    setLoading(true);
    const fd = new FormData();
    fd.append("file", e.target.files[0]);
    try { const res = await fetch(`${API_BASE}/analyze-csv`, { method: "POST", body: fd }); setCsvReport(await res.json()); } catch { alert("Backend waking up, try again in 30s"); }
    setLoading(false);
  };

  const threats = alerts.filter((a) => a.prediction !== "BENIGN").length;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6 font-sans">
      <header className="max-w-7xl mx-auto flex flex-wrap justify-between items-center border-b border-slate-800 pb-6 mb-8 gap-4">
        <div className="flex items-center gap-3">
          <ShieldAlert className="w-9 h-9 text-cyan-400" />
          <div>
            <h1 className="text-2xl font-bold">AI-NIDS Threat Intelligence Center</h1>
            <p className="text-sm text-slate-400">XGBoost + TreeSHAP Explainable Intrusion Detection</p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <button onClick={() => simulate("BENIGN")} className="px-3 py-2 bg-emerald-600/20 border border-emerald-500/50 text-emerald-300 rounded-lg text-sm">+ Normal</button>
          <button onClick={() => simulate("PORTSCAN")} className="px-3 py-2 bg-amber-600/20 border border-amber-500/50 text-amber-300 rounded-lg text-sm flex items-center gap-1"><ScanSearch className="w-4 h-4"/>PortScan</button>
          <button onClick={() => simulate("DDOS")} className="px-3 py-2 bg-rose-600/20 border border-rose-500/50 text-rose-300 rounded-lg text-sm flex items-center gap-1"><Zap className="w-4 h-4"/>DDoS</button>
          <button onClick={() => { setAutoDetect(!autoDetect); if (!autoDetect) setIsLive(true); }} className={`px-3 py-2 rounded-lg text-sm font-medium border flex items-center gap-1.5 ${autoDetect ? "bg-purple-600 border-purple-400 text-white" : "bg-purple-600/20 border-purple-500/50 text-purple-300"}`}><Radio className="w-4 h-4"/>{autoDetect ? "Auto-Detect: ON" : "Auto-Detect: OFF"}</button>
          <button onClick={() => setIsLive(!isLive)} className="px-3 py-2 bg-cyan-500/20 border border-cyan-500 text-cyan-300 rounded-lg text-sm">{isLive ? "● Live" : "○ Paused"}</button>
          <button onClick={clearLogs} className="px-3 py-2 bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 rounded-lg text-sm flex items-center gap-1"><Trash2 className="w-4 h-4"/>Clear Logs</button>
        </div>
      </header>
      <main className="max-w-7xl mx-auto space-y-6">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="bg-slate-900 border border-slate-800 p-5 rounded-xl"><p className="text-slate-400 text-sm">Total Flows Analyzed</p><p className="text-3xl font-bold mt-1">{totalCount}</p></div>
          <div className="bg-slate-900 border border-slate-800 p-5 rounded-xl"><p className="text-slate-400 text-sm">Intrusions (Recent 100)</p><p className="text-3xl font-bold text-rose-400 mt-1">{threats}</p></div>
          <div className="bg-slate-900 border border-slate-800 p-5 rounded-xl"><p className="text-slate-400 text-sm">Model Accuracy</p><p className="text-2xl font-bold text-emerald-400 mt-1">99.98% (XGBoost)</p></div>
        </div>
        <section className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
          <div className="p-4 border-b border-slate-800 font-semibold flex items-center gap-2"><Terminal className="w-5 h-5 text-cyan-400"/>Live Flow Inspection & SHAP Explanations</div>
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-950 text-slate-400 text-xs uppercase"><tr><th className="p-3">Time</th><th className="p-3">Route</th><th className="p-3">Port</th><th className="p-3">Class</th><th className="p-3">Conf.</th><th className="p-3">SHAP Top Drivers</th></tr></thead>
            <tbody className="divide-y divide-slate-800">
              {alerts.map((a, idx) => (
                <tr key={`${a.id}-${a.timestamp}-${idx}`}><td className="p-3 font-mono text-xs text-slate-400">{a.timestamp}</td><td className="p-3 font-mono text-xs">{a.src_ip} → {a.dst_ip}</td><td className="p-3 font-mono text-xs">{a.dst_port}</td><td className="p-3"><span className={`px-2 py-0.5 rounded-full text-xs font-semibold ${a.prediction === "BENIGN" ? "bg-emerald-500/20 text-emerald-300" : "bg-rose-500/20 text-rose-300"}`}>{a.prediction}</span></td><td className="p-3 font-mono text-xs">{a.confidence}%</td><td className="p-3 text-xs text-slate-300">{a.xai_reasons?.join(" | ")}</td></tr>
              ))}
            </tbody>
          </table>
        </section>
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <div className="flex justify-between items-center">
            <div><h2 className="font-semibold flex items-center gap-2"><Upload className="w-5 h-5 text-cyan-400"/>Batch CSV Audit</h2><p className="text-xs text-slate-400">Upload CIC-IDS2017 CSV logs</p></div>
            <label className="cursor-pointer bg-cyan-600 px-4 py-2 rounded-lg text-sm">{loading ? "Analyzing..." : "Upload CSV"}<input type="file" accept=".csv" onChange={uploadCsv} className="hidden"/></label>
          </div>
          {csvReport && (
            <div className="mt-4 space-y-3">
              {csvReport.warning && (
                <div className="p-3 bg-amber-500/10 border border-amber-500/40 text-amber-300 rounded-lg text-xs">
                  ⚠️ {csvReport.warning}
                </div>
              )}
              <div className="flex gap-3 flex-wrap">
                {Object.entries(csvReport.summary).map(([k, v]: any) => (
                  <span key={k} className="px-3 py-1 bg-slate-800 rounded text-xs font-mono">{k}: <b>{v}</b></span>
                ))}
              </div>
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
