import React, { useEffect, useMemo, useRef, useState } from "react";

const DEFAULT_API = import.meta.env.VITE_API_URL || "http://localhost:8000";

const NAV_ITEMS = [
  { id: "overview", num: "01", label: "Overview", desc: "Executive posture & coverage" },
  { id: "discovery", num: "02", label: "Discovery Center", desc: "ZIP, TLS & SBOM scanners" },
  { id: "inventory", num: "03", label: "Crypto Inventory", desc: "Filterable asset registry" },
  { id: "risk", num: "04", label: "Risk Intelligence", desc: "Mosca XYZ & HNDL workbench" },
  { id: "migration", num: "05", label: "Migration Planner", desc: "Purpose-aware PQC roadmap" },
  { id: "reports", num: "06", label: "Reports & CBOM", desc: "CycloneDX 1.6 & exports" },
];

const SEV_META = {
  CRITICAL: {
    label: "Critical",
    shortLabel: "Critical",
    badge: "bg-red-50 text-red-700 border-red-200",
    bar: "#dc2626",
    dot: "bg-red-600",
  },
  HIGH: {
    label: "High",
    shortLabel: "High",
    badge: "bg-orange-50 text-orange-700 border-orange-200",
    bar: "#E36414",
    dot: "bg-[#E36414]",
  },
  MEDIUM: {
    label: "Medium",
    shortLabel: "Medium",
    badge: "bg-amber-50 text-amber-700 border-amber-200",
    bar: "#d97706",
    dot: "bg-amber-500",
  },
  LOW: {
    label: "Low",
    shortLabel: "Low",
    badge: "bg-sky-50 text-sky-700 border-sky-200",
    bar: "#0284c7",
    dot: "bg-sky-600",
  },
  REVIEW: {
    label: "Needs Review",
    shortLabel: "Review",
    badge: "bg-purple-50 text-purple-700 border-purple-200",
    bar: "#7c3aed",
    dot: "bg-purple-600",
  },
  SAFE: {
    label: "No quantum vulnerability identified in scanned evidence",
    shortLabel: "No Action",
    badge: "bg-emerald-50 text-emerald-700 border-emerald-200",
    bar: "#059669",
    dot: "bg-emerald-600",
  },
};

const SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "REVIEW", "SAFE"];

const QSTATUS_META = {
  "quantum-vulnerable": { label: "Quantum-Vulnerable", cls: "bg-red-50 text-red-700 border-red-200" },
  "broken-classical": { label: "Broken Classical", cls: "bg-rose-100 text-rose-800 border-rose-300" },
  "partially-vulnerable": { label: "Partially Vulnerable", cls: "bg-amber-50 text-amber-700 border-amber-200" },
  "quantum-safe": { label: "No Vuln in Evidence", cls: "bg-emerald-50 text-emerald-700 border-emerald-200" },
  unknown: { label: "Unverified / Unknown", cls: "bg-purple-50 text-purple-700 border-purple-200" },
};

function getSevMeta(sev) {
  return SEV_META[sev] || SEV_META.REVIEW;
}

function getQStatusMeta(status, finding) {
  if (finding?.metadata?.usage_status === "capability-only") {
    return {
      label: "PQC capability available – active usage unverified",
      cls: "bg-purple-50 text-purple-700 border-purple-200",
    };
  }
  return (
    QSTATUS_META[status] || {
      label: status ? String(status).replace(/-/g, " ") : "Unclassified",
      cls: "bg-slate-100 text-slate-700 border-slate-200",
    }
  );
}

class DashboardErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }
  static getDerivedStateFromError(error) {
    return { error };
  }
  render() {
    if (this.state.error) {
      return (
        <div className="m-6 rounded-xl border border-red-300 bg-red-50 p-6 text-sm text-red-900">
          <h2 className="mb-2 text-base font-bold">Dashboard Render Error</h2>
          <pre className="overflow-x-auto rounded border border-red-200 bg-white p-3 text-xs text-red-800">
            {String(this.state.error?.stack || this.state.error?.message || this.state.error)}
          </pre>
          <button
            onClick={() => this.setState({ error: null })}
            className="mt-4 rounded-lg bg-[#0F4C5C] px-3 py-1.5 text-xs font-semibold text-white"
          >
            Reset View
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

function DashboardInner() {
  const [apiBase, setApiBase] = useState(DEFAULT_API);
  const [activeSection, setActiveSection] = useState("overview");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [health, setHealth] = useState(null);
  const [history, setHistory] = useState([]);
  const [loading, setLoading] = useState(false);
  const [rescoring, setRescoring] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  // Discovery inputs
  const [zipFile, setZipFile] = useState(null);
  const [tlsTarget, setTlsTarget] = useState("cloudflare.com:443");
  const [containerRef, setContainerRef] = useState("alpine:latest");
  const [sbomFile, setSbomFile] = useState(null);
  const [sbomImageRef, setSbomImageRef] = useState("uploaded-app:latest");

  // Committed Mosca values (from active scan / last applied)
  const [committedMosca, setCommittedMosca] = useState({ x: 5, y: 2, z: 10, crit: "HIGH" });
  // Draft Mosca values (local instant preview while dragging sliders)
  const [draftMosca, setDraftMosca] = useState({ x: 5, y: 2, z: 10, crit: "HIGH" });
  const rescoreAbortRef = useRef(null);
  const rescoreSeqRef = useRef(0);
  const rescoreQueueRef = useRef(Promise.resolve());

  // Active scan & inventory state
  const [scan, setScan] = useState(null);
  const [sevFilter, setSevFilter] = useState("ALL");
  const [typeFilter, setTypeFilter] = useState("ALL");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState(null);

  // CBOM live JSON preview
  const [cbomPreview, setCbomPreview] = useState(null);
  const [cbomLoading, setCbomLoading] = useState(false);
  const [copiedCbom, setCopiedCbom] = useState(false);

  const normalizedApi = apiBase.replace(/\/+$/, "");

  async function refreshHistory() {
    try {
      const res = await fetch(`${normalizedApi}/scans?limit=15`);
      if (!res.ok) return;
      const data = await res.json();
      setHistory(Array.isArray(data.scans) ? data.scans : []);
    } catch {
      // Ignore silent history fetch errors when API is offline
    }
  }

  useEffect(() => {
    let active = true;
    fetch(`${normalizedApi}/health`)
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then((data) => {
        if (!active) return;
        setHealth(data);
        refreshHistory();
      })
      .catch(() => active && setHealth(null));
    return () => {
      active = false;
    };
  }, [normalizedApi]);

  function applyLoadedScan(data, { navigateTo } = {}) {
    setScan(data);
    setSelected(null);
    setCbomPreview(null);
    const nextMosca = {
      x: Number(data?.mosca?.x_data_lifetime_years ?? 5),
      y: Number(data?.mosca?.y_migration_time_years ?? 2),
      z: Number(data?.mosca?.z_crqc_horizon_years ?? 10),
      crit: data?.business_criticality || "HIGH",
    };
    setCommittedMosca(nextMosca);
    setDraftMosca(nextMosca);
    if (navigateTo) setActiveSection(navigateTo);
    refreshHistory();
  }

  async function handleZipScan(e) {
    e.preventDefault();
    if (!zipFile) return;
    setLoading(true);
    setError("");
    setNotice("");
    try {
      const form = new FormData();
      form.append("file", zipFile);
      form.append("mosca_x", String(draftMosca.x));
      form.append("mosca_y", String(draftMosca.y));
      form.append("mosca_z", String(draftMosca.z));
      form.append("business_criticality", draftMosca.crit);
      const res = await fetch(`${normalizedApi}/scan/upload`, { method: "POST", body: form });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `Upload failed (HTTP ${res.status})`);
      applyLoadedScan(data, { navigateTo: "overview" });
      setNotice(`Scanned ${data.target} — ${data.summary?.total_assets ?? 0} normalized assets loaded.`);
    } catch (err) {
      setError(err.message || "Could not reach backend.");
    } finally {
      setLoading(false);
    }
  }

  async function handleTlsScan(e) {
    e.preventDefault();
    if (!tlsTarget.trim()) return;
    setLoading(true);
    setError("");
    setNotice("");
    try {
      const res = await fetch(`${normalizedApi}/scan/tls`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target: tlsTarget.trim(),
          mosca_x: draftMosca.x,
          mosca_y: draftMosca.y,
          mosca_z: draftMosca.z,
          business_criticality: draftMosca.crit,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `TLS scan failed (HTTP ${res.status})`);
      applyLoadedScan(data, { navigateTo: "overview" });
      setNotice(`Probed TLS endpoint ${data.target}.`);
    } catch (err) {
      setError(err.message || "Could not reach backend.");
    } finally {
      setLoading(false);
    }
  }

  async function handleContainerScan(e) {
    e.preventDefault();
    if (!containerRef.trim()) return;
    setLoading(true);
    setError("");
    setNotice("");
    try {
      const res = await fetch(`${normalizedApi}/scan/container`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          image_ref: containerRef.trim(),
          mosca_x: draftMosca.x,
          mosca_y: draftMosca.y,
          mosca_z: draftMosca.z,
          business_criticality: draftMosca.crit,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `Container scan failed (HTTP ${res.status})`);
      applyLoadedScan(data, { navigateTo: "overview" });
      setNotice(`Assessed container reference ${data.target}.`);
    } catch (err) {
      setError(err.message || "Could not reach backend.");
    } finally {
      setLoading(false);
    }
  }

  async function handleSbomScan(e) {
    e.preventDefault();
    if (!sbomFile) return;
    setLoading(true);
    setError("");
    setNotice("");
    try {
      const form = new FormData();
      form.append("file", sbomFile);
      form.append("image_ref", sbomImageRef.trim() || "uploaded-sbom");
      form.append("mosca_x", String(draftMosca.x));
      form.append("mosca_y", String(draftMosca.y));
      form.append("mosca_z", String(draftMosca.z));
      form.append("business_criticality", draftMosca.crit);
      const res = await fetch(`${normalizedApi}/scan/container/sbom`, { method: "POST", body: form });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `SBOM import failed (HTTP ${res.status})`);
      applyLoadedScan(data, { navigateTo: "overview" });
      setNotice(`Imported Syft SBOM for ${data.target}.`);
    } catch (err) {
      setError(err.message || "Could not reach backend.");
    } finally {
      setLoading(false);
    }
  }

  async function handleLoadHistoryScan(scanId) {
    setLoading(true);
    setError("");
    try {
      const res = await fetch(`${normalizedApi}/scans/${scanId}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `Failed to load scan (HTTP ${res.status})`);
      applyLoadedScan(data, { navigateTo: "overview" });
    } catch (err) {
      setError(err.message || "Could not load scan.");
    } finally {
      setLoading(false);
    }
  }

  async function handleDeleteScan(scanId) {
    try {
      const res = await fetch(`${normalizedApi}/scans/${scanId}`, { method: "DELETE" });
      if (!res.ok) return;
      if (scan?.scan_id === scanId) {
        setScan(null);
        setSelected(null);
        setCbomPreview(null);
      }
      refreshHistory();
    } catch {
      // ignore
    }
  }

  async function handleApplyMosca() {
    if (!scan?.scan_id) {
      setCommittedMosca(draftMosca);
      setNotice("Updated default Mosca assumptions for your next scan.");
      return;
    }
    const seq = ++rescoreSeqRef.current;
    const targetScanId = scan.scan_id;
    const snapshot = { ...draftMosca };
    if (rescoreAbortRef.current) rescoreAbortRef.current.abort();
    const controller = new AbortController();
    rescoreAbortRef.current = controller;
    setRescoring(true);
    setError("");
    setNotice("");

    const run = async () => {
      if (seq !== rescoreSeqRef.current) return;
      try {
        const res = await fetch(`${normalizedApi}/rescore/${targetScanId}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          signal: controller.signal,
          body: JSON.stringify({
            mosca_x: snapshot.x,
            mosca_y: snapshot.y,
            mosca_z: snapshot.z,
            business_criticality: snapshot.crit,
          }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || `Rescore failed (HTTP ${res.status})`);
        if (seq !== rescoreSeqRef.current) return;
        applyLoadedScan(data);
        setNotice(`Applied Mosca assumptions (X=${snapshot.x}, Y=${snapshot.y}, Z=${snapshot.z}, ${snapshot.crit}) and persisted CBOM.`);
      } catch (err) {
        if (err.name === "AbortError" || seq !== rescoreSeqRef.current) return;
        setError(err.message || "Could not rescore scan.");
      } finally {
        if (seq === rescoreSeqRef.current) setRescoring(false);
      }
    };

    rescoreQueueRef.current = rescoreQueueRef.current.then(run, run);
    await rescoreQueueRef.current;
  }

  async function loadCbomPreview() {
    if (!scan?.scan_id) return;
    setCbomLoading(true);
    setError("");
    try {
      const res = await fetch(`${normalizedApi}/cbom/${scan.scan_id}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `CBOM fetch failed (HTTP ${res.status})`);
      setCbomPreview(data);
    } catch (err) {
      setError(err.message || "Could not fetch CBOM JSON.");
    } finally {
      setCbomLoading(false);
    }
  }

  useEffect(() => {
    if (activeSection === "reports" && scan?.scan_id && !cbomPreview && !cbomLoading) {
      loadCbomPreview();
    }
  }, [activeSection, scan?.scan_id]);

  const moscaDirty =
    draftMosca.x !== committedMosca.x ||
    draftMosca.y !== committedMosca.y ||
    draftMosca.z !== committedMosca.z ||
    draftMosca.crit !== committedMosca.crit;

  const draftMargin = Number((draftMosca.z - (draftMosca.x + draftMosca.y)).toFixed(1));
  const draftOverdue = draftMargin < 0;
  const committedMargin = Number((committedMosca.z - (committedMosca.x + committedMosca.y)).toFixed(1));

  const severityChartData = useMemo(() => {
    const counts = scan?.severity_counts || {};
    return SEV_ORDER.map((sev) => ({
      severity: sev,
      label: getSevMeta(sev).shortLabel,
      fullLabel: getSevMeta(sev).label,
      count: counts[sev] || 0,
      fill: getSevMeta(sev).bar,
    }));
  }, [scan]);

  const statusBreakdown = useMemo(() => {
    const rows = scan?.findings || [];
    const map = {};
    for (const f of rows) {
      const key = f.quantum_status || "unknown";
      map[key] = (map[key] || 0) + 1;
    }
    return Object.entries(map).sort((a, b) => b[1] - a[1]);
  }, [scan]);

  const assetTypes = useMemo(() => {
    const set = new Set((scan?.findings || []).map((f) => f.asset_type).filter(Boolean));
    return Array.from(set).sort();
  }, [scan]);

  const riskCounts = useMemo(() => {
    const rows = scan?.findings || [];
    return {
      quantumVulnerable: rows.filter((f) => f.quantum_status === "quantum-vulnerable").length,
      brokenClassical: rows.filter((f) => f.quantum_status === "broken-classical").length,
      partiallyVulnerable: rows.filter((f) => f.quantum_status === "partially-vulnerable").length,
      review: rows.filter((f) => f.risk?.severity === "REVIEW" || f.metadata?.usage_status === "capability-only").length,
      noVulnInEvidence: rows.filter(
        (f) => f.risk?.severity === "SAFE" && f.metadata?.usage_status !== "capability-only"
      ).length,
    };
  }, [scan]);

  const reviewBreakdown = useMemo(() => {
    const items = (scan?.findings || []).filter(
      (f) => f.risk?.severity === "REVIEW" || f.metadata?.usage_status === "capability-only"
    );
    return {
      total: items.length,
      unknownPurpose: items.filter(
        (f) => f.purpose === "unknown" || f.metadata?.branch_ambiguous === true || f.purpose === "public-key-encryption"
      ).length,
      unresolvedKeySize: items.filter((f) => {
        const r = String(f.review_reason || "").toLowerCase();
        return r.includes("key length") || r.includes("key size") || r.includes("192-bit");
      }).length,
      tlsProbe: items.filter((f) => f.scanner === "network").length,
      pkgOnly: items.filter(
        (f) => f.metadata?.usage_status === "capability-only" || f.asset_type === "library"
      ).length,
    };
  }, [scan]);

  const filteredFindings = useMemo(() => {
    const rows = scan?.findings || [];
    const q = search.trim().toLowerCase();
    return rows.filter((f) => {
      if (sevFilter !== "ALL" && f.risk?.severity !== sevFilter) return false;
      if (typeFilter !== "ALL" && f.asset_type !== typeFilter) return false;
      if (statusFilter !== "ALL" && (f.quantum_status || "unknown") !== statusFilter) return false;
      if (!q) return true;
      return (
        String(f.name || "").toLowerCase().includes(q) ||
        String(f.location || "").toLowerCase().includes(q) ||
        String(f.purpose || "").toLowerCase().includes(q) ||
        String(f.detector || "").toLowerCase().includes(q)
      );
    });
  }, [scan, sevFilter, typeFilter, statusFilter, search]);

  const migrationGroups = useMemo(() => {
    const rows = scan?.findings || [];
    return {
      immediate: rows.filter((f) => f.risk?.severity === "CRITICAL" || f.quantum_status === "broken-classical"),
      planned: rows.filter(
        (f) =>
          (f.risk?.severity === "HIGH" || f.risk?.severity === "MEDIUM" || f.risk?.severity === "LOW") &&
          f.quantum_status !== "broken-classical"
      ),
      review: rows.filter(
        (f) => f.risk?.severity === "REVIEW" || f.metadata?.usage_status === "capability-only"
      ),
      noAction: rows.filter(
        (f) => f.risk?.severity === "SAFE" && f.metadata?.usage_status !== "capability-only"
      ),
    };
  }, [scan]);

  async function copyCbom() {
    if (!cbomPreview) return;
    if (!navigator.clipboard?.writeText) {
      setError("Clipboard API is unavailable in this browser context. Use Download JSON instead.");
      return;
    }
    try {
      await navigator.clipboard.writeText(JSON.stringify(cbomPreview, null, 2));
      setCopiedCbom(true);
      setTimeout(() => setCopiedCbom(false), 1800);
    } catch {
      setCopiedCbom(false);
      setError("Failed to copy CBOM JSON to clipboard. Check browser clipboard permissions.");
    }
  }

  function EmptyScanCallout({ sectionTitle }) {
    return (
      <div className="rounded-xl border border-dashed border-slate-300 bg-white p-10 text-center">
        <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-full bg-[#EDF4F6] text-lg font-bold text-[#0F4C5C]">
          Q
        </div>
        <h3 className="text-base font-semibold text-slate-900">No active scan loaded for {sectionTitle}</h3>
        <p className="mx-auto mt-1 max-w-md text-xs text-slate-500">
          Upload <code className="rounded bg-slate-100 px-1.5 py-0.5">demo_target.zip</code>, probe an authorized TLS host, or load a previous scan from Discovery Center to populate this view.
        </p>
        <button
          onClick={() => setActiveSection("discovery")}
          className="mt-4 rounded-lg bg-[#0F4C5C] px-4 py-2 text-xs font-semibold text-white hover:bg-[#0c3d4a]"
        >
          Open Discovery Center
        </button>
      </div>
    );
  }

  return (
    <div className="flex min-h-screen bg-[#f4f7f8] text-slate-900">
      {/* Desktop Left Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-slate-200 bg-[#0F4C5C] text-white lg:flex">
        <div className="border-b border-white/10 px-5 py-5">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-[#E36414] text-base font-black text-white shadow-sm">
              Q
            </div>
            <div>
              <div className="text-base font-bold leading-tight tracking-tight">Q-CBOM</div>
              <div className="text-[11px] text-teal-100/80">PQC Readiness Console</div>
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-4">
          {NAV_ITEMS.map((item) => {
            const active = activeSection === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveSection(item.id)}
                className={`flex w-full items-start gap-3 rounded-lg px-3 py-2.5 text-left transition-colors ${
                  active
                    ? "bg-white text-[#0F4C5C] shadow-sm"
                    : "text-teal-50/85 hover:bg-white/10 hover:text-white"
                }`}
              >
                <span
                  className={`mt-0.5 rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                    active ? "bg-[#E36414] text-white" : "bg-white/15 text-teal-100"
                  }`}
                >
                  {item.num}
                </span>
                <div className="min-w-0">
                  <div className="text-xs font-semibold">{item.label}</div>
                  <div className={`truncate text-[10px] ${active ? "text-slate-500" : "text-teal-100/70"}`}>
                    {item.desc}
                  </div>
                </div>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-white/10 px-4 py-4 text-[11px] text-teal-100/85">
          <div className="mb-1.5 flex items-center gap-2">
            <span className={`h-2 w-2 rounded-full ${health ? "bg-emerald-400" : "bg-red-400"}`} />
            <span className="font-semibold text-white">
              {health ? `API v${health.version} Connected` : "API Offline"}
            </span>
          </div>
          {health ? (
            <div className="space-y-0.5 text-[10px] text-teal-100/75">
              <div>TLS Client: {health.tls_client || "Unknown"}</div>
              <div>
                PQ Probe:{" "}
                <span className={health.pq_probe_capable ? "text-emerald-300" : "text-amber-200"}>
                  {health.pq_probe_capable ? "Capable" : "Unavailable (REVIEW mode)"}
                </span>
              </div>
            </div>
          ) : (
            <div className="text-[10px] text-teal-100/70">Start FastAPI at {normalizedApi}</div>
          )}
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top Bar */}
        <header className="sticky top-0 z-30 flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-white px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setMobileNavOpen((v) => !v)}
              className="rounded-md border border-slate-300 px-2 py-1 text-xs font-medium text-slate-700 lg:hidden"
            >
              Menu
            </button>
            <div>
              <h1 className="text-base font-bold text-[#0F4C5C] sm:text-lg">
                {NAV_ITEMS.find((n) => n.id === activeSection)?.num}{" "}
                {NAV_ITEMS.find((n) => n.id === activeSection)?.label}
              </h1>
              <p className="text-[11px] text-slate-500">
                {scan
                  ? `Active scan: ${scan.target} · ${scan.source_type.toUpperCase()} · ID ${scan.scan_id}`
                  : "Discover what you use. Verify what you know. Prioritize what matters."}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {scan && (
              <span
                className={`rounded-full border px-2.5 py-1 text-[11px] font-semibold ${
                  committedMargin < 0
                    ? "border-red-200 bg-red-50 text-red-700"
                    : "border-emerald-200 bg-emerald-50 text-emerald-700"
                }`}
              >
                Mosca Margin: {committedMargin >= 0 ? `+${committedMargin}` : committedMargin} yr
              </span>
            )}
            <input
              type="text"
              value={apiBase}
              onChange={(e) => setApiBase(e.target.value)}
              aria-label="Backend API URL"
              className="w-44 rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-1 text-[11px] text-slate-700 focus:border-[#0F4C5C] focus:bg-white focus:outline-none"
            />
          </div>
        </header>

        {/* Mobile Nav Drawer */}
        {mobileNavOpen && (
          <div className="border-b border-slate-200 bg-[#0F4C5C] p-3 lg:hidden">
            <div className="grid grid-cols-2 gap-1.5">
              {NAV_ITEMS.map((item) => (
                <button
                  key={item.id}
                  onClick={() => {
                    setActiveSection(item.id);
                    setMobileNavOpen(false);
                  }}
                  className={`rounded-lg px-2.5 py-2 text-left text-xs font-semibold ${
                    activeSection === item.id ? "bg-white text-[#0F4C5C]" : "bg-white/10 text-white"
                  }`}
                >
                  {item.num} {item.label}
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Body */}
        <main className="mx-auto w-full max-w-7xl flex-1 space-y-5 p-4 sm:p-6">
          {error && (
            <div className="flex items-center justify-between rounded-lg border border-red-200 bg-red-50 px-4 py-2.5 text-xs text-red-800">
              <span>{error}</span>
              <button onClick={() => setError("")} className="font-semibold underline">
                Dismiss
              </button>
            </div>
          )}
          {notice && (
            <div className="flex items-center justify-between rounded-lg border border-teal-200 bg-[#EDF4F6] px-4 py-2.5 text-xs text-[#0F4C5C]">
              <span>{notice}</span>
              <button onClick={() => setNotice("")} className="font-semibold underline">
                Dismiss
              </button>
            </div>
          )}

          {/* ===================== 01 OVERVIEW ===================== */}
          {activeSection === "overview" && (
            <>
              {!scan ? (
                <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
                  <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm lg:col-span-2">
                    <span className="inline-block rounded-full bg-[#EDF4F6] px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-wider text-[#0F4C5C]">
                      Guided Readiness Workflow
                    </span>
                    <h2 className="mt-2 text-xl font-bold text-slate-900">
                      Turn cryptographic noise into an honest PQC migration plan
                    </h2>
                    <p className="mt-2 text-xs leading-relaxed text-slate-600">
                      Q-CBOM combines AST/regex source analysis, dependency manifest extraction, TLS endpoint probing, and optional Syft SBOM ingestion into a normalized CycloneDX 1.6 inventory scored with Mosca XYZ timelines.
                    </p>
                    <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-3">
                      {[
                        { step: "1", title: "Discover", desc: "Upload a repo ZIP, probe TLS, or import a Syft SBOM." },
                        { step: "2", title: "Verify", desc: "Separate proven risks from unverified items marked Needs Review." },
                        { step: "3", title: "Prioritize", desc: "Adjust X/Y/Z assumptions and export CBOM, CSV, or PDF." },
                      ].map((c) => (
                        <div key={c.step} className="rounded-lg border border-slate-200 bg-[#f8fafb] p-3">
                          <div className="text-[10px] font-bold uppercase text-[#E36414]">Step {c.step}</div>
                          <div className="mt-0.5 text-sm font-bold text-[#0F4C5C]">{c.title}</div>
                          <div className="mt-1 text-[11px] text-slate-600">{c.desc}</div>
                        </div>
                      ))}
                    </div>
                    <div className="mt-5 flex flex-wrap gap-2">
                      <button
                        onClick={() => setActiveSection("discovery")}
                        className="rounded-lg bg-[#0F4C5C] px-4 py-2 text-xs font-semibold text-white hover:bg-[#0c3d4a]"
                      >
                        Start New Scan
                      </button>
                      <button
                        onClick={() => setActiveSection("risk")}
                        className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                      >
                        Adjust Mosca Defaults
                      </button>
                    </div>
                  </div>

                  <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                    <h3 className="text-sm font-bold text-slate-900">Recent Scans</h3>
                    <p className="mb-3 text-[11px] text-slate-500">Loaded from local SQLite store.</p>
                    {history.length === 0 ? (
                      <p className="rounded-lg bg-slate-50 p-3 text-xs text-slate-500">
                        No saved scans yet. Run a scan in Discovery Center.
                      </p>
                    ) : (
                      <ul className="space-y-2">
                        {history.slice(0, 6).map((h) => (
                          <li key={h.scan_id}>
                            <button
                              onClick={() => handleLoadHistoryScan(h.scan_id)}
                              className="w-full rounded-lg border border-slate-200 p-2.5 text-left hover:border-[#0F4C5C] hover:bg-[#EDF4F6]/50"
                            >
                              <div className="flex items-center justify-between">
                                <span className="truncate text-xs font-semibold text-slate-900">{h.target}</span>
                                <span className="ml-2 rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[9px] uppercase text-slate-600">
                                  {h.source_type}
                                </span>
                              </div>
                              <div className="mt-1 text-[10px] text-slate-500">
                                {h.total_assets ?? h.asset_count ?? "—"} assets · {h.scan_id}
                              </div>
                            </button>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              ) : (
                <>
                  {/* KPI Strip */}
                  <section className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
                    {[
                      { label: "Total Assets", value: scan.summary?.total_assets ?? 0, sub: "Normalized records", color: "text-[#0F4C5C]" },
                      { label: "Quantum-Vulnerable", value: riskCounts.quantumVulnerable, sub: "Shor-exposed public key", color: "text-red-700" },
                      { label: "Classical Weakness", value: riskCounts.brokenClassical, sub: "Broken classical crypto", color: "text-rose-700" },
                      { label: "Reduced Margin", value: riskCounts.partiallyVulnerable, sub: "Symmetric margin halved", color: "text-amber-700" },
                      { label: "Needs Review", value: riskCounts.review, sub: "Unverified / capability-only", color: "text-purple-700" },
                      { label: "No Vuln in Evidence", value: riskCounts.noVulnInEvidence, sub: "Scanned evidence only", color: "text-emerald-700" },
                    ].map((kpi) => (
                      <div key={kpi.label} className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-sm">
                        <div className="text-[11px] font-medium text-slate-500">{kpi.label}</div>
                        <div className={`mt-1 text-2xl font-extrabold tracking-tight ${kpi.color}`}>{kpi.value}</div>
                        <div className="mt-0.5 text-[10px] text-slate-400">{kpi.sub}</div>
                      </div>
                    ))}
                  </section>

                  {/* Prominent REVIEW REQUIRED Summary Card */}
                  {reviewBreakdown.total > 0 && (
                    <section className="rounded-xl border border-purple-200 bg-purple-50/60 p-4 shadow-sm">
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div className="flex items-baseline gap-3">
                          <span className="rounded-md bg-purple-700 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-white">
                            Review Required
                          </span>
                          <span className="text-2xl font-extrabold text-purple-900">{reviewBreakdown.total}</span>
                          <span className="text-xs font-medium text-purple-800">
                            findings requiring human verification before escalation
                          </span>
                        </div>
                        <button
                          onClick={() => {
                            setSevFilter("REVIEW");
                            setActiveSection("inventory");
                          }}
                          className="rounded-lg bg-purple-700 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-purple-800"
                        >
                          Inspect REVIEW Queue →
                        </button>
                      </div>
                      <ul className="mt-3 grid grid-cols-1 gap-2 text-[11px] text-purple-900 sm:grid-cols-2 lg:grid-cols-4">
                        <li className="rounded-lg border border-purple-200/80 bg-white/80 px-3 py-2">
                          <span className="font-bold">{reviewBreakdown.unknownPurpose}</span> · Unknown purpose / branch ambiguity
                        </li>
                        <li className="rounded-lg border border-purple-200/80 bg-white/80 px-3 py-2">
                          <span className="font-bold">{reviewBreakdown.unresolvedKeySize}</span> · Unresolved or policy-dependent key size
                        </li>
                        <li className="rounded-lg border border-purple-200/80 bg-white/80 px-3 py-2">
                          <span className="font-bold">{reviewBreakdown.tlsProbe}</span> · TLS probe / single-handshake caveat
                        </li>
                        <li className="rounded-lg border border-purple-200/80 bg-white/80 px-3 py-2">
                          <span className="font-bold">{reviewBreakdown.pkgOnly}</span> · Package capability without observed usage
                        </li>
                      </ul>
                    </section>
                  )}

                  {/* Charts Row */}
                  <section className="grid grid-cols-1 gap-4 lg:grid-cols-5">
                    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm lg:col-span-3">
                      <div className="mb-3 flex items-center justify-between">
                        <div>
                          <h3 className="text-sm font-bold text-slate-900">Risk Severity Distribution</h3>
                          <p className="text-[11px] text-slate-500">Click any bar to filter the inventory table</p>
                        </div>
                        <button
                          onClick={() => setActiveSection("inventory")}
                          className="text-[11px] font-semibold text-[#0F4C5C] hover:underline"
                        >
                          View all →
                        </button>
                      </div>
                      {(() => {
                        const maxCount = Math.max(...severityChartData.map((d) => d.count), 1);
                        return (
                          <div className="flex h-48 items-end justify-between gap-2 border-b border-slate-200 px-2 pb-2 pt-6">
                            {severityChartData.map((entry) => {
                              const pct = Math.max((entry.count / maxCount) * 100, entry.count > 0 ? 10 : 2);
                              return (
                                <button
                                  key={entry.severity}
                                  onClick={() => {
                                    setSevFilter(entry.severity);
                                    setActiveSection("inventory");
                                  }}
                                  className="group flex h-full flex-1 flex-col items-center justify-end gap-1.5"
                                  title={`${entry.fullLabel}: ${entry.count}`}
                                >
                                  <span className="text-xs font-bold text-slate-800">{entry.count}</span>
                                  <div
                                    style={{ height: `${pct}%`, backgroundColor: entry.fill }}
                                    className="w-full max-w-[46px] rounded-t-md transition-all duration-300 group-hover:opacity-85"
                                  />
                                  <span className="text-[10px] font-medium text-slate-600">{entry.label}</span>
                                </button>
                              );
                            })}
                          </div>
                        );
                      })()}
                    </div>

                    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm lg:col-span-2">
                      <h3 className="text-sm font-bold text-slate-900">Quantum Status Mix</h3>
                      <p className="mb-4 text-[11px] text-slate-500">Classification before Mosca weighting</p>
                      <div className="space-y-3">
                        {statusBreakdown.map(([status, count]) => {
                          const total = Math.max(scan.findings?.length || 1, 1);
                          const pct = Math.round((count / total) * 100);
                          const meta = getQStatusMeta(status);
                          return (
                            <div key={status}>
                              <div className="mb-1 flex items-center justify-between text-xs">
                                <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${meta.cls}`}>
                                  {meta.label}
                                </span>
                                <span className="font-semibold text-slate-700">
                                  {count} <span className="font-normal text-slate-400">({pct}%)</span>
                                </span>
                              </div>
                              <div className="h-2 w-full overflow-hidden rounded-full bg-slate-100">
                                <div
                                  style={{ width: `${pct}%` }}
                                  className="h-full rounded-full bg-[#0F4C5C] transition-all duration-300"
                                />
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  </section>

                  {/* Coverage + Mosca Snapshot */}
                  <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
                      <div className="mb-2 flex items-center justify-between">
                        <h3 className="text-sm font-bold text-slate-900">Mosca Timeline Snapshot</h3>
                        <button
                          onClick={() => setActiveSection("risk")}
                          className="text-[11px] font-semibold text-[#E36414] hover:underline"
                        >
                          Open workbench →
                        </button>
                      </div>
                      <div className="mb-3 flex flex-wrap gap-3 text-xs text-slate-600">
                        <span><strong>X</strong> = {committedMosca.x} yr</span>
                        <span><strong>Y</strong> = {committedMosca.y} yr</span>
                        <span><strong>Z</strong> = {committedMosca.z} yr</span>
                        <span>Criticality: <strong>{committedMosca.crit}</strong></span>
                      </div>
                      {(() => {
                        const maxScale = Math.max(committedMosca.x + committedMosca.y, committedMosca.z, 1) + 2;
                        const xPct = (committedMosca.x / maxScale) * 100;
                        const yPct = (committedMosca.y / maxScale) * 100;
                        const zPct = (committedMosca.z / maxScale) * 100;
                        return (
                          <div className="relative my-5 h-8 w-full rounded-lg bg-slate-100">
                            <div
                              style={{ width: `${xPct}%` }}
                              className="absolute left-0 top-0 h-full rounded-l-lg bg-[#0F4C5C]"
                            />
                            <div
                              style={{ left: `${xPct}%`, width: `${yPct}%` }}
                              className="absolute top-0 h-full bg-[#E36414]"
                            />
                            <div style={{ left: `${zPct}%` }} className="absolute -top-1.5 h-11 w-0.5 bg-indigo-600">
                              <span className="absolute -top-4 -translate-x-1/2 whitespace-nowrap rounded bg-indigo-600 px-1.5 py-0.5 text-[9px] font-bold text-white">
                                Z={committedMosca.z}y
                              </span>
                            </div>
                          </div>
                        );
                      })()}
                      <p className="text-[11px] text-slate-600">
                        {committedMargin < 0
                          ? `Migration timing risk under the selected assumptions (margin ${committedMargin} yr). Assess potential HNDL exposure for long-lived confidential data.`
                          : `${committedMargin} yr remaining before the assumed CRQC horizon.`}
                      </p>
                    </div>

                    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
                      <h3 className="mb-2 text-sm font-bold text-slate-900">Scan Coverage Telemetry</h3>
                      {scan.coverage ? (
                        <div className="grid grid-cols-2 gap-2.5 text-xs sm:grid-cols-4">
                          <div className="rounded-lg bg-[#f8fafb] p-2.5">
                            <div className="text-[10px] text-slate-500">Discovered</div>
                            <div className="text-lg font-bold text-slate-900">{scan.coverage.files_discovered}</div>
                          </div>
                          <div className="rounded-lg bg-[#f8fafb] p-2.5">
                            <div className="text-[10px] text-slate-500">Scanned</div>
                            <div className="text-lg font-bold text-emerald-700">{scan.coverage.files_scanned}</div>
                          </div>
                          <div className="rounded-lg bg-[#f8fafb] p-2.5">
                            <div className="text-[10px] text-slate-500">Skipped</div>
                            <div className="text-lg font-bold text-amber-700">{scan.coverage.files_skipped}</div>
                          </div>
                          <div className="rounded-lg bg-[#f8fafb] p-2.5">
                            <div className="text-[10px] text-slate-500">Parse Failures</div>
                            <div className="text-lg font-bold text-red-700">{scan.coverage.parse_failures}</div>
                          </div>
                        </div>
                      ) : (
                        <div className="rounded-lg border border-dashed border-slate-200 bg-[#f8fafb] p-3 text-[11px] leading-relaxed text-slate-600">
                          The connected backend (`v{health?.version || "2.0.0"}`) did not include a <code className="rounded bg-white px-1">coverage</code> telemetry object for this scan. Once <code className="rounded bg-white px-1">main.py</code> is updated to expose <code className="rounded bg-white px-1">scan_source_with_coverage()</code>, discovered/scanned/skipped counts appear here automatically.
                        </div>
                      )}
                    </div>
                  </section>
                </>
              )}
            </>
          )}

          {/* ===================== 02 DISCOVERY CENTER ===================== */}
          {activeSection === "discovery" && (
            <div className="space-y-5">
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                {/* ZIP Upload */}
                <form onSubmit={handleZipScan} className="flex flex-col rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                  <div className="mb-1 text-[10px] font-bold uppercase tracking-wider text-[#E36414]">Source + Manifests</div>
                  <h2 className="text-sm font-bold text-[#0F4C5C]">Repository ZIP Archive</h2>
                  <p className="mt-1 mb-4 text-xs text-slate-500">
                    Runs Python AST analysis, multi-language regex checks, and dependency manifest extraction.
                  </p>
                  <input
                    type="file"
                    accept=".zip"
                    onChange={(e) => setZipFile(e.target.files?.[0] || null)}
                    className="mb-4 block w-full text-xs text-slate-600 file:mr-3 file:rounded-md file:border-0 file:bg-[#0F4C5C] file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-white hover:file:bg-[#0c3d4a]"
                  />
                  <button
                    type="submit"
                    disabled={!zipFile || loading}
                    className="mt-auto w-full rounded-lg bg-[#0F4C5C] px-3 py-2 text-xs font-semibold text-white hover:bg-[#0c3d4a] disabled:opacity-50"
                  >
                    {loading ? "Scanning..." : "Scan ZIP Archive"}
                  </button>
                </form>

                {/* TLS Probe */}
                <form onSubmit={handleTlsScan} className="flex flex-col rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                  <div className="mb-1 text-[10px] font-bold uppercase tracking-wider text-[#E36414]">Network Endpoint</div>
                  <h2 className="text-sm font-bold text-[#0F4C5C]">Live TLS Probe</h2>
                  <p className="mt-1 mb-3 text-xs text-slate-500">
                    Probes authorized hosts. If local OpenSSL lacks PQ probing ({health?.tls_client || "unknown"}), marks findings as Needs Review instead of false Critical.
                  </p>
                  <input
                    type="text"
                    value={tlsTarget}
                    onChange={(e) => setTlsTarget(e.target.value)}
                    placeholder="cloudflare.com:443"
                    className="mb-4 w-full rounded-lg border border-slate-300 px-3 py-2 text-xs focus:border-[#0F4C5C] focus:outline-none"
                  />
                  <button
                    type="submit"
                    disabled={!tlsTarget.trim() || loading}
                    className="mt-auto w-full rounded-lg bg-[#E36414] px-3 py-2 text-xs font-semibold text-white hover:bg-[#c85510] disabled:opacity-50"
                  >
                    {loading ? "Probing..." : "Probe TLS Endpoint"}
                  </button>
                </form>

                {/* Container / SBOM */}
                <div className="flex flex-col rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                  <div className="mb-1 text-[10px] font-bold uppercase tracking-wider text-[#E36414]">Container / Supply Chain</div>
                  <h2 className="text-sm font-bold text-[#0F4C5C]">Container Image or Syft SBOM</h2>
                  <form onSubmit={handleContainerScan} className="mt-2 space-y-2">
                    <input
                      type="text"
                      value={containerRef}
                      onChange={(e) => setContainerRef(e.target.value)}
                      placeholder="alpine:latest"
                      className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs focus:border-[#0F4C5C] focus:outline-none"
                    />
                    <button
                      type="submit"
                      disabled={!containerRef.trim() || loading}
                      className="w-full rounded-lg border border-[#0F4C5C] px-3 py-1.5 text-xs font-semibold text-[#0F4C5C] hover:bg-[#EDF4F6] disabled:opacity-50"
                    >
                      Scan Image via Syft
                    </button>
                  </form>
                  <div className="my-3 border-t border-slate-100" />
                  <form onSubmit={handleSbomScan} className="space-y-2">
                    <input
                      type="text"
                      value={sbomImageRef}
                      onChange={(e) => setSbomImageRef(e.target.value)}
                      placeholder="Image label"
                      className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
                    />
                    <input
                      type="file"
                      accept=".json"
                      onChange={(e) => setSbomFile(e.target.files?.[0] || null)}
                      className="block w-full text-[11px] text-slate-600"
                    />
                    <button
                      type="submit"
                      disabled={!sbomFile || loading}
                      className="w-full rounded-lg bg-slate-800 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-700 disabled:opacity-50"
                    >
                      Import Syft JSON SBOM
                    </button>
                  </form>
                </div>
              </div>

              {/* Scan History Table */}
              <section className="rounded-xl border border-slate-200 bg-white shadow-sm">
                <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5">
                  <div>
                    <h3 className="text-sm font-bold text-slate-900">Saved Scan History ({history.length})</h3>
                    <p className="text-[11px] text-slate-500">Persisted in local SQLite database</p>
                  </div>
                  <button
                    onClick={refreshHistory}
                    className="rounded-md border border-slate-300 px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                  >
                    Refresh
                  </button>
                </div>
                {history.length === 0 ? (
                  <div className="p-6 text-center text-xs text-slate-500">No scans recorded yet.</div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-50 text-slate-600">
                        <tr>
                          <th className="px-4 py-2.5 font-semibold">Scan ID</th>
                          <th className="px-3 py-2.5 font-semibold">Target</th>
                          <th className="px-3 py-2.5 font-semibold">Source</th>
                          <th className="px-3 py-2.5 font-semibold">Assets</th>
                          <th className="px-4 py-2.5 text-right font-semibold">Actions</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {history.map((h) => (
                          <tr key={h.scan_id} className="hover:bg-slate-50">
                            <td className="px-4 py-2.5 font-mono text-[11px] text-slate-600">{h.scan_id}</td>
                            <td className="px-3 py-2.5 font-medium text-slate-900">{h.target}</td>
                            <td className="px-3 py-2.5 uppercase text-slate-500">{h.source_type}</td>
                            <td className="px-3 py-2.5 text-slate-700">{h.total_assets ?? h.asset_count ?? "—"}</td>
                            <td className="px-4 py-2.5 text-right">
                              <button
                                onClick={() => handleLoadHistoryScan(h.scan_id)}
                                className="mr-2 font-semibold text-[#0F4C5C] hover:underline"
                              >
                                Load
                              </button>
                              <button
                                onClick={() => handleDeleteScan(h.scan_id)}
                                className="font-semibold text-red-600 hover:underline"
                              >
                                Delete
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </div>
          )}

          {/* ===================== 03 CRYPTOGRAPHIC INVENTORY ===================== */}
          {activeSection === "inventory" && (
            <>
              {!scan ? (
                <EmptyScanCallout sectionTitle="Cryptographic Inventory" />
              ) : (
                <section className="rounded-xl border border-slate-200 bg-white shadow-sm">
                  <div className="flex flex-col gap-3 border-b border-slate-200 p-4 lg:flex-row lg:items-center lg:justify-between">
                    <div>
                      <h3 className="text-sm font-bold text-slate-900">
                        Normalized Cryptographic Inventory ({filteredFindings.length} of {scan.findings?.length || 0})
                      </h3>
                      <p className="text-[11px] text-slate-500">Click any row to open the 7-question evidence drawer.</p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <select
                        value={sevFilter}
                        onChange={(e) => setSevFilter(e.target.value)}
                        className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                      >
                        <option value="ALL">All severities</option>
                        {SEV_ORDER.map((s) => (
                          <option key={s} value={s}>{getSevMeta(s).label}</option>
                        ))}
                      </select>
                      <select
                        value={typeFilter}
                        onChange={(e) => setTypeFilter(e.target.value)}
                        className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                      >
                        <option value="ALL">All asset types</option>
                        {assetTypes.map((t) => (
                          <option key={t} value={t}>{t}</option>
                        ))}
                      </select>
                      <select
                        value={statusFilter}
                        onChange={(e) => setStatusFilter(e.target.value)}
                        className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                      >
                        <option value="ALL">All quantum states</option>
                        {statusBreakdown.map(([st]) => (
                          <option key={st} value={st}>{getQStatusMeta(st).label}</option>
                        ))}
                      </select>
                      <input
                        type="text"
                        value={search}
                        onChange={(e) => setSearch(e.target.value)}
                        placeholder="Search asset, file, purpose..."
                        className="w-48 rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                      />
                    </div>
                  </div>

                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-50 text-slate-600">
                        <tr>
                          <th className="px-4 py-2.5 font-semibold">Severity</th>
                          <th className="px-3 py-2.5 font-semibold">Score</th>
                          <th className="px-3 py-2.5 font-semibold">Asset & Evidence</th>
                          <th className="px-3 py-2.5 font-semibold">Quantum State</th>
                          <th className="px-3 py-2.5 font-semibold">Purpose</th>
                          <th className="px-3 py-2.5 font-semibold">Location</th>
                          <th className="px-4 py-2.5 font-semibold">Target Replacement</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {filteredFindings.map((f, idx) => {
                          const alt = f.recommendation?.alternatives?.[0];
                          const sMeta = getSevMeta(f.risk?.severity);
                          const qMeta = getQStatusMeta(f.quantum_status, f);
                          return (
                            <tr
                              key={`${f.metadata?.asset_ref || f.id}-${idx}`}
                              onClick={() => setSelected(f)}
                              className="cursor-pointer transition-colors hover:bg-[#EDF4F6]/60"
                            >
                              <td className="px-4 py-2.5">
                                <span className={`inline-block whitespace-nowrap rounded-full border px-2 py-0.5 text-[10px] font-semibold ${sMeta.badge}`}>
                                  {sMeta.label}
                                </span>
                              </td>
                              <td className="px-3 py-2.5 font-bold text-slate-700">{f.risk?.priority_score ?? "—"}</td>
                              <td className="px-3 py-2.5">
                                <div className="font-semibold text-slate-900">{f.name}</div>
                                <div className="text-[10px] text-slate-500">
                                  {f.asset_type} · {f.detector} · {f.confidence}
                                </div>
                              </td>
                              <td className="px-3 py-2.5">
                                <span className={`inline-block whitespace-nowrap rounded-full border px-2 py-0.5 text-[10px] font-medium ${qMeta.cls}`}>
                                  {qMeta.label}
                                </span>
                              </td>
                              <td className="px-3 py-2.5 text-slate-600">{f.purpose || "—"}</td>
                              <td className="px-3 py-2.5 font-mono text-[10px] text-slate-600">{f.location}</td>
                              <td className="px-4 py-2.5 text-slate-700">
                                {alt ? (
                                  <span className="font-medium text-[#0F4C5C]">
                                    {alt.algorithm} <span className="font-normal text-slate-500">({alt.standard})</span>
                                  </span>
                                ) : (
                                  <span className="text-slate-400">No change</span>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                        {filteredFindings.length === 0 && (
                          <tr>
                            <td colSpan={7} className="px-4 py-8 text-center text-xs text-slate-500">
                              No assets match your active filters.
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </section>
              )}
            </>
          )}

          {/* ===================== 04 RISK INTELLIGENCE ===================== */}
          {activeSection === "risk" && (
            <div className="grid grid-cols-1 gap-5 lg:grid-cols-5">
              <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2">
                <div className="mb-3 flex items-center justify-between">
                  <div>
                    <h3 className="text-sm font-bold text-[#0F4C5C]">Mosca XYZ Parameters</h3>
                    <p className="text-[11px] text-slate-500">Adjust locally, then commit to rescore backend & CBOM.</p>
                  </div>
                  {moscaDirty && (
                    <span className="rounded-full bg-amber-100 px-2 py-0.5 text-[10px] font-bold text-amber-800">
                      Preview
                    </span>
                  )}
                </div>

                <div className="space-y-4 text-xs">
                  <label className="block">
                    <span className="mb-1 flex justify-between text-slate-700">
                      <span><strong>X</strong>: Data confidentiality lifetime</span>
                      <strong className="text-[#0F4C5C]">{draftMosca.x} yr</strong>
                    </span>
                    <input
                      type="range"
                      min={0}
                      max={25}
                      step={1}
                      value={draftMosca.x}
                      onChange={(e) => setDraftMosca((m) => ({ ...m, x: Number(e.target.value) }))}
                      className="w-full accent-[#0F4C5C]"
                    />
                  </label>

                  <label className="block">
                    <span className="mb-1 flex justify-between text-slate-700">
                      <span><strong>Y</strong>: Engineering migration time</span>
                      <strong className="text-[#E36414]">{draftMosca.y} yr</strong>
                    </span>
                    <input
                      type="range"
                      min={0}
                      max={15}
                      step={1}
                      value={draftMosca.y}
                      onChange={(e) => setDraftMosca((m) => ({ ...m, y: Number(e.target.value) }))}
                      className="w-full accent-[#E36414]"
                    />
                  </label>

                  <label className="block">
                    <span className="mb-1 flex justify-between text-slate-700">
                      <span><strong>Z</strong>: Assumed CRQC arrival horizon</span>
                      <strong className="text-indigo-700">{draftMosca.z} yr</strong>
                    </span>
                    <input
                      type="range"
                      min={3}
                      max={25}
                      step={1}
                      value={draftMosca.z}
                      onChange={(e) => setDraftMosca((m) => ({ ...m, z: Number(e.target.value) }))}
                      className="w-full accent-indigo-600"
                    />
                  </label>

                  <label className="flex items-center justify-between border-t border-slate-100 pt-3">
                    <span className="font-medium text-slate-700">Business Criticality</span>
                    <select
                      value={draftMosca.crit}
                      onChange={(e) => setDraftMosca((m) => ({ ...m, crit: e.target.value }))}
                      className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-semibold"
                    >
                      <option value="LOW">LOW</option>
                      <option value="MEDIUM">MEDIUM</option>
                      <option value="HIGH">HIGH</option>
                      <option value="CRITICAL">CRITICAL</option>
                    </select>
                  </label>

                  <div className="flex gap-2 pt-2">
                    <button
                      onClick={handleApplyMosca}
                      disabled={rescoring || (!moscaDirty && Boolean(scan))}
                      className="flex-1 rounded-lg bg-[#0F4C5C] px-3 py-2 text-xs font-semibold text-white hover:bg-[#0c3d4a] disabled:opacity-50"
                    >
                      {rescoring ? "Rescoring..." : scan ? "Apply Assumptions" : "Save as Default"}
                    </button>
                    {moscaDirty && (
                      <button
                        onClick={() => setDraftMosca(committedMosca)}
                        className="rounded-lg border border-slate-300 px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                      >
                        Reset
                      </button>
                    )}
                  </div>
                </div>
              </div>

              <div className="space-y-4 lg:col-span-3">
                <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                  <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-bold text-slate-900">Mosca Inequality Preview: X + Y vs Z</h3>
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-xs font-bold ${
                        draftOverdue
                          ? "bg-red-100 text-red-700"
                          : draftMargin === 0
                          ? "bg-amber-100 text-amber-800"
                          : "bg-emerald-100 text-emerald-700"
                      }`}
                    >
                      {draftOverdue ? "OVERDUE" : draftMargin === 0 ? "AT THRESHOLD" : "WITHIN HORIZON"} ({draftMargin >= 0 ? "+" : ""}{draftMargin} yr)
                    </span>
                  </div>

                  {(() => {
                    const maxScale = Math.max(draftMosca.x + draftMosca.y, draftMosca.z, 1) + 2;
                    const xPct = (draftMosca.x / maxScale) * 100;
                    const yPct = (draftMosca.y / maxScale) * 100;
                    const zPct = (draftMosca.z / maxScale) * 100;
                    return (
                      <div className="space-y-4 pt-3">
                        <div className="relative h-12 w-full rounded-lg bg-slate-100">
                          <div
                            style={{ width: `${xPct}%` }}
                            className="absolute left-0 top-0 h-full rounded-l-lg bg-[#0F4C5C] transition-all duration-200"
                          />
                          <div
                            style={{ left: `${xPct}%`, width: `${yPct}%` }}
                            className="absolute top-0 h-full bg-[#E36414] transition-all duration-200"
                          />
                          <div style={{ left: `${zPct}%` }} className="absolute -top-2 h-16 w-0.5 bg-indigo-600 transition-all duration-200">
                            <span className="absolute -top-5 -translate-x-1/2 whitespace-nowrap rounded bg-indigo-600 px-1.5 py-0.5 text-[10px] font-bold text-white">
                              Z = {draftMosca.z} yr
                            </span>
                          </div>
                        </div>

                        <div className="flex flex-wrap gap-4 text-xs text-slate-600">
                          <span className="flex items-center gap-1.5">
                            <span className="h-2.5 w-2.5 rounded-sm bg-[#0F4C5C]" /> X: Data lifetime ({draftMosca.x} yr)
                          </span>
                          <span className="flex items-center gap-1.5">
                            <span className="h-2.5 w-2.5 rounded-sm bg-[#E36414]" /> Y: Migration ({draftMosca.y} yr)
                          </span>
                          <span className="flex items-center gap-1.5">
                            <span className="h-2.5 w-2.5 rounded-sm bg-indigo-600" /> Z: CRQC horizon ({draftMosca.z} yr)
                          </span>
                        </div>
                      </div>
                    );
                  })()}

                  <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div className="rounded-lg bg-[#f8fafb] p-3 text-xs">
                      <div className="text-[10px] font-semibold uppercase text-slate-500">Committed Baseline</div>
                      <div className="mt-1 font-bold text-slate-900">
                        X={committedMosca.x}, Y={committedMosca.y}, Z={committedMosca.z} ({committedMosca.crit})
                      </div>
                      <div className="text-[11px] text-slate-600">
                        Margin: {committedMargin >= 0 ? `+${committedMargin}` : committedMargin} yr
                      </div>
                    </div>
                    <div className="rounded-lg bg-[#EDF4F6] p-3 text-xs">
                      <div className="text-[10px] font-semibold uppercase text-[#0F4C5C]">Selected Preview</div>
                      <div className="mt-1 font-bold text-[#0F4C5C]">
                        X={draftMosca.x}, Y={draftMosca.y}, Z={draftMosca.z} ({draftMosca.crit})
                      </div>
                      <div className="text-[11px] text-slate-700">
                        Margin: {draftMargin >= 0 ? `+${draftMargin}` : draftMargin} yr
                      </div>
                    </div>
                  </div>
                </div>

                {scan && (
                  <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                    <h3 className="mb-2 text-sm font-bold text-slate-900">Current Committed Severity Counts</h3>
                    <div className="grid grid-cols-3 gap-2 sm:grid-cols-6">
                      {SEV_ORDER.map((sev) => (
                        <div key={sev} className="rounded-lg border border-slate-200 p-2.5 text-center">
                          <div className="text-[10px] font-medium text-slate-500">{getSevMeta(sev).shortLabel}</div>
                          <div className="mt-0.5 text-lg font-extrabold text-slate-900">
                            {scan.severity_counts?.[sev] || 0}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* ===================== 05 MIGRATION PLANNER ===================== */}
          {activeSection === "migration" && (
            <>
              {!scan ? (
                <EmptyScanCallout sectionTitle="Migration Planner" />
              ) : (
                <div className="space-y-4">
                  {[
                    {
                      title: "Immediate Action — Critical & Broken Classical",
                      desc: "Replace broken hashes/ciphers and highest-priority quantum-vulnerable assets first.",
                      items: migrationGroups.immediate,
                      accent: "border-l-red-600",
                    },
                    {
                      title: "Planned Upgrades — High, Medium & Low",
                      desc: "Schedule hybrid or NIST FIPS 203/204/205 migrations aligned with your X/Y/Z timeline.",
                      items: migrationGroups.planned,
                      accent: "border-l-[#E36414]",
                    },
                    {
                      title: "Verify & Classify — Needs Human Review",
                      desc: "Confirm unverified TLS probes, ambiguous contexts, or external dependencies before prioritizing.",
                      items: migrationGroups.review,
                      accent: "border-l-purple-600",
                    },
                    {
                      title: "No quantum vulnerability identified in scanned evidence",
                      desc: "Document in CBOM baseline and continue periodic monitoring.",
                      items: migrationGroups.noAction,
                      accent: "border-l-emerald-600",
                    },
                  ].map((group) => (
                    <section key={group.title} className={`rounded-xl border border-slate-200 border-l-4 ${group.accent} bg-white p-4 shadow-sm`}>
                      <div className="mb-3 flex items-center justify-between">
                        <div>
                          <h3 className="text-sm font-bold text-slate-900">{group.title}</h3>
                          <p className="text-[11px] text-slate-500">{group.desc}</p>
                        </div>
                        <span className="rounded-full bg-slate-100 px-2.5 py-0.5 text-xs font-bold text-slate-700">
                          {group.items.length}
                        </span>
                      </div>
                      {group.items.length === 0 ? (
                        <p className="text-xs text-slate-400">No assets in this migration wave.</p>
                      ) : (
                        <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                          {group.items.map((f, i) => {
                            const alt = f.recommendation?.alternatives?.[0];
                            return (
                              <button
                                key={`${f.id}-${i}`}
                                onClick={() => setSelected(f)}
                                className="rounded-lg border border-slate-200 bg-[#f8fafb] p-3 text-left transition-colors hover:border-[#0F4C5C] hover:bg-[#EDF4F6]/40"
                              >
                                <div className="flex items-start justify-between gap-2">
                                  <div className="font-semibold text-slate-900 text-xs">{f.name}</div>
                                  <span className={`shrink-0 rounded-full border px-2 py-0.5 text-[9px] font-semibold ${getSevMeta(f.risk?.severity).badge}`}>
                                    {getSevMeta(f.risk?.severity).label}
                                  </span>
                                </div>
                                <div className="mt-0.5 font-mono text-[10px] text-slate-500">{f.location}</div>
                                <div className="mt-2 text-[11px] text-slate-700">
                                  <strong>Target:</strong>{" "}
                                  {alt ? `${alt.algorithm} (${alt.standard})` : "No migration required"}
                                </div>
                                {alt?.hybrid_option && (
                                  <div className="mt-0.5 text-[10px] text-[#0F4C5C]">Hybrid: {alt.hybrid_option}</div>
                                )}
                              </button>
                            );
                          })}
                        </div>
                      )}
                    </section>
                  ))}
                </div>
              )}
            </>
          )}

          {/* ===================== 06 REPORTS & CBOM ===================== */}
          {activeSection === "reports" && (
            <>
              {!scan ? (
                <EmptyScanCallout sectionTitle="Reports & CBOM" />
              ) : (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                    <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                      <div className="text-[10px] font-bold uppercase text-[#E36414]">Machine-Readable</div>
                      <h3 className="mt-1 text-sm font-bold text-[#0F4C5C]">CycloneDX 1.6 CBOM</h3>
                      <p className="mt-1 mb-4 text-xs text-slate-500">
                        Exports all 4 cryptographic asset types plus linked software library components. Official JSON Schema validation in CI is scheduled for v3 tests.
                      </p>
                      <a
                        href={`${normalizedApi}/cbom/${scan.scan_id}`}
                        className="block w-full rounded-lg bg-[#0F4C5C] px-3 py-2 text-center text-xs font-semibold text-white hover:bg-[#0c3d4a]"
                      >
                        Download .cdx.json
                      </a>
                    </div>

                    <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                      <div className="text-[10px] font-bold uppercase text-[#E36414]">Spreadsheet Export</div>
                      <h3 className="mt-1 text-sm font-bold text-[#0F4C5C]">Flat Risk CSV</h3>
                      <p className="mt-1 mb-4 text-xs text-slate-500">
                        Formula-injection-safe export of severities, priority scores, Mosca margins, and recommended FIPS targets.
                      </p>
                      <a
                        href={`${normalizedApi}/export/${scan.scan_id}/csv`}
                        className="block w-full rounded-lg bg-slate-800 px-3 py-2 text-center text-xs font-semibold text-white hover:bg-slate-700"
                      >
                        Download CSV Report
                      </a>
                    </div>

                    <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                      <div className="text-[10px] font-bold uppercase text-[#E36414]">Executive Brief</div>
                      <h3 className="mt-1 text-sm font-bold text-[#0F4C5C]">PDF Risk Report</h3>
                      <p className="mt-1 mb-4 text-xs text-slate-500">
                        ReportLab-generated summary with Mosca settings, prioritized assets, and transition guidance.
                      </p>
                      <a
                        href={`${normalizedApi}/export/${scan.scan_id}/pdf`}
                        className="block w-full rounded-lg bg-[#E36414] px-3 py-2 text-center text-xs font-semibold text-white hover:bg-[#c85510]"
                      >
                        Download PDF Report
                      </a>
                    </div>
                  </div>

                  {/* Live CBOM Preview */}
                  <section className="rounded-xl border border-slate-200 bg-white shadow-sm">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3.5">
                      <div>
                        <h3 className="text-sm font-bold text-slate-900">Live CycloneDX 1.6 CBOM Preview</h3>
                        <p className="text-[11px] text-slate-500">
                          {cbomPreview
                            ? `specVersion ${cbomPreview.specVersion || "1.6"} · ${cbomPreview.components?.length || 0} components · ${cbomPreview.dependencies?.length || 0} dependency nodes`
                            : "Fetched directly from /cbom/{scan_id}"}
                        </p>
                      </div>
                      <div className="flex gap-2">
                        <button
                          onClick={loadCbomPreview}
                          disabled={cbomLoading}
                          className="rounded-md border border-slate-300 px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:bg-slate-50"
                        >
                          {cbomLoading ? "Loading..." : "Refresh Preview"}
                        </button>
                        <button
                          onClick={copyCbom}
                          disabled={!cbomPreview}
                          className="rounded-md bg-[#0F4C5C] px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-[#0c3d4a] disabled:opacity-50"
                        >
                          {copiedCbom ? "Copied!" : "Copy JSON"}
                        </button>
                      </div>
                    </div>
                    <div className="p-4">
                      {cbomPreview ? (
                        <pre className="max-h-[420px] overflow-auto rounded-lg bg-[#0d1f26] p-4 font-mono text-[11px] leading-relaxed text-teal-50">
                          {JSON.stringify(cbomPreview, null, 2)}
                        </pre>
                      ) : (
                        <div className="rounded-lg bg-slate-50 p-6 text-center text-xs text-slate-500">
                          {cbomLoading ? "Fetching CBOM JSON from backend..." : "Click Refresh Preview to inspect the generated CBOM."}
                        </div>
                      )}
                    </div>
                  </section>
                </div>
              )}
            </>
          )}
        </main>
      </div>

      {/* ===================== 7-QUESTION FINDING DETAIL DRAWER ===================== */}
      {selected && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-slate-900/40 backdrop-blur-[1px]"
          onClick={() => setSelected(null)}
        >
          <div
            className="flex h-full w-full max-w-xl flex-col overflow-y-auto bg-white shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="sticky top-0 flex items-start justify-between border-b border-slate-200 bg-white px-6 py-4">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${getSevMeta(selected.risk?.severity).badge}`}>
                    {getSevMeta(selected.risk?.severity).label} · {selected.risk?.priority_score ?? "—"}/100
                  </span>
                  <span className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${getQStatusMeta(selected.quantum_status, selected).cls}`}>
                    {getQStatusMeta(selected.quantum_status, selected).label}
                  </span>
                </div>
                <h3 className="mt-2 text-lg font-bold text-[#0F4C5C]">{selected.name}</h3>
                <p className="font-mono text-xs text-slate-500">{selected.location}</p>
              </div>
              <button
                onClick={() => setSelected(null)}
                className="rounded-md border border-slate-200 px-2.5 py-1 text-xs font-semibold text-slate-600 hover:bg-slate-50"
              >
                Close
              </button>
            </div>

            <div className="space-y-4 p-6 text-xs">
              <div className="rounded-lg border border-slate-200 bg-[#f8fafb] p-3.5">
                <div className="mb-1 text-[10px] font-bold uppercase tracking-wider text-[#E36414]">1. What was found?</div>
                <div className="font-semibold text-slate-900">
                  {selected.name} <span className="font-normal text-slate-500">({selected.asset_type})</span>
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-[#f8fafb] p-3.5">
                <div className="mb-1 text-[10px] font-bold uppercase tracking-wider text-[#E36414]">2. Where is it located?</div>
                <div className="font-mono text-[11px] text-slate-800">{selected.location}</div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-[#f8fafb] p-3.5">
                <div className="mb-1 text-[10px] font-bold uppercase tracking-wider text-[#E36414]">3. What is its cryptographic purpose?</div>
                <div className="text-slate-700">{selected.purpose || "Purpose not determined by static context."}</div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-[#f8fafb] p-3.5">
                <div className="mb-1 text-[10px] font-bold uppercase tracking-wider text-[#E36414]">4. Why is it risky?</div>
                <p className="leading-relaxed text-slate-700">{selected.risk?.reason || "No risk rationale recorded."}</p>
                <div className="mt-2 flex flex-wrap gap-3 text-[11px] text-slate-600">
                  <span>Mosca margin: <strong>{selected.risk?.mosca?.margin_years >= 0 ? "+" : ""}{selected.risk?.mosca?.margin_years} yr</strong></span>
                  <span>Criticality: <strong>{selected.risk?.business_criticality}</strong></span>
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-[#f8fafb] p-3.5">
                <div className="mb-1 text-[10px] font-bold uppercase tracking-wider text-[#E36414]">5. How confident is the scan?</div>
                <div className="mb-2 text-slate-700">
                  Detector: <strong>{selected.detector}</strong> · Confidence: <strong>{selected.confidence}</strong>
                </div>
                {selected.evidence && (
                  <pre className="overflow-x-auto rounded-md bg-[#0d1f26] p-3 font-mono text-[11px] text-teal-50">
                    {selected.evidence}
                  </pre>
                )}
              </div>

              <div className="rounded-lg border border-slate-200 bg-[#f8fafb] p-3.5">
                <div className="mb-1 text-[10px] font-bold uppercase tracking-wider text-[#E36414]">6. What replaces it?</div>
                {selected.recommendation?.alternatives?.length > 0 ? (
                  <ul className="space-y-2">
                    {selected.recommendation.alternatives.map((alt, i) => (
                      <li key={i} className="rounded-md border border-slate-200 bg-white p-2.5">
                        <div className="font-semibold text-[#0F4C5C]">
                          {alt.algorithm} <span className="font-normal text-slate-500">({alt.standard})</span>
                        </div>
                        {alt.hybrid_option && (
                          <div className="mt-0.5 text-[11px] text-indigo-700">Hybrid: {alt.hybrid_option}</div>
                        )}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <div className="text-slate-600">No replacement recommended for this asset.</div>
                )}

                {selected.recommendation?.considerations?.length > 0 && (
                  <ul className="mt-2.5 list-disc space-y-1 pl-4 text-[11px] text-slate-600">
                    {selected.recommendation.considerations.map((c, i) => (
                      <li key={i}>{c}</li>
                    ))}
                  </ul>
                )}

                {(selected.recommendation?.diff_before || selected.recommendation?.diff_after) && (
                  <div className="mt-3 space-y-2">
                    {selected.recommendation.diff_before && (
                      <pre className="overflow-x-auto rounded-md border border-red-200 bg-red-50 p-2.5 font-mono text-[11px] text-red-900">
                        {selected.recommendation.diff_before}
                      </pre>
                    )}
                    {selected.recommendation.diff_after && (
                      <pre className="overflow-x-auto rounded-md border border-emerald-200 bg-emerald-50 p-2.5 font-mono text-[11px] text-emerald-900">
                        {selected.recommendation.diff_after}
                      </pre>
                    )}
                  </div>
                )}
              </div>

              <div
                className={`rounded-lg border p-3.5 ${
                  selected.risk?.needs_human_review || selected.risk?.review_reason
                    ? "border-purple-200 bg-purple-50 text-purple-900"
                    : "border-emerald-200 bg-emerald-50 text-emerald-900"
                }`}
              >
                <div className="mb-1 text-[10px] font-bold uppercase tracking-wider">7. What needs human review?</div>
                <div className="leading-relaxed">
                  {selected.risk?.review_reason
                    ? selected.risk.review_reason
                    : selected.risk?.needs_human_review
                    ? "Flagged for manual verification before changing production cryptography."
                    : "No manual review blocker flagged by the deterministic scanner."}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default function Dashboard() {
  return (
    <DashboardErrorBoundary>
      <DashboardInner />
    </DashboardErrorBoundary>
  );
}
