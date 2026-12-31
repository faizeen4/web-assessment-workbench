
import FindingForm from "./FindingForm";
import RetestPanel from "./RetestPanel";
import { useEffect, useState } from "react";
import {
  ShieldCheck,
  LayoutDashboard,
  ClipboardList,
  FileSearch,
  FolderOpen,
  Settings,
  Plus,
  AlertTriangle,
  CheckCircle,
  Clock,
  Search,
  Upload,
  RefreshCw,
  X,
  FileJson
} from "lucide-react";
import "./App.css";

const API = "http://127.0.0.1:8000";
const ENGAGEMENT_ID = 1;

function getErrorMessage(data, fallback) {
  if (typeof data?.detail === "string") {
    return data.detail;
  }

  if (data?.detail) {
    return JSON.stringify(data.detail, null, 2);
  }

  if (typeof data?.message === "string") {
    return data.message;
  }

  return fallback;
}

function App() {
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [showForm, setShowForm] = useState(false);
  const [editingFinding, setEditingFinding] = useState(null);
  const [retestingFinding, setRetestingFinding] = useState(null);
  // ZAP importer state
  const [showImporter, setShowImporter] = useState(false);
  const [zapFile, setZapFile] = useState(null);
  const [candidates, setCandidates] = useState([]);
  const [selectedIds, setSelectedIds] = useState([]);
  const [importLoading, setImportLoading] = useState(false);
  const [importMessage, setImportMessage] = useState("");
  const [importError, setImportError] = useState("");

  async function loadFindings() {
    setLoading(true);
    setError("");

    try {
      const response = await fetch(`${API}/findings`);

      if (!response.ok) {
        throw new Error("Could not retrieve findings");
      }

      const data = await response.json();
      setFindings(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

async function deleteFinding(finding) {
  const confirmed = window.confirm(
    `Are you sure you want to permanently delete "${finding.title}"?\n\nThis will also delete its evidence and retest history.`
  );

  if (!confirmed) return;

  try {
    const response = await fetch(
      `${API}/findings/${finding.id}`,
      { method: "DELETE" }
    );

    if (!response.ok) {
      throw new Error("Could not delete finding.");
    }

    await loadFindings();

  } catch (err) {
    setError(err.message);
  }
}

  useEffect(() => {
    loadFindings();
  }, []);

  const count = (severity) =>
    findings.filter(
      (f) => f.severity?.toLowerCase() === severity.toLowerCase()
    ).length;

  const filteredFindings = findings.filter((f) =>
    `${f.title} ${f.endpoint || ""}`
      .toLowerCase()
      .includes(search.toLowerCase())
  );

  function openImporter() {
    setShowImporter(true);
    setZapFile(null);
    setCandidates([]);
    setSelectedIds([]);
    setImportMessage("");
    setImportError("");
  }

  async function previewZapReport() {
    if (!zapFile) {
      setImportError("Select a ZAP JSON report first.");
      return;
    }

    setImportLoading(true);
    setImportError("");
    setImportMessage("");
    setCandidates([]);
    setSelectedIds([]);

    try {
      const formData = new FormData();
 
      formData.append("file", zapFile);

      const response = await fetch(
  `${API}/imports/zap/preview?engagement_id=${ENGAGEMENT_ID}`,
  {
        method: "POST",
        body: formData
      });

      const data = await response.json();

      if (!response.ok) {
  throw new Error(
    getErrorMessage(data, "Could not preview ZAP report")
  );
}

      const items = data.candidates || data.findings || [];

      setCandidates(items);

      setSelectedIds(
        items
          .filter((item) => item.default_selected === true)
          .map((item) => item.candidate_id || item.id)
      );

      if (items.length === 0) {
        setImportMessage("No matching candidates were found in this report.");
      }
    } catch (err) {
      setImportError(err.message);
    } finally {
      setImportLoading(false);
    }
  }

  function toggleCandidate(id) {
    setSelectedIds((previous) =>
      previous.includes(id)
        ? previous.filter((item) => item !== id)
        : [...previous, id]
    );
  }

  async function confirmImport() {
    if (!zapFile || selectedIds.length === 0) {
      setImportError("Select at least one finding to import.");
      return;
    }

    setImportLoading(true);
    setImportError("");
    setImportMessage("");

    try {
      const formData = new FormData();
      formData.append("engagement_id", ENGAGEMENT_ID);
      formData.append("candidate_ids", selectedIds.join(","));
      formData.append("file", zapFile);

      const response = await fetch(`${API}/imports/zap/confirm`, {
        method: "POST",
        body: formData
      });

      const data = await response.json();

      if (!response.ok) {
  throw new Error(
    getErrorMessage(data, "Import failed")
  );
}

      setImportMessage(
        `Successfully imported ${data.imported_count} finding(s).`
      );

      await loadFindings();
      setCandidates([]);
      setSelectedIds([]);
      setZapFile(null);
    } catch (err) {
      setImportError(err.message);
    } finally {
      setImportLoading(false);
    }
  }

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <ShieldCheck size={28} />
          <span>CEH<span className="brand-accent">Workbench</span></span>
        </div>

        <div className="nav-label">WORKSPACE</div>

        <nav>
          <a className="nav-item active"><LayoutDashboard /> Dashboard</a>
          <a className="nav-item"><ClipboardList /> Engagements</a>
          <a className="nav-item"><FileSearch /> Findings</a>
          <a className="nav-item"><FolderOpen /> Evidence</a>
        </nav>

        <div className="nav-label">TOOLS</div>
        <nav>
          <a className="nav-item"><Settings /> Settings</a>
        </nav>

        <div className="sidebar-footer">
          <ShieldCheck size={18} />
          <span>Local Assessment Environment</span>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div>
            <span className="breadcrumb">Workspace / Dashboard</span>
            <h1>Assessment Overview</h1>
          </div>

          <div style={{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
            <button className="primary-button" onClick={openImporter}>
              <Upload size={16} /> Import ZAP Report
            </button>

            <button
              className="primary-btn"
              onClick={() => {
                setEditingFinding(null);
                setShowForm(true);
              }}
            >
              <Plus size={17} /> New Finding
            </button>
          </div>
        </header>

        <section className="welcome">
          <div>
            <span className="eyebrow">SECURITY ASSESSMENT WORKSPACE</span>
            <h2>Web Security Assessment</h2>
            <p>Monitor vulnerabilities, manage findings and track remediation.</p>
          </div>
          <ShieldCheck size={55} />
        </section>

        <section className="stats-grid">
          <Stat title="Total Findings" value={findings.length}
            icon={<FileSearch />} />

          <Stat title="Critical" value={count("Critical")}
            icon={<AlertTriangle />} color="critical" />

          <Stat title="High" value={count("High")}
            icon={<AlertTriangle />} color="high" />

          <Stat title="Medium" value={count("Medium")}
            icon={<Clock />} color="medium" />

          <Stat title="Low" value={count("Low")}
            icon={<CheckCircle />} color="low" />
        </section>

        <section className="findings-panel">
          <div className="panel-header">
            <div>
              <h2>Security Findings</h2>
              <p>Recorded vulnerabilities across your engagements</p>
            </div>

            <button
              className="primary-button"
              onClick={() => {
                setEditingFinding(null);
                setShowForm(true);
              }}
            >
              <Plus size={16} />
              New Finding
            </button>
          </div>

          <div className="table-toolbar">
            <div className="search-box">
              <Search size={17} />
              <input
                placeholder="Search findings or endpoints..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
          </div>

          {loading ? (
            <p className="message">Loading findings...</p>
          ) : error ? (
            <p className="message error">{error}</p>
          ) : (
            <div className="table-wrapper">
              <table>
                <thead>
                  <tr>
                    <th>Finding</th>
                    <th>Severity</th>
                    <th>Endpoint</th>
                    <th>Status</th>
                    <th>Actions</th>
                  </tr>
                </thead>

                <tbody>
                  {filteredFindings.map((finding) => (
                    <tr
                      key={finding.id}
                      className="clickable-row"
                      onClick={() => {
                        setEditingFinding(finding);
                        setShowForm(true);
                      }}
                    >
                      <td>
                        <strong>{finding.title}</strong>
                        <small>#{finding.id}</small>
                      </td>
                      <td>
                        <span className={`severity ${finding.severity.toLowerCase()}`}>
                          {finding.severity}
                        </span>
                      </td>
                      <td>{finding.endpoint || "—"}</td>
                      <td>
                        <span className="status">{finding.status}</span>
                      </td>
                      <td>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setRetestingFinding(finding);
                        }}
                        style={{
                          background: "#e0e7ff",
                          color: "#3730a3",
                          border: "1px solid #c7d2fe",
                          borderRadius: "6px",
                          padding: "6px 12px",
                          cursor: "pointer",
                          marginRight: "6px"
                        }}
                       >
                        Retest
                      </button>
                        <button
                          type="button"
                          onClick={(e) => {
                          e.stopPropagation();
                          deleteFinding(finding);
                        }}
                        style={{
                          background: "#fee2e2",
                          color: "#b91c1c",
                          border: "1px solid #fecaca",
                          borderRadius: "6px",
                          padding: "6px 12px",
                          cursor: "pointer"
                         }}
                        >
                         Delete
                       </button>
                     </td>
                    </tr>
                  ))}

                  {filteredFindings.length === 0 && (
                    <tr>
                      <td colSpan="5" className="empty">
                        No findings found.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {showImporter && (
          <div style={overlayStyle}>
            <div style={modalStyle}>
              <div style={modalHeaderStyle}>
                <div>
                  <h2 style={{ margin: 0 }}>Import ZAP Report</h2>
                  <p style={{ margin: "5px 0 0", color: "#777" }}>
                    Engagement #{ENGAGEMENT_ID} · OWASP Juice Shop
                  </p>
                </div>
                <button
                  onClick={() => setShowImporter(false)}
                  style={closeButtonStyle}
                  aria-label="Close importer"
                >
                  <X size={20} />
                </button>
              </div>

              <div style={{ marginTop: 20 }}>
                <label style={{ display: "block", marginBottom: 8 }}>
                  <strong>Upload ZAP JSON report</strong>
                </label>

                <div style={uploadBoxStyle}>
                  <FileJson size={30} />
                  <input
                    type="file"
                    accept=".json,application/json"
                    onChange={(e) => {
                      setZapFile(e.target.files[0] || null);
                      setCandidates([]);
                      setSelectedIds([]);
                      setImportError("");
                      setImportMessage("");
                    }}
                  />
                  {zapFile && (
                    <small>{zapFile.name}</small>
                  )}
                </div>

                <button
                  className="primary-button"
                  onClick={previewZapReport}
                  disabled={!zapFile || importLoading}
                  style={{ marginTop: 12 }}
                > 
  {importLoading ? "Generating preview..." : "Preview Report"}
</button>
              </div>

              {importError && (
                <p style={errorStyle}>{importError}</p>
              )}

              {importMessage && (
                <p style={successStyle}>{importMessage}</p>
              )}

              {candidates.length > 0 && (
                <div style={{ marginTop: 24 }}>
                  <div style={modalHeaderStyle}>
                    <div>
                      <h3 style={{ margin: 0 }}>Detected Findings</h3>
                      <p style={{ color: "#777", margin: "5px 0" }}>
                        {selectedIds.length} of {candidates.length} selected
                      </p>
                    </div>

                    <button
                      onClick={() => {
                        if (selectedIds.length === candidates.length) {
                          setSelectedIds([]);
                        } else {
                          setSelectedIds(
                            candidates.map((item) =>
                              item.candidate_id || item.id
                            )
                          );
                        }
                      }}
                      style={textButtonStyle}
                    >
                      {selectedIds.length === candidates.length
                        ? "Deselect all"
                        : "Select all"}
                    </button>
                  </div>

                  <div style={candidateListStyle}>
                    {candidates.map((item) => {
                      const id = item.candidate_id || item.id;
                      const title = item.title || item.name || "Unnamed alert";

                      return (
                        <label key={id} style={candidateStyle}>
                          <input
                            type="checkbox"
                            checked={selectedIds.includes(id)}
                            onChange={() => toggleCandidate(id)}
                          />

                          <div style={{ flex: 1, minWidth: 0 }}>
                            <strong>{title}</strong>
                            <div style={{ fontSize: 12, color: "#777", marginTop: 4 }}>
                              {item.endpoint || item.url || "Endpoint not provided"}
                            </div>
                            {item.duplicate && (
                              <small style={{ color: "#b7791f" }}>
                                Possible duplicate
                              </small>
                            )}
                          </div>

                          <span className={`severity ${(item.severity || "Informational").toLowerCase()}`}>
                            {item.severity || "Informational"}
                          </span>
                        </label>
                      );
                    })}
                  </div>

                  <button
                    className="primary-button"
                    onClick={confirmImport}
                    disabled={selectedIds.length === 0 || importLoading}
                    style={{ marginTop: 16 }}
                  >
                    {importLoading ? "Importing..." : `Import ${selectedIds.length} Selected`}
                  </button>
                </div>
              )}
            </div>
          </div>
        )}

        {showForm && (
          <FindingForm
            finding={editingFinding}
            onClose={() => setShowForm(false)}
            onSaved={loadFindings}
          />
        )}
        {retestingFinding && (
          <RetestPanel
            finding={retestingFinding}
            onClose={() => setRetestingFinding(null)}
            onUpdated={loadFindings}
          />
         )}
      </main>
    </div>
  );
}

function Stat({ title, value, icon, color }) {
  return (
    <div className="stat-card">
      <div className={`stat-icon ${color || ""}`}>{icon}</div>
      <div>
        <p>{title}</p>
        <h2>{value}</h2>
      </div>
    </div>
  );
}

const overlayStyle = {
  position: "fixed",
  inset: 0,
  background: "rgba(0,0,0,0.55)",
  zIndex: 1000,
  display: "flex",
  justifyContent: "center",
  alignItems: "center",
  padding: 20
};

const modalStyle = {
  background: "#fff",
  color: "#222",
  width: "min(850px, 100%)",
  maxHeight: "90vh",
  overflowY: "auto",
  borderRadius: 12,
  padding: 24,
  boxShadow: "0 15px 50px rgba(0,0,0,0.2)"
};

const modalHeaderStyle = {
  display: "flex",
  justifyContent: "space-between",
  alignItems: "center",
  gap: 12
};

const closeButtonStyle = {
  border: 0,
  background: "transparent",
  cursor: "pointer",
  padding: 6
};

const uploadBoxStyle = {
  border: "1px dashed #aaa",
  borderRadius: 8,
  padding: 18,
  display: "flex",
  flexDirection: "column",
  alignItems: "center",
  gap: 10
};

const candidateListStyle = {
  border: "1px solid #ddd",
  borderRadius: 8,
  marginTop: 12,
  maxHeight: 320,
  overflowY: "auto"
};

const candidateStyle = {
  display: "flex",
  alignItems: "center",
  gap: 12,
  padding: 12,
  borderBottom: "1px solid #eee",
  cursor: "pointer"
};

const textButtonStyle = {
  border: 0,
  background: "transparent",
  color: "#2563eb",
  cursor: "pointer"
};

const errorStyle = {
  color: "#b91c1c",
  background: "#fee2e2",
  padding: 10,
  borderRadius: 6
};

const successStyle = {
  color: "#166534",
  background: "#dcfce7",
  padding: 10,
  borderRadius: 6
};

export default App;

