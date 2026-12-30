import { useEffect, useState, useCallback } from "react";
import CVSSCalculator from "./CVSSCalculator";

const API = "http://127.0.0.1:8000";

// Default values for a new finding
const initialForm = {
  engagement_id: "",
  title: "",
  severity: "Medium",
  cvss_vector: "",
  cvss_score: null,
  cvss_severity: null,
  owasp_category: "",
  endpoint: "",
  description: "",
  reproduction_steps: "",
  remediation: ""
};

export default function FindingForm({ finding, onClose, onSaved }) {

  const [form, setForm] = useState(initialForm);
  const [engagements, setEngagements] = useState([]);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [evidence, setEvidence] = useState([]);
const [selectedFile, setSelectedFile] = useState(null);
const [evidenceDescription, setEvidenceDescription] = useState("");
const [uploading, setUploading] = useState(false);
const [evidenceError, setEvidenceError] = useState("");
const [newEvidenceIds, setNewEvidenceIds] = useState([]);
const handleCVSSChange = useCallback((result) => {
  setForm(prev => ({
    ...prev,
    cvss_vector: result?.vector || "",
    cvss_score: result?.score ?? null,
    cvss_severity: result?.severity || null,
    severity: result
      ? (result.severity === "None" ? "Informational" : result.severity)
      : prev.severity
  }));
}, []);

  // Load engagements when the form opens
  useEffect(() => {

    fetch(`${API}/engagements`)
      .then(res => {
        if (!res.ok) throw new Error("Failed to load engagements");
        return res.json();
      })
      .then(setEngagements)
      .catch(() => setError("Could not load engagements"));

    // If editing an existing finding, populate the form
    if (finding) {
      setForm({
        ...initialForm,
        ...finding,
        engagement_id: String(finding.engagement_id)
      });
    }

  }, [finding]);

useEffect(() => {
  if (!finding?.id) {
    setEvidence([]);
    return;
  }

  fetch(`${API}/findings/${finding.id}/evidence`)
    .then((res) => {
      if (!res.ok) throw new Error("Could not load evidence");
      return res.json();
    })
    .then(setEvidence)
    .catch(() => setEvidence([]));
}, [finding?.id]);

  // Update individual form fields
  function update(field, value) {
    setForm(prev => ({
      ...prev,
      [field]: value
    }));
  }

  // Submit the form to FastAPI
  async function submit(e) {

    e.preventDefault();
    setSaving(true);
    setError("");

    try {

      const payload = {
        ...form,
        engagement_id: Number(form.engagement_id)
      };

      const response = await fetch(
        finding
          ? `${API}/findings/${finding.id}`
          : `${API}/findings`,
        {
          method: finding ? "PUT" : "POST",
          headers: {
            "Content-Type": "application/json"
          },
          body: JSON.stringify(payload)
        }
      );

      if (!response.ok) {
        throw new Error("Unable to save finding");
      }

      onSaved();
      onClose();

    } catch (err) {

      setError(err.message);

    } finally {

      setSaving(false);

    }
  }

  async function handleCancel() {
    for (const evidenceId of newEvidenceIds) {
      try {
        await fetch(`${API}/evidence/${evidenceId}`, {
          method: "DELETE"
        });
      } catch (err) {
        console.error("Could not delete temporary evidence:", err);
      }
    }
  
    onClose();
  }
async function deleteEvidence(evidenceId) {
  const confirmed = window.confirm(
    "Are you sure you want to delete this evidence?"
  );

  if (!confirmed) return;

  try {
    const response = await fetch(`${API}/evidence/${evidenceId}`, {
      method: "DELETE"
    });

    if (!response.ok) {
      throw new Error("Could not delete evidence.");
    }

    setEvidence(prev =>
      prev.filter(item => item.id !== evidenceId)
    );

    setNewEvidenceIds(prev =>
      prev.filter(id => id !== evidenceId)
    );

  } catch (err) {
    setEvidenceError(err.message);
  }
}

async function uploadEvidence() {

  if (!finding?.id) {
    setEvidenceError("Save the finding before uploading evidence.");
    return;
  }

  if (!selectedFile) {
    setEvidenceError("Please select a file first.");
    return;
  }

  const data = new FormData();
  data.append("file", selectedFile);
  data.append("description", evidenceDescription);

  setUploading(true);
  setEvidenceError("");

  try {
    const response = await fetch(
      `${API}/findings/${finding.id}/evidence`,
      {
        method: "POST",
        body: data
      }
    );

    if (!response.ok) {
      const result = await response.json();
      throw new Error(result.detail || "Upload failed");
    }

    const refreshed = await fetch(
      `${API}/findings/${finding.id}/evidence`
    );
    const uploadResult = await response.json();

    setNewEvidenceIds(prev => [
     ...prev,
    uploadResult.evidence_id
  ]);
    if (!refreshed.ok) {
      throw new Error("Uploaded, but could not refresh evidence list");
    }

    setEvidence(await refreshed.json());
    setSelectedFile(null);
    setEvidenceDescription("");

    const fileInput = document.getElementById("evidence-file");
    if (fileInput) fileInput.value = "";

  } catch (err) {
    setEvidenceError(err.message);
  } finally {
    setUploading(false);
  }
}
  return (
    <div className="modal-overlay">

      <form className="finding-form" onSubmit={submit}>

        <div className="form-header">
          <h2>{finding ? "Edit Finding" : "New Finding"}</h2>
          <button type="button" onClick={onClose}>×</button>
        </div>

        <label>Engagement</label>

        <select
          required
          value={form.engagement_id}
          onChange={e => update("engagement_id", e.target.value)}
        >
          <option value="">Select engagement</option>

          {engagements.map(item => (
            <option key={item.id} value={item.id}>
              {item.name}
            </option>
          ))}
        </select>

        <label>Finding title</label>

        <input
          required
          value={form.title}
          onChange={e => update("title", e.target.value)}
        />

        <label>Severity</label>

        <select
          value={form.severity}
          onChange={e => update("severity", e.target.value)}
        >
          {["Critical", "High", "Medium", "Low", "Informational"].map(s => (
            <option key={s}>{s}</option>
          ))}
        </select>

        <CVSSCalculator
  initialVector={form.cvss_vector}
  onChange={handleCVSSChange}
/>

        <label>OWASP category</label>

        <input
          value={form.owasp_category}
          onChange={e => update("owasp_category", e.target.value)}
          placeholder="e.g. A03:2021 – Injection"
        />

        <label>Affected endpoint</label>

        <input
          value={form.endpoint}
          onChange={e => update("endpoint", e.target.value)}
          placeholder="http://localhost:3000/..."
        />

        <label>Description</label>

        <textarea
          value={form.description}
          onChange={e => update("description", e.target.value)}
        />

        <label>Reproduction steps</label>

        <textarea
          value={form.reproduction_steps}
          onChange={e => update("reproduction_steps", e.target.value)}
        />

        <label>Remediation</label>

        <textarea
          value={form.remediation}
          onChange={e => update("remediation", e.target.value)}
        />
{finding && (
  <div className="evidence-section">
    <h3>Evidence Attachments</h3>
    <p>Upload screenshots or documents supporting this finding.</p>

    <label>Select evidence file</label>
    <input
      id="evidence-file"
      type="file"
      accept=".png,.jpg,.jpeg,.webp,.pdf,.txt"
      onChange={(e) => setSelectedFile(e.target.files[0] || null)}
    />

    <label>Evidence description</label>
    <input
      type="text"
      value={evidenceDescription}
      onChange={(e) => setEvidenceDescription(e.target.value)}
      placeholder="e.g. Screenshot showing the vulnerability"
    />

    <button
      type="button"
      disabled={uploading || !selectedFile}
      onClick={uploadEvidence}
    >
      {uploading ? "Uploading..." : "Upload Evidence"}
    </button>

    {evidenceError && (
      <p className="error">{evidenceError}</p>
    )}

    <h4>Uploaded Evidence ({evidence.length})</h4>

    {evidence.length === 0 ? (
      <p>No evidence uploaded yet.</p>
    ) : (
      <ul>
        {evidence.map((item) => (
          <li key={item.id}>
            <strong>{item.filename}</strong>
            {item.description && <span> — {item.description}</span>}
            {" "}
            <a
              href={`${API}/evidence/${item.id}/download`}
              target="_blank"
              rel="noreferrer"
            >
              Download
            </a>
            <button
              type="button"
              onClick={() => deleteEvidence(item.id)}
            >
              Delete
            </button>
          </li>
        ))}
      </ul>
    )}
  </div>
)}

        {error && <p className="error">{error}</p>}

        <div className="form-actions">

        <button type="button" onClick={handleCancel}>
           Cancel
        </button>

          <button type="submit" disabled={saving}>
            {saving ? "Saving..." : "Save Finding"}
          </button>

        </div>

      </form>

    </div>
  );
}
