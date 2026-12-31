
import { useEffect, useState } from "react";

const API = "http://127.0.0.1:8000";

export default function RetestPanel({ finding, onClose, onUpdated }) {
  const [result, setResult] = useState("Still Vulnerable");
  const [notes, setNotes] = useState("");
  const [history, setHistory] = useState([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  async function loadHistory() {
    setLoading(true);
    setError("");

    try {
      const response = await fetch(
        `${API}/findings/${finding.id}/retests`
      );

      if (!response.ok) {
        throw new Error("Could not load retest history.");
      }

      setHistory(await response.json());
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadHistory();
  }, [finding.id]);

  async function submitRetest(e) {
    e.preventDefault();

    if (!notes.trim()) {
      setError("Please enter the retest observations.");
      return;
    }

    setSaving(true);
    setError("");

    try {
      const response = await fetch(
        `${API}/findings/${finding.id}/retests`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            result,
            notes: notes.trim()
          })
        }
      );

      if (!response.ok) {
        const data = await response.json();
        throw new Error(data.detail || "Could not save retest.");
      }

      setNotes("");
      await loadHistory();
      await onUpdated();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="modal-overlay">
      <div className="finding-form">
        <div className="form-header">
          <div>
            <h2>Retest Finding</h2>
            <p>#{finding.id} · {finding.title}</p>
          </div>
          <button type="button" onClick={onClose}>×</button>
        </div>

        <p>
          <strong>Current status:</strong> {finding.status}
        </p>

        <form onSubmit={submitRetest}>
          <label>Retest result</label>

          <select
            value={result}
            onChange={(e) => setResult(e.target.value)}
          >
            <option value="Fixed">Fixed</option>
            <option value="Still Vulnerable">Still Vulnerable</option>
            <option value="Partially Fixed">Partially Fixed</option>
          </select>

          <label>Retest observations</label>

          <textarea
            required
            rows={5}
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="Describe the test performed, observed response and whether the vulnerability persists..."
          />

          {error && <p className="error">{error}</p>}

          <div className="form-actions">
            <button type="button" onClick={onClose}>
              Close
            </button>

            <button type="submit" disabled={saving}>
              {saving ? "Saving..." : "Save Retest"}
            </button>
          </div>
        </form>

        <hr />

        <h3>Retest History ({history.length})</h3>

        {loading ? (
          <p>Loading retest history...</p>
        ) : history.length === 0 ? (
          <p>No retests recorded yet.</p>
        ) : (
          <div>
            {history.map((item) => (
              <div
                key={item.id}
                style={{
                  border: "1px solid #ddd",
                  borderRadius: "8px",
                  padding: "12px",
                  marginBottom: "10px"
                }}
              >
                <strong>{item.result}</strong>

                <small style={{ display: "block", marginTop: "5px" }}>
                  {new Date(item.tested_at).toLocaleString()}
                </small>

                <p style={{ whiteSpace: "pre-wrap" }}>
                  {item.notes || "No notes provided."}
                </p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
