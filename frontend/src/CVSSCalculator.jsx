
import { useEffect, useMemo, useState } from "react";

const metrics = [
  {
    key: "AV",
    label: "Attack Vector",
    options: [["N", "Network"], ["A", "Adjacent"], ["L", "Local"], ["P", "Physical"]]
  },
  {
    key: "AC",
    label: "Attack Complexity",
    options: [["L", "Low"], ["H", "High"]]
  },
  {
    key: "PR",
    label: "Privileges Required",
    options: [["N", "None"], ["L", "Low"], ["H", "High"]]
  },
  {
    key: "UI",
    label: "User Interaction",
    options: [["N", "None"], ["R", "Required"]]
  },
  {
    key: "S",
    label: "Scope",
    options: [["U", "Unchanged"], ["C", "Changed"]]
  },
  {
    key: "C",
    label: "Confidentiality",
    options: [["N", "None"], ["L", "Low"], ["H", "High"]]
  },
  {
    key: "I",
    label: "Integrity",
    options: [["N", "None"], ["L", "Low"], ["H", "High"]]
  },
  {
    key: "A",
    label: "Availability",
    options: [["N", "None"], ["L", "Low"], ["H", "High"]]
  }
];

const emptyMetrics = {
  AV: "", AC: "", PR: "", UI: "",
  S: "", C: "", I: "", A: ""
};

function parseVector(vector) {
  const result = { ...emptyMetrics };

  if (vector?.startsWith("CVSS:3.1/")) {
    vector.split("/").slice(1).forEach(part => {
      const [key, value] = part.split(":");
      if (key in result) result[key] = value;
    });
  }

  return result;
}

function roundup(value) {
  const integer = Math.round(value * 100000);

  if (integer % 10000 === 0) {
    return integer / 100000;
  }

  return (Math.floor(integer / 10000) + 1) / 10;
}

function calculateCVSS(m) {
  if (Object.values(m).some(value => !value)) return null;

  const av = { N: 0.85, A: 0.62, L: 0.55, P: 0.20 }[m.AV];
  const ac = { L: 0.77, H: 0.44 }[m.AC];

  const prValues = m.S === "U"
    ? { N: 0.85, L: 0.62, H: 0.27 }
    : { N: 0.85, L: 0.68, H: 0.50 };

  const pr = prValues[m.PR];
  const ui = { N: 0.85, R: 0.62 }[m.UI];
  const impactValues = { N: 0, L: 0.22, H: 0.56 };

  const c = impactValues[m.C];
  const i = impactValues[m.I];
  const a = impactValues[m.A];

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);

  const impact = m.S === "U"
    ? 6.42 * iss
    : 7.52 * (iss - 0.029) -
      3.25 * Math.pow(iss - 0.02, 15);

  const exploitability = 8.22 * av * ac * pr * ui;

  let score = 0;

  if (impact > 0) {
    score = m.S === "U"
      ? roundup(Math.min(impact + exploitability, 10))
      : roundup(Math.min(1.08 * (impact + exploitability), 10));
  }

  let severity = "None";
  if (score >= 9) severity = "Critical";
  else if (score >= 7) severity = "High";
  else if (score >= 4) severity = "Medium";
  else if (score > 0) severity = "Low";

  const vector = "CVSS:3.1" +
    metrics.map(metric => `/${metric.key}:${m[metric.key]}`).join("");

  return { score, severity, vector };
}

export default function CVSSCalculator({ onChange, initialVector }) {
  const [values, setValues] = useState(() => parseVector(initialVector));

  useEffect(() => {
    setValues(parseVector(initialVector));
  }, [initialVector]);

  const result = useMemo(() => calculateCVSS(values), [values]);

  useEffect(() => {
    onChange(result);
  }, [result, onChange]);

  function updateMetric(key, value) {
    setValues(previous => ({ ...previous, [key]: value }));
  }

  return (
    <section className="cvss-section">
      <div className="cvss-heading">
        <div>
          <h3>CVSS v3.1 Calculator</h3>
          <p>Choose the metrics based on the verified vulnerability.</p>
        </div>
        <span className="cvss-version">CVSS 3.1</span>
      </div>

      <div className="cvss-grid">
        {metrics.map(metric => (
          <label key={metric.key}>
            {metric.label}
            <select
              value={values[metric.key]}
              onChange={e => updateMetric(metric.key, e.target.value)}
            >
              <option value="">Select value</option>
              {metric.options.map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
          </label>
        ))}
      </div>

      <div className="cvss-result">
        {result ? (
          <>
            <div>
              <span>Base Score</span>
              <strong>{result.score.toFixed(1)}</strong>
            </div>
            <div>
              <span>Severity</span>
              <strong>{result.severity}</strong>
            </div>
            <div className="cvss-vector">
              <span>Vector String</span>
              <code>{result.vector}</code>
            </div>
          </>
        ) : (
          <p>Select all eight metrics to calculate the CVSS score.</p>
        )}
      </div>
    </section>
  );
}
