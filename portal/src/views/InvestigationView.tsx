import React, { useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';
import { AlertTriangle, CheckCircle, Info, ShieldAlert, ChevronRight, Activity } from 'lucide-react';
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Cell } from 'recharts';

export default function InvestigationView() {
  const { id } = useParams();
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch(`http://localhost:8000/api/v1/verdicts/${id}`)
      .then(res => res.json())
      .then(data => {
        // Convert dictionary of SHAP to array for Recharts
        if (data.shap_explanations && !Array.isArray(data.shap_explanations)) {
            data.shap_explanations = Object.entries(data.shap_explanations).map(([k, v]) => ({ name: k, value: v }));
        }
        setData(data);
        setLoading(false);
      })
      .catch(err => {
        console.error(err);
        setLoading(false);
      });
  }, [id]);

  if (loading) return <div className="content-area">Loading investigation...</div>;

  const getBadgeClass = (status: string) => {
    if (status === 'Clean') return 'badge-clean';
    if (status === 'Suspicious') return 'badge-suspicious';
    if (status === 'Malicious') return 'badge-malicious';
    return 'badge-info';
  };

  const getIcon = (status: string) => {
    if (status === 'Clean') return <CheckCircle size={16} />;
    if (status === 'Suspicious') return <AlertTriangle size={16} />;
    if (status === 'Malicious') return <ShieldAlert size={16} />;
    return <Info size={16} />;
  };

  return (
    <div className="content-area">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '2rem' }}>
        <div>
          <h1>Investigation: {data.document_id}</h1>
          <p style={{ color: 'var(--text-secondary)' }}>Model {data.model_version} • {new Date(data.timestamp).toLocaleString()}</p>
        </div>
        <div style={{ display: 'flex', gap: '1rem' }}>
          {data.needs_review && <span className="badge badge-suspicious">Needs Review</span>}
          <button className="btn btn-clean"><CheckCircle size={18} /> Mark True Positive</button>
          <button className="btn btn-outline"><AlertTriangle size={18} /> Mark False Positive</button>
        </div>
      </div>

      <div className="grid-3">
        {/* Verdict Card */}
        <div className="glass-panel" style={{ gridColumn: 'span 1' }}>
          <h2>Final Verdict</h2>
          <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', marginTop: '1rem' }}>
            <div style={{ fontSize: '3rem', fontWeight: 'bold', color: 'var(--color-malicious)' }}>
              {data.final_verdict}
            </div>
          </div>
          <div style={{ marginTop: '1rem' }}>
            <h3>Prediction Score</h3>
            <div style={{ background: 'var(--bg-tertiary)', height: '8px', borderRadius: '4px', overflow: 'hidden' }}>
              <div style={{ background: 'var(--color-malicious)', width: `${data.prediction_score * 100}%`, height: '100%' }}></div>
            </div>
            <p style={{ textAlign: 'right', marginTop: '0.25rem', fontSize: '0.875rem' }}>{(data.prediction_score * 100).toFixed(1)}%</p>
          </div>
        </div>

        {/* Decision Timeline */}
        <div className="glass-panel" style={{ gridColumn: 'span 2' }}>
          <h2>Decision Timeline</h2>
          <div className="timeline" style={{ marginTop: '1.5rem' }}>
            {data.decision_timeline.map((event: any, i: number) => (
              <div key={i} className="timeline-item">
                <div className={`timeline-node ${event.status}`}></div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                  <div>
                    <h3 style={{ margin: 0, color: 'var(--text-primary)', textTransform: 'none' }}>{event.engine}</h3>
                    <span className={`badge ${getBadgeClass(event.status)}`} style={{ marginTop: '0.25rem' }}>
                      {getIcon(event.status)} {event.status}
                    </span>
                  </div>
                  <span style={{ color: 'var(--text-muted)', fontSize: '0.875rem' }}>+{event.time_offset_ms}ms</span>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* SHAP Waterfall Chart */}
        <div className="glass-panel" style={{ gridColumn: 'span 3', height: '400px' }}>
          <h2>SHAP Feature Explanations</h2>
          <p style={{ color: 'var(--text-secondary)', marginBottom: '1rem' }}>Global feature contribution to final prediction score</p>
          <ResponsiveContainer width="100%" height="80%">
            <BarChart layout="vertical" data={data.shap_explanations} margin={{ top: 5, right: 30, left: 150, bottom: 5 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--glass-border)" horizontal={false} />
              <XAxis type="number" stroke="var(--text-muted)" />
              <YAxis dataKey="name" type="category" stroke="var(--text-primary)" tick={{fill: 'var(--text-secondary)'}} />
              <Tooltip cursor={{fill: 'var(--bg-tertiary)'}} contentStyle={{ background: 'var(--bg-secondary)', border: '1px solid var(--glass-border)', borderRadius: '8px' }} />
              <Bar dataKey="value" fill="var(--color-info)" radius={[0, 4, 4, 0]}>
                {data.shap_explanations.map((entry: any, index: number) => (
                  <Cell key={`cell-${index}`} fill={entry.value > 0 ? 'var(--color-malicious)' : 'var(--color-clean)'} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
}
