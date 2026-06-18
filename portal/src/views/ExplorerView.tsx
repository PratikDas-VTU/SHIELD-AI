import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Search, Filter, ShieldAlert, CheckCircle, AlertTriangle } from 'lucide-react';

export default function ExplorerView() {
  const [emails, setEmails] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch('http://localhost:8000/api/v1/verdicts?limit=50')
      .then(res => res.json())
      .then(data => {
        setEmails(data.items || []);
        setLoading(false);
      })
      .catch(err => {
        console.error(err);
        setLoading(false);
      });
  }, []);

  const getBadgeClass = (status: string) => {
    if (status === 'Clean') return 'badge-clean';
    if (status === 'Suspicious') return 'badge-suspicious';
    if (status === 'Malicious') return 'badge-malicious';
    return 'badge-info';
  };

  const getIcon = (status: string) => {
    if (status === 'Clean') return <CheckCircle size={14} />;
    if (status === 'Suspicious') return <AlertTriangle size={14} />;
    if (status === 'Malicious') return <ShieldAlert size={14} />;
    return <Info size={14} />;
  };

  return (
    <div className="content-area">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
        <h1>Email Explorer</h1>
        <div style={{ display: 'flex', gap: '1rem' }}>
          <div style={{ position: 'relative' }}>
            <Search size={18} style={{ position: 'absolute', left: '10px', top: '10px', color: 'var(--text-muted)' }} />
            <input type="text" placeholder="Search Document ID..." style={{ padding: '0.5rem 1rem 0.5rem 2.5rem', borderRadius: '6px', border: '1px solid var(--glass-border)', background: 'var(--bg-tertiary)', color: 'var(--text-primary)' }} />
          </div>
          <button className="btn btn-outline"><Filter size={18} /> Filters</button>
        </div>
      </div>

      <div className="glass-panel" style={{ padding: 0, overflow: 'hidden' }}>
        <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left' }}>
          <thead>
            <tr style={{ background: 'var(--bg-tertiary)', borderBottom: '1px solid var(--glass-border)' }}>
              <th style={{ padding: '1rem' }}>Document ID</th>
              <th style={{ padding: '1rem' }}>Timestamp</th>
              <th style={{ padding: '1rem' }}>Verdict</th>
              <th style={{ padding: '1rem' }}>Score</th>
              <th style={{ padding: '1rem' }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={5} style={{ padding: '2rem', textAlign: 'center' }}>Loading explorer...</td></tr>
            ) : (
              emails.map((email) => (
                <tr key={email.document_id} style={{ borderBottom: '1px solid var(--glass-border)' }}>
                  <td style={{ padding: '1rem', fontWeight: '500' }}>{email.document_id}</td>
                  <td style={{ padding: '1rem', color: 'var(--text-secondary)' }}>{new Date(email.timestamp).toLocaleString()}</td>
                  <td style={{ padding: '1rem' }}>
                    <span className={`badge ${getBadgeClass(email.final_verdict)}`}>
                      {getIcon(email.final_verdict)} {email.final_verdict}
                    </span>
                    {email.needs_review && <span className="badge badge-suspicious" style={{ marginLeft: '0.5rem' }}>Review</span>}
                  </td>
                  <td style={{ padding: '1rem' }}>{(email.prediction_score * 100).toFixed(1)}%</td>
                  <td style={{ padding: '1rem' }}>
                    <Link to={`/investigate/${email.document_id}`} className="btn btn-outline" style={{ fontSize: '0.85rem', padding: '0.25rem 0.75rem' }}>Investigate</Link>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
