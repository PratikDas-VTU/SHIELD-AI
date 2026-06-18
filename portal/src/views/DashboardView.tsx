import React, { useEffect, useState } from 'react';
import { Activity, ShieldCheck, ShieldAlert, Mail } from 'lucide-react';

export default function DashboardView() {
  const [stats, setStats] = useState<any>(null);

  useEffect(() => {
    fetch('http://localhost:8000/api/v1/stats')
      .then(res => res.json())
      .then(data => {
        setStats({
          total_analyzed: data.total_analyzed || 0,
          needs_review_queue: data.needs_review_queue || 0,
          verdict_distribution: {
            Clean: data.verdict_distribution?.Clean || 0,
            Suspicious: data.verdict_distribution?.Suspicious || 0,
            Malicious: data.verdict_distribution?.Malicious || 0
          }
        });
      })
      .catch(err => console.error(err));
  }, []);

  if (!stats) return <div className="content-area">Loading...</div>;

  return (
    <div className="content-area">
      <h1>Operational Overview</h1>
      
      <div className="grid-4" style={{ marginBottom: '2rem' }}>
        <div className="glass-panel">
          <div style={{ display: 'flex', justifyContent: 'space-between' }}>
            <h3 style={{ color: 'var(--text-secondary)' }}>Total Processed</h3>
            <Mail size={20} color="var(--color-info)" />
          </div>
          <div style={{ fontSize: '2rem', fontWeight: 'bold', marginTop: '0.5rem' }}>
            {stats.total_analyzed.toLocaleString()}
          </div>
        </div>
        
        <div className="glass-panel">
          <div style={{ display: 'flex', justifyContent: 'space-between' }}>
            <h3 style={{ color: 'var(--color-clean)' }}>Clean Emails</h3>
            <ShieldCheck size={20} color="var(--color-clean)" />
          </div>
          <div style={{ fontSize: '2rem', fontWeight: 'bold', marginTop: '0.5rem' }}>
            {stats.verdict_distribution.Clean.toLocaleString()}
          </div>
        </div>

        <div className="glass-panel">
          <div style={{ display: 'flex', justifyContent: 'space-between' }}>
            <h3 style={{ color: 'var(--color-malicious)' }}>Malicious Blocks</h3>
            <ShieldAlert size={20} color="var(--color-malicious)" />
          </div>
          <div style={{ fontSize: '2rem', fontWeight: 'bold', marginTop: '0.5rem' }}>
            {stats.verdict_distribution.Malicious.toLocaleString()}
          </div>
        </div>

        <div className="glass-panel">
          <div style={{ display: 'flex', justifyContent: 'space-between' }}>
            <h3 style={{ color: 'var(--color-suspicious)' }}>Needs Review</h3>
            <Activity size={20} color="var(--color-suspicious)" />
          </div>
          <div style={{ fontSize: '2rem', fontWeight: 'bold', marginTop: '0.5rem' }}>
            {stats.needs_review_queue}
          </div>
          <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: '0.5rem' }}>Action required</p>
        </div>
      </div>

      <div className="grid-2">
        <div className="glass-panel" style={{ height: '350px' }}>
          <h2>Live Escalation Feed</h2>
          <div style={{ marginTop: '1rem', borderTop: '1px solid var(--glass-border)' }}>
            {[1,2,3,4].map(i => (
              <div key={i} style={{ padding: '1rem 0', borderBottom: '1px solid var(--glass-border)', display: 'flex', justifyContent: 'space-between' }}>
                <div>
                  <div style={{ fontWeight: '500' }}>doc_anomaly_00{i}</div>
                  <div style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>CrossModal Brand Conflict detected. Missing SPF.</div>
                </div>
                <span className="badge badge-suspicious" style={{ height: 'fit-content' }}>Review</span>
              </div>
            ))}
          </div>
        </div>
        
        <div className="glass-panel" style={{ height: '350px' }}>
          <h2>System Health Glance</h2>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', marginTop: '1rem' }}>
             <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
               <span>Tier 1 Latency</span>
               <span style={{ color: 'var(--color-clean)' }}>12 ms</span>
             </div>
             <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
               <span>Tier 2 Queue</span>
               <span style={{ color: 'var(--color-clean)' }}>0</span>
             </div>
             <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
               <span>Detonation Worker</span>
               <span className="badge badge-clean">Active</span>
             </div>
          </div>
        </div>
      </div>
    </div>
  );
}
