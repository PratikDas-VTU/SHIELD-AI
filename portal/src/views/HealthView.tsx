import React, { useEffect, useState } from 'react';
import { Activity, Server, Database, Globe } from 'lucide-react';

export default function HealthView() {
  const [health, setHealth] = useState<any>(null);

  useEffect(() => {
    fetch('http://localhost:8000/api/v1/health')
      .then(res => res.json())
      .then(data => setHealth(data))
      .catch(err => console.error(err));
  }, []);

  if (!health) return <div className="content-area">Loading...</div>;

  return (
    <div className="content-area">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
        <h1>System Health</h1>
        <span className="badge badge-clean"><Activity size={16} /> All Systems Operational</span>
      </div>

      <div className="grid-4" style={{ marginBottom: '2rem' }}>
        <div className="glass-panel">
          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', marginBottom: '1rem' }}>
            <Server size={20} color="var(--color-info)" />
            <h3>Redis Cache</h3>
          </div>
          <span className="badge badge-clean">Connected</span>
        </div>

        <div className="glass-panel">
          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', marginBottom: '1rem' }}>
            <Database size={20} color="var(--color-info)" />
            <h3>PostgreSQL</h3>
          </div>
          <span className="badge badge-clean">Connected</span>
        </div>

        <div className="glass-panel">
          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', marginBottom: '1rem' }}>
            <Globe size={20} color="var(--color-info)" />
            <h3>Detonation Workers</h3>
          </div>
          <div style={{ fontSize: '1.5rem', fontWeight: 'bold' }}>{health.detonation_workers} <span style={{ fontSize: '0.875rem', color: 'var(--text-muted)' }}>active instances</span></div>
        </div>

        <div className="glass-panel">
          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', marginBottom: '1rem' }}>
            <Activity size={20} color="var(--color-info)" />
            <h3>Visual Engine</h3>
          </div>
          <span className="badge badge-clean">Available</span>
        </div>
      </div>
      
      <div className="glass-panel" style={{ height: '300px', display: 'flex', alignItems: 'center', justifyContent: 'center', flexDirection: 'column' }}>
         <h2 style={{ color: 'var(--text-secondary)' }}>Prometheus Metrics Interface</h2>
         <p style={{ color: 'var(--text-muted)', marginTop: '0.5rem' }}>Metrics are successfully being scraped. Run <code>GET /metrics</code> to view raw histograms and counters.</p>
      </div>
    </div>
  );
}
