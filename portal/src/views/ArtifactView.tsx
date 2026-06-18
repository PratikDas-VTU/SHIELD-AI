import React, { useState } from 'react';
import { HardDrive, Camera, FileCode, Search } from 'lucide-react';

export default function ArtifactView() {
  const [docId, setDocId] = useState('test_shadow_001');

  return (
    <div className="content-area">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
        <h1>Artifact Vault</h1>
        <div style={{ display: 'flex', gap: '1rem', width: '300px' }}>
          <div style={{ position: 'relative', flex: 1 }}>
            <Search size={18} style={{ position: 'absolute', left: '10px', top: '10px', color: 'var(--text-muted)' }} />
            <input 
              type="text" 
              value={docId}
              onChange={(e) => setDocId(e.target.value)}
              placeholder="Document ID..." 
              style={{ width: '100%', padding: '0.5rem 1rem 0.5rem 2.5rem', borderRadius: '6px', border: '1px solid var(--glass-border)', background: 'var(--bg-tertiary)', color: 'var(--text-primary)' }} 
            />
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="glass-panel" style={{ height: '500px', display: 'flex', flexDirection: 'column' }}>
          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', marginBottom: '1rem' }}>
            <Camera size={20} color="var(--color-info)" />
            <h2>Detonation Screenshot</h2>
          </div>
          <div style={{ flex: 1, background: '#000', borderRadius: '8px', display: 'flex', alignItems: 'center', justifyContent: 'center', border: '1px solid var(--glass-border)', overflow: 'hidden', position: 'relative' }}>
             {/* Mocking the screenshot fetch */}
             <div style={{ position: 'absolute', inset: 0, backgroundImage: 'linear-gradient(45deg, #111 25%, transparent 25%, transparent 75%, #111 75%, #111), linear-gradient(45deg, #111 25%, transparent 25%, transparent 75%, #111 75%, #111)', backgroundSize: '20px 20px', backgroundPosition: '0 0, 10px 10px', opacity: 0.5 }}></div>
             <div style={{ zIndex: 1, textAlign: 'center' }}>
               <Camera size={48} color="var(--text-muted)" style={{ marginBottom: '1rem' }} />
               <p style={{ color: 'var(--text-secondary)' }}>GET /api/v1/artifacts/{docId}/screenshot.png</p>
               <span className="badge badge-info" style={{ marginTop: '1rem' }}>Simulated</span>
             </div>
          </div>
        </div>

        <div className="glass-panel" style={{ height: '500px', display: 'flex', flexDirection: 'column' }}>
          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', marginBottom: '1rem' }}>
            <FileCode size={20} color="var(--color-info)" />
            <h2>DOM Capture Snapshot</h2>
          </div>
          <div style={{ flex: 1, background: 'var(--bg-tertiary)', borderRadius: '8px', padding: '1rem', border: '1px solid var(--glass-border)', overflowY: 'auto', fontFamily: 'monospace', fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
             &lt;!DOCTYPE html&gt;<br/>
             &lt;html lang="en"&gt;<br/>
             &lt;head&gt;<br/>
             &nbsp;&nbsp;&lt;title&gt;Microsoft Login Security Verification&lt;/title&gt;<br/>
             &nbsp;&nbsp;&lt;script src="https://obfuscated-malware.com/payload.js"&gt;&lt;/script&gt;<br/>
             &lt;/head&gt;<br/>
             &lt;body&gt;<br/>
             &nbsp;&nbsp;&lt;div id="login-container"&gt;<br/>
             &nbsp;&nbsp;&nbsp;&nbsp;&lt;h2&gt;Action Required: Update Password&lt;/h2&gt;<br/>
             &nbsp;&nbsp;&nbsp;&nbsp;&lt;form action="post.php"&gt;<br/>
             &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&lt;input type="password" name="pwd" /&gt;<br/>
             &nbsp;&nbsp;&nbsp;&nbsp;&lt;/form&gt;<br/>
             &nbsp;&nbsp;&lt;/div&gt;<br/>
             &lt;/body&gt;<br/>
             &lt;/html&gt;
          </div>
        </div>
      </div>
    </div>
  );
}
