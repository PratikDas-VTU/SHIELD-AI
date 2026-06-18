import React from 'react';
import { BrowserRouter, Routes, Route, Link, useLocation } from 'react-router-dom';
import { Shield, LayoutDashboard, Search, FileSearch, HardDrive, Activity } from 'lucide-react';

// Placeholders for views
import DashboardView from './views/DashboardView';
const Dashboard = () => <DashboardView />;
import ExplorerView from './views/ExplorerView';
const Explorer = () => <ExplorerView />;
import ArtifactView from './views/ArtifactView';
const ArtifactViewer = () => <ArtifactView />;
import HealthView from './views/HealthView';
const SystemHealth = () => <HealthView />;

// We will implement Investigation View fully next
import InvestigationView from './views/InvestigationView';

const Sidebar = () => {
  const location = useLocation();
  
  const navItems = [
    { path: '/', label: 'Dashboard', icon: <LayoutDashboard size={20} /> },
    { path: '/explorer', label: 'Email Explorer', icon: <Search size={20} /> },
    { path: '/investigate/test_shadow_001', label: 'Investigation (Demo)', icon: <FileSearch size={20} /> },
    { path: '/artifacts', label: 'Artifact Viewer', icon: <HardDrive size={20} /> },
    { path: '/health', label: 'System Health', icon: <Activity size={20} /> },
  ];

  return (
    <aside className="sidebar">
      <div className="sidebar-logo">
        <Shield size={28} />
        <span>SHIELD</span>
      </div>
      <nav className="nav-menu">
        {navItems.map((item) => (
          <Link 
            key={item.path} 
            to={item.path} 
            className={`nav-item ${location.pathname === item.path || location.pathname.startsWith(item.path.split('/test')[0]) ? 'active' : ''}`}
          >
            {item.icon}
            {item.label}
          </Link>
        ))}
      </nav>
    </aside>
  );
};

const Topbar = () => {
  return (
    <header className="topbar">
      <div>
        <span className="badge badge-info">v1.0.0-GA</span>
      </div>
      <div>
        <span style={{ color: 'var(--text-secondary)' }}>Admin User</span>
      </div>
    </header>
  );
};

function App() {
  return (
    <BrowserRouter>
      <div className="app-container">
        <Sidebar />
        <main className="main-content">
          <Topbar />
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/explorer" element={<Explorer />} />
            <Route path="/investigate/:id" element={<InvestigationView />} />
            <Route path="/artifacts" element={<ArtifactViewer />} />
            <Route path="/health" element={<SystemHealth />} />
          </Routes>
        </main>
      </div>
    </BrowserRouter>
  );
}

export default App;
