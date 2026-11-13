import React, { useState, useEffect } from 'react';
import { Navbar } from './components/Navbar';
import { Sidebar } from './components/Sidebar';
import { LandingPage } from './pages/LandingPage';
import { Dashboard } from './pages/Dashboard';
import { TargetsScope } from './pages/TargetsScope';
import { NewAssessment } from './pages/NewAssessment';
import { RouteExplorer } from './pages/RouteExplorer';
import { FindingsPage } from './pages/FindingsPage';
import { FindingDetail } from './pages/FindingDetail';
import { RetestPage } from './pages/RetestPage';
import { ReportsPage } from './pages/ReportsPage';
import { ScanHistory } from './pages/ScanHistory';
import { DiagnosticsPage } from './pages/DiagnosticsPage';
import { MethodologyPage } from './pages/MethodologyPage';
import { SettingsPage } from './pages/SettingsPage';
import { FloatingActionMenu } from './components/floating';
import { Engagement, Finding } from './types';
import { api } from './services/api';
import { BrandLogo } from './components/BrandLogo';
import { Menu } from 'lucide-react';

const getViewFromPath = (): string => {
  if (typeof window === 'undefined') return 'landing';
  const path = window.location.pathname.replace(/^\/+|\/+$/g, '').toLowerCase();
  if (!path || path === 'landing' || path === 'home') return 'landing';
  if (path === 'dashboard') return 'dashboard';
  if (path === 'targets' || path === 'engagements') return 'targets';
  if (path === 'assessment' || path === 'new-assessment') return 'assessment';
  if (path === 'routes' || path === 'endpoints' || path === 'inventory') return 'routes';
  if (path === 'findings' || path === 'vulnerabilities') return 'findings';
  if (path === 'finding-detail') return 'finding-detail';
  if (path === 'retest' || path === 'retesting') return 'retesting';
  if (path === 'reports') return 'reports';
  if (path === 'history') return 'history';
  if (path === 'diagnostics') return 'diagnostics';
  if (path === 'methodology' || path === 'docs') return 'methodology';
  if (path === 'settings') return 'settings';
  return 'landing';
};

export const App: React.FC = () => {
  const [currentView, setCurrentView] = useState<string>(getViewFromPath);
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [selectedEngagementId, setSelectedEngagementId] = useState<string | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [loading, setLoading] = useState(true);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  useEffect(() => {
    const handlePopState = () => {
      setCurrentView(getViewFromPath());
    };
    window.addEventListener('popstate', handlePopState);
    return () => window.removeEventListener('popstate', handlePopState);
  }, []);

  const fetchEngagements = async () => {
    try {
      const data = await api.listTargets();
      setEngagements(data);
      if (data.length > 0 && !selectedEngagementId) {
        setSelectedEngagementId(data[0].engagement_id);
      }
    } catch (err) {
      console.error('Failed to load targets', err);
    } finally {
      setLoading(false);
    }
  };

  const fetchFindings = async () => {
    if (!selectedEngagementId) return;
    try {
      const data = await api.listFindings({ engagement_id: selectedEngagementId });
      setFindings(data);
      if (selectedFinding) {
        const updated = data.find((f) => f.finding_id === selectedFinding.finding_id);
        if (updated) setSelectedFinding(updated);
      }
    } catch (err) {
      console.error('Failed to load findings', err);
    }
  };

  useEffect(() => {
    fetchEngagements();
  }, []);

  useEffect(() => {
    fetchFindings();
  }, [selectedEngagementId]);

  const activeEngagement = engagements.find((e) => e.engagement_id === selectedEngagementId) || null;

  const handleSelectEngagement = (id: string) => {
    setSelectedEngagementId(id);
    setSelectedFinding(null);
  };

  const handleNavigate = (view: string) => {
    setCurrentView(view);
    setMobileNavOpen(false);
    const targetPath = view === 'landing' ? '/' : `/${view}`;
    if (window.location.pathname !== targetPath) {
      window.history.pushState({}, '', targetPath);
    }
  };

  return (
    <div className="min-h-screen bg-canvas text-slate-100 flex flex-col font-sans">
      {currentView === 'landing' ? (
        <LandingPage onLaunchWorkbench={() => handleNavigate('dashboard')} />
      ) : (
        <>
          <Navbar currentView={currentView} onNavigate={handleNavigate} />
          <div className="flex-1 flex overflow-hidden relative">
            {/* Mobile Top Sub-Header */}
            <div className="md:hidden absolute top-0 left-0 right-0 z-30 bg-slate-900/95 border-b border-slate-800 px-4 py-2 flex items-center justify-between backdrop-blur">
              <div className="flex items-center gap-2.5">
                <button
                  onClick={() => setMobileNavOpen(true)}
                  className="p-1.5 text-slate-400 hover:text-slate-100 bg-slate-800/80 rounded-lg flex items-center gap-1.5 text-xs font-medium"
                  aria-label="Open Navigation Menu"
                >
                  <Menu className="w-4 h-4 text-cyan-400" />
                  <span>Menu</span>
                </button>
                <BrandLogo size="mark-only" onClick={() => handleNavigate('landing')} className="cursor-pointer" />
              </div>
              <div className="text-[11px] font-mono text-slate-400 truncate max-w-[160px]">
                {activeEngagement ? activeEngagement.name : 'No Target Selected'}
              </div>
            </div>

            <Sidebar
              currentView={currentView}
              onNavigate={handleNavigate}
              engagements={engagements}
              selectedEngagementId={selectedEngagementId}
              onSelectEngagement={handleSelectEngagement}
              mobileOpen={mobileNavOpen}
              onToggleMobile={() => setMobileNavOpen(!mobileNavOpen)}
            />

            <main className="flex-1 overflow-y-auto p-4 md:p-6 lg:p-8 bg-canvas pt-14 md:pt-6">
              {currentView === 'dashboard' && (
                <Dashboard
                  engagement={activeEngagement}
                  engagements={engagements}
                  onSelectEngagement={handleSelectEngagement}
                  findings={findings}
                  onNavigate={handleNavigate}
                  onSelectFinding={(f) => setSelectedFinding(f)}
                />
              )}

              {currentView === 'targets' && (
                <TargetsScope
                  engagements={engagements}
                  onRefresh={fetchEngagements}
                  onSelectEngagement={handleSelectEngagement}
                  selectedEngagementId={selectedEngagementId}
                />
              )}

              {currentView === 'assessment' && (
                <NewAssessment
                  engagement={activeEngagement}
                  onNavigate={handleNavigate}
                  onAssessmentCompleted={fetchFindings}
                />
              )}

              {currentView === 'routes' && (
                <RouteExplorer engagement={activeEngagement} onNavigate={handleNavigate} />
              )}

              {currentView === 'findings' && (
                <FindingsPage
                  findings={findings}
                  engagement={activeEngagement}
                  onNavigate={handleNavigate}
                  onSelectFinding={(f) => setSelectedFinding(f)}
                  onRetestFinding={(f) => setSelectedFinding(f)}
                />
              )}

              {currentView === 'finding-detail' && (
                <FindingDetail
                  finding={selectedFinding}
                  onBack={() => handleNavigate('findings')}
                  onRetest={(f) => {
                    setSelectedFinding(f);
                    handleNavigate('retesting');
                  }}
                  onRefresh={fetchFindings}
                />
              )}

              {currentView === 'retesting' && (
                <RetestPage
                  findings={findings}
                  engagement={activeEngagement}
                  selectedFinding={selectedFinding}
                  onRefresh={fetchFindings}
                  onNavigate={handleNavigate}
                />
              )}

              {currentView === 'reports' && (
                <ReportsPage engagement={activeEngagement} />
              )}

              {currentView === 'history' && (
                <ScanHistory engagement={activeEngagement} onNavigate={handleNavigate} />
              )}

              {currentView === 'diagnostics' && (
                <DiagnosticsPage />
              )}

              {currentView === 'methodology' && (
                <MethodologyPage />
              )}

              {currentView === 'settings' && (
                <SettingsPage />
              )}
            </main>

            {/* Floating Action Menu for Quick Operations */}
            <FloatingActionMenu onNavigate={handleNavigate} />
          </div>
        </>
      )}
    </div>
  );
};
