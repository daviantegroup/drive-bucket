import React, { Suspense, lazy, useCallback, useEffect, useState } from 'react';
import {
  Alert,
  AlertActionCloseButton,
  AlertGroup,
  Button,
  Content,
  Flex,
  Label,
  Masthead,
  MastheadBrand,
  MastheadContent,
  MastheadLogo,
  MastheadMain,
  MastheadToggle,
  Nav,
  NavItem,
  NavList,
  Page,
  PageSection,
  PageSidebar,
  PageSidebarBody,
  PageToggleButton,
  Spinner,
  Toolbar,
  ToolbarContent,
  ToolbarGroup,
  ToolbarItem,
} from '@patternfly/react-core';
import {
  BarsIcon,
  CloudUploadAltIcon,
  CodeIcon,
  CogIcon,
  DatabaseIcon,
  FolderOpenIcon,
  MoonIcon,
  ServerIcon,
  SignOutAltIcon,
  SunIcon,
  TachometerAltIcon,
} from '@patternfly/react-icons';
import { OverviewResponse, api, setUnauthorizedHandler } from './api';
import { Logo } from './components/Logo';
import { LoginView } from './components/LoginView';
import { ErrorBoundary } from './components/ErrorBoundary';
import { LegalFooter } from './components/LegalFooter';

const OverviewView = lazy(() =>
  import('./components/OverviewView').then((m) => ({ default: m.OverviewView }))
);
const FileExplorerView = lazy(() =>
  import('./components/FileExplorerView').then((m) => ({ default: m.FileExplorerView }))
);
const DrivesView = lazy(() =>
  import('./components/DrivesView').then((m) => ({ default: m.DrivesView }))
);
const VolumesView = lazy(() =>
  import('./components/VolumesView').then((m) => ({ default: m.VolumesView }))
);
const QuickConnectView = lazy(() =>
  import('./components/QuickConnectView').then((m) => ({ default: m.QuickConnectView }))
);
const SettingsView = lazy(() =>
  import('./components/SettingsView').then((m) => ({ default: m.SettingsView }))
);

type Tab = 'overview' | 'explorer' | 'drives' | 'volumes' | 'connect' | 'settings';

interface ToastItem {
  id: number;
  title: string;
  variant: 'success' | 'danger' | 'info' | 'warning';
}

export const App: React.FC = () => {
  const [authChecked, setAuthChecked] = useState(false);
  const [username, setUsername] = useState<string | null>(null);
  const [sessionNotice, setSessionNotice] = useState<string>('');
  const [tab, setTab] = useState<Tab>('overview');
  const [windowRange, setWindowRange] = useState('1h');
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [overviewError, setOverviewError] = useState('');
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [backingUp, setBackingUp] = useState(false);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const selectTab = (next: Tab) => {
    setTab(next);
    setSidebarOpen(false);
  };

  // Match OS/browser theme automatically, with manual override toggle
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    const saved = localStorage.getItem('dbkt_theme');
    if (saved === 'dark') return true;
    if (saved === 'light') return false;
    return window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? true;
  });

  useEffect(() => {
    document.documentElement.classList.toggle('pf-v6-theme-dark', darkMode);
  }, [darkMode]);

  useEffect(() => {
    const mq = window.matchMedia?.('(prefers-color-scheme: dark)');
    if (!mq) return;
    const onChange = (e: MediaQueryListEvent) => {
      if (!localStorage.getItem('dbkt_theme')) {
        setDarkMode(e.matches);
      }
    };
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const toggleTheme = () => {
    setDarkMode((prev) => {
      const next = !prev;
      localStorage.setItem('dbkt_theme', next ? 'dark' : 'light');
      return next;
    });
  };

  const pushToast = useCallback(
    (title: string, variant: 'success' | 'danger' | 'info' | 'warning' = 'info') => {
      const id = Date.now() + Math.floor(Math.random() * 1000);
      setToasts((prev) => [...prev.slice(-4), { id, title, variant }]);
      setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 4500);
    },
    []
  );

  // Global 401 handler so expired sessions immediately redirect to sign-in with context
  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUsername(null);
      setOverview(null);
      setSessionNotice('Your session has expired. Please sign in again.');
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  const fetchOverview = useCallback(
    async (win = windowRange) => {
      try {
        const res = await api.overview(win);
        setOverview(res);
        setOverviewError('');
      } catch (err) {
        setOverviewError(err instanceof Error ? err.message : 'Failed to load telemetry');
      }
    },
    [windowRange]
  );

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (params.get('tab') === 'settings') {
      setTab('settings');
    }
    const oauthState = params.get('oauth');
    const oauthErr = params.get('oauth_error');
    if (oauthState === 'connected') {
      pushToast('Google Drive connected successfully', 'success');
    } else if (oauthErr) {
      pushToast(`Google sign-in failed (${oauthErr})`, 'danger');
    }
    if (params.has('tab') || params.has('oauth') || params.has('oauth_error')) {
      window.history.replaceState({}, '', window.location.pathname);
    }
  }, [pushToast]);

  useEffect(() => {
    api
      .me()
      .then((res) => {
        if (res.authenticated) {
          setUsername(res.username || 'admin');
        }
      })
      .catch(() => {})
      .finally(() => setAuthChecked(true));
  }, []);

  useEffect(() => {
    if (!username) return;
    fetchOverview(windowRange);
    const t = setInterval(() => {
      if (document.visibilityState === 'visible') {
        fetchOverview(windowRange);
      }
    }, 10000);
    return () => clearInterval(t);
  }, [username, windowRange, fetchOverview]);

  const handleBackupCatalog = async () => {
    setBackingUp(true);
    try {
      await api.backupCatalog();
      pushToast('Catalog backup completed', 'success');
      fetchOverview();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Catalog backup failed', 'danger');
    } finally {
      setBackingUp(false);
    }
  };

  const handleLogout = async () => {
    await api.logout().catch(() => {});
    setUsername(null);
    setOverview(null);
    setSessionNotice('');
  };

  if (!authChecked) {
    return (
      <div style={{ display: 'flex', height: '100vh', alignItems: 'center', justifyContent: 'center' }}>
        <Spinner aria-label="Loading console" />
      </div>
    );
  }

  if (!username) {
    return (
      <LoginView
        notice={sessionNotice}
        onSuccess={(u) => {
          setSessionNotice('');
          setUsername(u);
        }}
      />
    );
  }

  const masthead = (
    <Masthead>
      <MastheadMain>
        <MastheadToggle>
          <PageToggleButton
            variant="plain"
            aria-label="Global navigation"
            isSidebarOpen={sidebarOpen}
            onSidebarToggle={() => setSidebarOpen((v) => !v)}
          >
            <BarsIcon />
          </PageToggleButton>
        </MastheadToggle>
        <MastheadBrand>
          <MastheadLogo component="span">
            <span className="dbkt-masthead-brand">
              <Logo size={26} />
              <span className="dbkt-masthead-title">drive-bucket</span>
              {overview?.version && (
                <Label isCompact color="blue">
                  {overview.version}
                </Label>
              )}
            </span>
          </MastheadLogo>
        </MastheadBrand>
      </MastheadMain>
      <MastheadContent>
        <Toolbar isStatic className="dbkt-masthead-toolbar">
          <ToolbarContent>
            <ToolbarGroup
              align={{ default: 'alignEnd' }}
              gap={{ default: 'gapXs', md: 'gapSm' }}
              alignItems="center"
            >
              {overview && (
                <ToolbarItem visibility={{ default: 'hidden', md: 'visible' }}>
                  <Label
                    isCompact
                    color={
                      overview.kms_provider === 'oci-kms' ||
                      overview.kms_provider === 'vault-transit' ||
                      overview.vault_enabled
                        ? 'green'
                        : 'grey'
                    }
                  >
                    {overview.kms_provider === 'oci-kms'
                      ? 'OCI KMS'
                      : overview.kms_provider === 'vault-transit'
                        ? 'Vault Transit'
                        : overview.vault_enabled
                          ? 'Vault Connected'
                          : 'Local Key'}
                  </Label>
                </ToolbarItem>
              )}
              <ToolbarItem>
                <Button
                  variant="secondary"
                  size="sm"
                  icon={<CloudUploadAltIcon />}
                  isLoading={backingUp}
                  isDisabled={backingUp}
                  aria-label="Backup catalog"
                  onClick={handleBackupCatalog}
                >
                  <span className="dbkt-hide-xs">Backup Catalog</span>
                </Button>
              </ToolbarItem>
              <ToolbarItem>
                <Button
                  variant="plain"
                  aria-label="Toggle dark or light theme"
                  onClick={toggleTheme}
                >
                  {darkMode ? <SunIcon /> : <MoonIcon />}
                </Button>
              </ToolbarItem>
              <ToolbarItem>
                <Button
                  variant="plain"
                  aria-label="Sign out"
                  icon={<SignOutAltIcon />}
                  onClick={handleLogout}
                >
                  <span className="dbkt-hide-xs">{username}</span>
                </Button>
              </ToolbarItem>
            </ToolbarGroup>
          </ToolbarContent>
        </Toolbar>
      </MastheadContent>
    </Masthead>
  );

  const sidebar = (
    <PageSidebar isSidebarOpen={sidebarOpen}>
      <PageSidebarBody style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', height: '100%' }}>
        <Nav aria-label="Console navigation">
          <NavList>
            <NavItem isActive={tab === 'overview'} onClick={() => selectTab('overview')}>
              <Flex alignItems={{ default: 'alignItemsCenter' }} gap={{ default: 'gapSm' }}>
                <TachometerAltIcon />
                <span>Overview</span>
              </Flex>
            </NavItem>
            <NavItem isActive={tab === 'explorer'} onClick={() => selectTab('explorer')}>
              <Flex alignItems={{ default: 'alignItemsCenter' }} gap={{ default: 'gapSm' }}>
                <FolderOpenIcon />
                <span>Files</span>
              </Flex>
            </NavItem>
            <NavItem isActive={tab === 'drives'} onClick={() => selectTab('drives')}>
              <Flex alignItems={{ default: 'alignItemsCenter' }} gap={{ default: 'gapSm' }}>
                <ServerIcon />
                <span>Virtual Drives</span>
              </Flex>
            </NavItem>
            <NavItem isActive={tab === 'volumes'} onClick={() => selectTab('volumes')}>
              <Flex alignItems={{ default: 'alignItemsCenter' }} gap={{ default: 'gapSm' }}>
                <DatabaseIcon />
                <span>Volumes</span>
              </Flex>
            </NavItem>
            <NavItem isActive={tab === 'connect'} onClick={() => selectTab('connect')}>
              <Flex alignItems={{ default: 'alignItemsCenter' }} gap={{ default: 'gapSm' }}>
                <CodeIcon />
                <span>Connect</span>
              </Flex>
            </NavItem>
            <NavItem isActive={tab === 'settings'} onClick={() => selectTab('settings')}>
              <Flex alignItems={{ default: 'alignItemsCenter' }} gap={{ default: 'gapSm' }}>
                <CogIcon />
                <span>Google Drive</span>
              </Flex>
            </NavItem>
          </NavList>
        </Nav>

        <div className="dbkt-sidebar-footer">
          <div style={{ fontWeight: 600, marginBottom: 4 }}>Encryption</div>
          <Content component="small" style={{ display: 'block' }}>
            AES-256-GCM
          </Content>
          {overview && (
            <div style={{ marginTop: 6 }}>
              <Label isCompact color="green">
                {overview.kms_provider === 'oci-kms'
                  ? 'OCI KMS'
                  : overview.kms_provider === 'vault-transit'
                    ? 'Vault Transit'
                    : overview.vault_enabled
                      ? 'Vault active'
                      : 'Local key'}
              </Label>
            </div>
          )}
        </div>
      </PageSidebarBody>
    </PageSidebar>
  );

  const viewFallback = (
    <div style={{ display: 'flex', justifyContent: 'center', padding: 48 }}>
      <Spinner aria-label="Loading view" />
    </div>
  );

  return (
    <>
      <Page
        masthead={masthead}
        sidebar={sidebar}
        footer={
          <div className="pf-v6-c-page__footer">
            <LegalFooter overview={overview} />
          </div>
        }
        isManagedSidebar={false}
        onPageResize={(_e, { mobileView }) => {
          if (mobileView) setSidebarOpen(false);
        }}
      >
        <PageSection isFilled>
          <ErrorBoundary>
            {overviewError && tab === 'overview' && (
              <Alert
                variant="danger"
                isInline
                title={overviewError}
                style={{ marginBottom: 16 }}
                actionLinks={
                  <Button variant="link" isInline onClick={() => fetchOverview(windowRange)}>
                    Retry
                  </Button>
                }
              />
            )}
            <Suspense fallback={viewFallback}>
              {tab === 'overview' && overview && (
                <OverviewView
                  data={overview}
                  windowRange={windowRange}
                  onChangeWindow={(w) => {
                    setWindowRange(w);
                    fetchOverview(w);
                  }}
                  onRefresh={() => fetchOverview(windowRange)}
                  onToast={pushToast}
                />
              )}
              {tab === 'overview' && !overview && !overviewError && viewFallback}
              {tab === 'explorer' && (
                <FileExplorerView
                  maxUploadBytes={overview?.max_upload_bytes}
                  onToast={pushToast}
                  onDataChanged={() => fetchOverview(windowRange)}
                />
              )}
              {tab === 'drives' && (
                <DrivesView
                  onToast={pushToast}
                  onDataChanged={() => fetchOverview(windowRange)}
                />
              )}
              {tab === 'volumes' && <VolumesView />}
              {tab === 'connect' && overview && (
                <QuickConnectView data={overview} onToast={pushToast} />
              )}
              {tab === 'settings' && (
                <SettingsView
                  onToast={pushToast}
                  onStatusChanged={() => fetchOverview(windowRange)}
                />
              )}
            </Suspense>
          </ErrorBoundary>
        </PageSection>
      </Page>

      <AlertGroup isToast isLiveRegion className="dbkt-toast-group">
        {toasts.map((t) => (
          <Alert
            key={t.id}
            variant={t.variant}
            title={t.title}
            actionClose={
              <AlertActionCloseButton
                onClose={() => setToasts((prev) => prev.filter((x) => x.id !== t.id))}
              />
            }
          />
        ))}
      </AlertGroup>
    </>
  );
};
