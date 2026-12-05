import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  CardBody,
  CardTitle,
  ClipboardCopy,
  Content,
  Flex,
  FlexItem,
  Form,
  FormGroup,
  FormHelperText,
  Grid,
  GridItem,
  HelperText,
  HelperTextItem,
  Label,
  Spinner,
  TextInput,
  Title,
} from '@patternfly/react-core';
import {
  CheckCircleIcon,
  ExternalLinkAltIcon,
  SyncAltIcon,
  UploadIcon,
} from '@patternfly/react-icons';
import { GDriveStatus, api, formatBytes } from '../api';

interface Props {
  onToast: (title: string, variant?: 'success' | 'danger' | 'info' | 'warning') => void;
  onStatusChanged: () => void;
}

export const SettingsView: React.FC<Props> = ({ onToast, onStatusChanged }) => {
  const [status, setStatus] = useState<GDriveStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const jsonInputRef = useRef<HTMLInputElement | null>(null);
  const [clientId, setClientId] = useState('');
  const [clientSecret, setClientSecret] = useState('');
  const [savingCreds, setSavingCreds] = useState(false);
  const [credsError, setCredsError] = useState('');

  const [startingOAuth, setStartingOAuth] = useState(false);
  const [startingManualOAuth, setStartingManualOAuth] = useState(false);
  const [manualAuthURL, setManualAuthURL] = useState('');
  const [manualCodeInput, setManualCodeInput] = useState('');
  const [completingManual, setCompletingManual] = useState(false);
  const [oauthError, setOauthError] = useState('');
  const [testing, setTesting] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.gdriveStatus();
      setStatus(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load Google Drive status');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleUploadSecretJSON = async (file: File) => {
    setCredsError('');
    setSavingCreds(true);
    try {
      const text = await file.text();
      await api.gdriveSaveCredentials({ client_secret_json: text });
      onToast('Google OAuth credentials saved', 'success');
      await load();
      onStatusChanged();
    } catch (err) {
      setCredsError(err instanceof Error ? err.message : 'Invalid client_secret.json file');
    } finally {
      setSavingCreds(false);
    }
  };

  const handleSaveManualCreds = async (e: React.FormEvent) => {
    e.preventDefault();
    setCredsError('');
    if (!clientId.trim() || !clientSecret.trim()) {
      setCredsError('Both Client ID and Client Secret are required.');
      return;
    }
    setSavingCreds(true);
    try {
      await api.gdriveSaveCredentials({
        client_id: clientId.trim(),
        client_secret: clientSecret.trim(),
      });
      setClientId('');
      setClientSecret('');
      onToast('Google OAuth credentials saved', 'success');
      await load();
      onStatusChanged();
    } catch (err) {
      setCredsError(err instanceof Error ? err.message : 'Failed to save credentials');
    } finally {
      setSavingCreds(false);
    }
  };

  const handleSignInWithGoogle = async () => {
    setOauthError('');
    setStartingOAuth(true);
    try {
      const res = await api.gdriveStartOAuth('auto');
      window.location.href = res.auth_url;
    } catch (err) {
      setOauthError(err instanceof Error ? err.message : 'Failed to start Google sign-in');
      setStartingOAuth(false);
    }
  };

  const handleStartManualOAuth = async () => {
    setOauthError('');
    setStartingManualOAuth(true);
    try {
      const res = await api.gdriveStartOAuth('manual');
      setManualAuthURL(res.auth_url);
      window.open(res.auth_url, '_blank', 'noopener,noreferrer');
    } catch (err) {
      setOauthError(err instanceof Error ? err.message : 'Failed to start manual Google sign-in');
    } finally {
      setStartingManualOAuth(false);
    }
  };

  const handleCompleteManualOAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!manualCodeInput.trim()) {
      setOauthError('Paste the redirected http://127.0.0.1/?code=... URL or authorization code.');
      return;
    }
    setOauthError('');
    setCompletingManual(true);
    try {
      await api.gdriveCompleteOAuth(manualCodeInput.trim());
      setManualAuthURL('');
      setManualCodeInput('');
      onToast('Google Drive connected successfully', 'success');
      await load();
      onStatusChanged();
    } catch (err) {
      setOauthError(err instanceof Error ? err.message : 'Failed to verify authorization code');
    } finally {
      setCompletingManual(false);
    }
  };

  const handleTest = async () => {
    setTesting(true);
    try {
      const res = await api.gdriveTest();
      const quotaNote =
        res.quota_total_bytes > 0
          ? ` (${formatBytes(res.quota_used_bytes)} / ${formatBytes(res.quota_total_bytes)})`
          : '';
      onToast(`Google Drive connection verified${quotaNote}`, 'success');
      await load();
      onStatusChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Connection test failed', 'danger');
    } finally {
      setTesting(false);
    }
  };

  const handleDisconnect = async () => {
    setDisconnecting(true);
    try {
      await api.gdriveDisconnect();
      onToast('Google Drive disconnected', 'info');
      await load();
      onStatusChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to disconnect', 'danger');
    } finally {
      setDisconnecting(false);
    }
  };

  if (loading) {
    return (
      <div style={{ display: 'flex', justifyContent: 'center', padding: 48 }}>
        <Spinner aria-label="Loading Google Drive settings" />
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <Flex
        justifyContent={{ default: 'justifyContentSpaceBetween' }}
        alignItems={{ default: 'alignItemsCenter' }}
        flexWrap={{ default: 'wrap' }}
        gap={{ default: 'gapMd' }}
      >
        <FlexItem>
          <Title headingLevel="h1" size="xl">
            Google Drive
          </Title>
        </FlexItem>
        <FlexItem>
          <Button variant="secondary" size="sm" icon={<SyncAltIcon />} onClick={load}>
            Refresh
          </Button>
        </FlexItem>
      </Flex>

      {error && (
        <Alert
          variant="danger"
          isInline
          title={error}
          actionLinks={
            <Button variant="link" isInline onClick={load}>
              Retry
            </Button>
          }
        />
      )}

      {status && !status.supported && (
        <Alert variant="info" isInline title={`Running with "${status.backend}" backend`}>
          Google Drive OAuth setup is available when started with <code>DBKT_BACKEND=gdrive</code>.
        </Alert>
      )}

      {status && (
        <Grid hasGutter>
          <GridItem xl={4} sm={12}>
            <Card isFullHeight>
              <CardTitle>
                <Title headingLevel="h2" size="md">
                  Connection Status
                </Title>
              </CardTitle>
              <CardBody>
                <div className="dbkt-service-row">
                  <span>Backend</span>
                  <Label isCompact color="blue">
                    {status.backend}
                  </Label>
                </div>
                <div className="dbkt-service-row">
                  <span>OAuth Credentials</span>
                  <Label isCompact color={status.configured ? 'green' : 'orange'}>
                    {status.configured ? status.client_id_preview || 'Configured' : 'Not configured'}
                  </Label>
                </div>
                <div className="dbkt-service-row">
                  <span>Google Drive</span>
                  <Label
                    isCompact
                    color={status.connected ? 'green' : 'orange'}
                    icon={status.connected ? <CheckCircleIcon /> : undefined}
                  >
                    {status.connected ? 'Connected' : 'Not authorized'}
                  </Label>
                </div>
                {status.root_folder && (
                  <div className="dbkt-service-row">
                    <span>Root Folder</span>
                    <span className="dbkt-mono">{status.root_folder}</span>
                  </div>
                )}
                <div className="dbkt-service-row">
                  <span>Token Storage</span>
                  <Label isCompact color={status.vault_enabled ? 'green' : 'grey'}>
                    {status.vault_enabled ? 'Vault KV v2' : 'Local 0600 file'}
                  </Label>
                </div>
                {status.connected && status.quota_total_bytes ? (
                  <div className="dbkt-service-row">
                    <span>Drive Quota</span>
                    <span>
                      {formatBytes(status.quota_used_bytes || 0)} /{' '}
                      {formatBytes(status.quota_total_bytes)}
                    </span>
                  </div>
                ) : null}

                {status.supported && status.connected && (
                  <Flex gap={{ default: 'gapSm' }} style={{ marginTop: 18 }}>
                    <Button variant="secondary" size="sm" isLoading={testing} onClick={handleTest}>
                      Test Connection
                    </Button>
                    <Button
                      variant="danger"
                      size="sm"
                      isLoading={disconnecting}
                      onClick={handleDisconnect}
                    >
                      Disconnect
                    </Button>
                  </Flex>
                )}
              </CardBody>
            </Card>
          </GridItem>

          <GridItem xl={8} sm={12}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              <Card>
                <CardTitle>
                  <Title headingLevel="h2" size="md">
                    1. Google Cloud OAuth Credentials
                  </Title>
                </CardTitle>
                <CardBody>
                  <input
                    ref={jsonInputRef}
                    type="file"
                    accept=".json,application/json"
                    style={{ display: 'none' }}
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      if (f) handleUploadSecretJSON(f);
                      e.target.value = '';
                    }}
                  />

                  {credsError && (
                    <Alert variant="danger" isInline title={credsError} style={{ marginBottom: 14 }} />
                  )}

                  <Flex
                    alignItems={{ default: 'alignItemsCenter' }}
                    gap={{ default: 'gapMd' }}
                    flexWrap={{ default: 'wrap' }}
                    style={{ marginBottom: 16 }}
                  >
                    <Button
                      variant="secondary"
                      icon={<UploadIcon />}
                      isDisabled={!status.supported || savingCreds}
                      isLoading={savingCreds}
                      onClick={() => jsonInputRef.current?.click()}
                    >
                      Upload client_secret.json
                    </Button>
                    <Content component="small">
                      Upload your Google Cloud Web Application OAuth JSON or enter credentials below.
                    </Content>
                  </Flex>

                  <Form onSubmit={handleSaveManualCreds}>
                    <Grid hasGutter>
                      <GridItem md={6} sm={12}>
                        <FormGroup label="Client ID" fieldId="gdrive-client-id">
                          <TextInput
                            id="gdrive-client-id"
                            value={clientId}
                            placeholder={status.client_id_preview || 'xxxx.apps.googleusercontent.com'}
                            isDisabled={!status.supported}
                            onChange={(_e, v) => setClientId(v)}
                          />
                        </FormGroup>
                      </GridItem>
                      <GridItem md={6} sm={12}>
                        <FormGroup label="Client Secret" fieldId="gdrive-client-secret">
                          <TextInput
                            id="gdrive-client-secret"
                            type="password"
                            value={clientSecret}
                            placeholder={status.configured ? '••••••••••••' : 'GOCSPX-...'}
                            isDisabled={!status.supported}
                            onChange={(_e, v) => setClientSecret(v)}
                          />
                        </FormGroup>
                      </GridItem>
                    </Grid>
                    <div>
                      <Button
                        type="submit"
                        variant="primary"
                        size="sm"
                        isLoading={savingCreds}
                        isDisabled={!status.supported || !clientId.trim() || !clientSecret.trim()}
                      >
                        Save Credentials
                      </Button>
                    </div>
                  </Form>
                </CardBody>
              </Card>

              <Card>
                <CardTitle>
                  <Title headingLevel="h2" size="md">
                    2. Authorize Google Drive
                  </Title>
                </CardTitle>
                <CardBody>
                  {oauthError && (
                    <Alert variant="danger" isInline title={oauthError} style={{ marginBottom: 14 }} />
                  )}

                  <Form>
                    <FormGroup label="Authorized Redirect URI">
                      <ClipboardCopy isReadOnly hoverTip="Copy" clickTip="Copied">
                        {status.callback_url}
                      </ClipboardCopy>
                      <FormHelperText>
                        <HelperText>
                          <HelperTextItem>
                            Add this URI under Authorized Redirect URIs in your Google Cloud OAuth Web client before signing in.
                          </HelperTextItem>
                        </HelperText>
                      </FormHelperText>
                    </FormGroup>

                    <Flex gap={{ default: 'gapSm' }} flexWrap={{ default: 'wrap' }}>
                      <Button
                        variant="primary"
                        icon={<ExternalLinkAltIcon />}
                        isLoading={startingOAuth}
                        isDisabled={!status.supported || !status.configured}
                        onClick={handleSignInWithGoogle}
                      >
                        {status.connected ? 'Re-authorize Google Drive' : 'Sign in with Google'}
                      </Button>
                      <Button
                        variant="secondary"
                        icon={<ExternalLinkAltIcon />}
                        isLoading={startingManualOAuth}
                        isDisabled={!status.supported || !status.configured}
                        onClick={handleStartManualOAuth}
                      >
                        Manual Code / LAN Setup (Desktop Client)
                      </Button>
                    </Flex>
                  </Form>

                  {manualAuthURL && (
                    <Form onSubmit={handleCompleteManualOAuth} style={{ marginTop: 18 }}>
                      <FormGroup label="Google Sign-In URL (Desktop / LAN Mode)">
                        <ClipboardCopy isReadOnly hoverTip="Copy" clickTip="Copied">
                          {manualAuthURL}
                        </ClipboardCopy>
                        <FormHelperText>
                          <HelperText>
                            <HelperTextItem>
                              Sign in via the opened tab (or copy the link above). After Google redirects to{' '}
                              <code>http://127.0.0.1/?code=...</code> (which will show &ldquo;Unable to connect&rdquo; on a remote browser), copy the full address-bar URL and paste it below.
                            </HelperTextItem>
                          </HelperText>
                        </FormHelperText>
                      </FormGroup>
                      <FormGroup label="Paste Redirected URL or Authorization Code" fieldId="gdrive-manual-code">
                        <TextInput
                          id="gdrive-manual-code"
                          value={manualCodeInput}
                          placeholder="http://127.0.0.1/?state=...&code=4/0A..."
                          onChange={(_e, v) => setManualCodeInput(v)}
                        />
                      </FormGroup>
                      <div>
                        <Button
                          type="submit"
                          variant="primary"
                          size="sm"
                          isLoading={completingManual}
                          isDisabled={!manualCodeInput.trim() || completingManual}
                        >
                          Complete Authorization
                        </Button>
                      </div>
                    </Form>
                  )}
                </CardBody>
              </Card>
            </div>
          </GridItem>
        </Grid>
      )}
    </div>
  );
};
