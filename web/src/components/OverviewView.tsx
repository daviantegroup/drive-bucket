import React, { useEffect, useRef, useState } from 'react';
import {
  Button,
  Card,
  CardBody,
  CardTitle,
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
  Modal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  TextInput,
  Title,
  ToggleGroup,
  ToggleGroupItem,
} from '@patternfly/react-core';
import {
  Chart,
  ChartArea,
  ChartAxis,
  ChartDonutUtilization,
  ChartGroup,
  ChartLabel,
  ChartThemeColor,
  ChartTooltip,
  ChartVoronoiContainer,
} from '@patternfly/react-charts/victory';
// Chart CSS variables (light + dark theme). Loaded only with this lazy view.
import '@patternfly/patternfly/patternfly-charts.css';
import {
  OverviewResponse,
  api,
  errorMessage,
  formatBytes,
  formatRate,
  formatRelativeUnix,
} from '../api';
import { validateCapGiB } from '../validators';

type ToastFn = (title: string, variant?: 'success' | 'danger' | 'info' | 'warning') => void;

interface Props {
  data: OverviewResponse;
  windowRange: string;
  onChangeWindow: (w: string) => void;
  onRefresh: () => void;
  onToast: ToastFn;
}

const GIB = 1024 ** 3;
const TIB = 1024 ** 4;

const pct = (used: number, cap: number) =>
  cap > 0 ? Math.min(100, Math.round((used / cap) * 100)) : 0;

interface StatCardProps {
  ariaTitle: string;
  percent: number;
  datumLabel: string;
  subTitle: string;
  themeColor?: string;
  thresholds: { value: number }[];
  label: string;
  value: string;
  children?: React.ReactNode;
}

const StatCard: React.FC<StatCardProps> = ({
  ariaTitle,
  percent,
  datumLabel,
  subTitle,
  themeColor,
  thresholds,
  label,
  value,
  children,
}) => (
  <Card isFullHeight>
    <CardBody>
      <Flex alignItems={{ default: 'alignItemsCenter' }} flexWrap={{ default: 'nowrap' }} gap={{ default: 'gapMd' }}>
        <div className="dbkt-donut">
          <ChartDonutUtilization
            ariaTitle={ariaTitle}
            data={{ x: datumLabel, y: percent }}
            height={120}
            width={120}
            labelComponent={<ChartTooltip constrainToVisibleArea />}
            labelPlacement="vertical"
            labels={({ datum }) => (datum.x ? `${datum.x}: ${datum.y}%` : null)}
            subTitle={subTitle}
            title={`${percent}%`}
            themeColor={themeColor}
            thresholds={thresholds}
            padding={{ bottom: 8, left: 8, right: 8, top: 8 }}
          />
        </div>
        <FlexItem flex={{ default: 'flex_1' }} style={{ minWidth: 0 }}>
          <Content component="small" className="dbkt-stat-label">
            {label}
          </Content>
          <Title headingLevel="h2" size="lg">
            {value}
          </Title>
          {children}
        </FlexItem>
      </Flex>
    </CardBody>
  </Card>
);

export const OverviewView: React.FC<Props> = ({ data, windowRange, onChangeWindow, onRefresh, onToast }) => {
  const [capModalOpen, setCapModalOpen] = useState(false);
  const [customGiB, setCustomGiB] = useState('');
  const [capTouched, setCapTouched] = useState(false);
  const [capSubmitErr, setCapSubmitErr] = useState('');
  const [savingCap, setSavingCap] = useState(false);
  const [sweeping, setSweeping] = useState(false);
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [restoring, setRestoring] = useState(false);

  const chartRef = useRef<HTMLDivElement | null>(null);
  const [chartWidth, setChartWidth] = useState(640);

  useEffect(() => {
    const el = chartRef.current;
    if (!el) return;
    const update = () => {
      const w = Math.floor(el.getBoundingClientRect().width);
      if (w > 120) setChartWidth(w);
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const storagePct = pct(data.storage.used_bytes, data.storage.cap_bytes);
  const dailyPct = pct(data.daily_upload.used_bytes, data.daily_upload.cap_bytes);
  const cachePct = pct(data.cache.used_bytes, data.cache.max_bytes);

  const peakBps = Math.max(
    0,
    ...data.throughput.series.map((pt) => Math.max(pt.down_bps, pt.up_bps))
  );
  const tpUnit = peakBps >= 1024 * 1024 ? 'MB/s' : peakBps >= 1024 ? 'KB/s' : 'B/s';
  const tpDivisor = tpUnit === 'MB/s' ? 1024 * 1024 : tpUnit === 'KB/s' ? 1024 : 1;
  const tpFloor = tpUnit === 'MB/s' ? 1 : tpUnit === 'KB/s' ? 10 : 100;

  const toPoints = (key: 'down_bps' | 'up_bps', name: string) =>
    data.throughput.series.map((pt, idx) => ({
      name,
      x: idx,
      y: Number((pt[key] / tpDivisor).toFixed(2)),
      timeLabel: new Date(pt.ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    }));
  const downSeries = toPoints('down_bps', 'Download');
  const upSeries = toPoints('up_bps', 'Upload');
  const maxY = Math.max(tpFloor, ...downSeries.map((p) => p.y), ...upSeries.map((p) => p.y));
  const narrow = chartWidth < 520;

  const capErr = capTouched ? validateCapGiB(customGiB, data.storage.used_bytes) : '';
  const capInvalid = !!validateCapGiB(customGiB, data.storage.used_bytes);

  const closeCapModal = () => {
    setCapModalOpen(false);
    setCustomGiB('');
    setCapTouched(false);
    setCapSubmitErr('');
  };

  const applyStorageCap = async (bytes: number, label: string) => {
    setSavingCap(true);
    setCapSubmitErr('');
    try {
      await api.setStorageCap(bytes);
      closeCapModal();
      onToast(`Storage cap set to ${label}`, 'success');
      onRefresh();
    } catch (err) {
      setCapSubmitErr(errorMessage(err, 'Failed to update the storage cap.'));
    } finally {
      setSavingCap(false);
    }
  };

  const handleSweep = async () => {
    setSweeping(true);
    try {
      const res = await api.sweepExpired();
      onToast(
        res.deleted > 0 ? `Purged ${res.deleted} expired object(s)` : 'No expired objects found',
        res.deleted > 0 ? 'success' : 'info'
      );
      onRefresh();
    } catch (err) {
      onToast(errorMessage(err, 'Purge failed.'), 'danger');
    } finally {
      setSweeping(false);
    }
  };

  const handleRestoreCatalog = async () => {
    setRestoring(true);
    try {
      const res = await api.restoreCatalog();
      setRestoreOpen(false);
      onToast(`Restored catalog (${res.buckets} bucket(s), ${res.objects} object(s))`, 'success');
      onRefresh();
    } catch (err) {
      onToast(errorMessage(err, 'Catalog restore failed.'), 'danger');
    } finally {
      setRestoring(false);
    }
  };

  const kmsLabel =
    data.kms_provider === 'oci-kms'
      ? 'OCI KMS (HSM)'
      : data.kms_provider === 'vault-transit'
        ? 'Vault Transit'
        : data.vault_enabled
          ? 'Vault KV'
          : 'Local config';

  const presets = [
    { label: '100 GiB', bytes: 100 * GIB },
    { label: '1 TiB', bytes: TIB },
    { label: '5 TiB', bytes: 5 * TIB },
  ];

  return (
    <Flex direction={{ default: 'column' }} gap={{ default: 'gapLg' }}>
      <Flex
        justifyContent={{ default: 'justifyContentSpaceBetween' }}
        alignItems={{ default: 'alignItemsCenter' }}
        gap={{ default: 'gapMd' }}
      >
        <FlexItem>
          <Title headingLevel="h1" size="xl">
            Overview
          </Title>
          {data.server_time_unix ? (
            <Content component="small">Updated {new Date(data.server_time_unix * 1000).toLocaleTimeString()}</Content>
          ) : null}
        </FlexItem>
        <FlexItem>
          <ToggleGroup aria-label="Telemetry time window" isCompact>
            {(['15m', '1h', '24h'] as const).map((w) => (
              <ToggleGroupItem
                key={w}
                text={w}
                buttonId={`window-${w}`}
                isSelected={windowRange === w}
                onChange={() => onChangeWindow(w)}
              />
            ))}
          </ToggleGroup>
        </FlexItem>
      </Flex>

      <Grid hasGutter>
        <GridItem xl={4} md={6} span={12}>
          <StatCard
            ariaTitle="Cloud storage utilization"
            percent={storagePct}
            datumLabel="Used"
            subTitle={data.storage.cap_bytes > 0 ? `of ${formatBytes(data.storage.cap_bytes)}` : 'No cap'}
            thresholds={[{ value: 75 }, { value: 90 }]}
            label="Cloud storage"
            value={formatBytes(data.storage.used_bytes)}
          >
            <Content component="small">
              {data.storage.max_storage_bytes > 0
                ? `Cap: ${formatBytes(data.storage.max_storage_bytes)}`
                : data.storage.auto_detected
                  ? 'Auto-detected quota'
                  : `Backend: ${data.backend}`}
            </Content>
            <div>
              <Button variant="link" isInline onClick={() => setCapModalOpen(true)}>
                Set storage cap
              </Button>
            </div>
          </StatCard>
        </GridItem>

        <GridItem xl={4} md={6} span={12}>
          <StatCard
            ariaTitle="Daily upload utilization"
            percent={dailyPct}
            datumLabel="Uploaded"
            subTitle="UTC day"
            themeColor={ChartThemeColor.green}
            thresholds={[{ value: 75 }, { value: 90 }]}
            label="Daily upload"
            value={formatBytes(data.daily_upload.used_bytes)}
          >
            <Content component="small">Limit: {formatBytes(data.daily_upload.cap_bytes)}</Content>
            <Flex gap={{ default: 'gapSm' }}>
              <Label isCompact color={data.daily_upload.pending_uploads > 0 ? 'orange' : 'green'}>
                {data.daily_upload.pending_uploads} queued
              </Label>
              {(data.health.writeback_failed ?? 0) > 0 && (
                <Label isCompact color="red">
                  {data.health.writeback_failed} failed to sync
                </Label>
              )}
            </Flex>
          </StatCard>
        </GridItem>

        <GridItem xl={4} md={12} span={12}>
          <StatCard
            ariaTitle="Local cache utilization"
            percent={cachePct}
            datumLabel="Cached"
            subTitle={`of ${formatBytes(data.cache.max_bytes)}`}
            themeColor={ChartThemeColor.purple}
            thresholds={[{ value: 85 }, { value: 95 }]}
            label="Local cache"
            value={formatBytes(data.cache.used_bytes)}
          >
            <Content component="small">
              Hit ratio <strong>{data.cache.hit_ratio.toFixed(1)}%</strong>
            </Content>
            <Content component="small">{data.cache.items.toLocaleString()} objects</Content>
          </StatCard>
        </GridItem>
      </Grid>

      <Grid hasGutter>
        <GridItem xl={8} span={12} style={{ minWidth: 0 }}>
          <Card isFullHeight>
            <CardTitle>
              <Flex
                justifyContent={{ default: 'justifyContentSpaceBetween' }}
                alignItems={{ default: 'alignItemsCenter' }}
                gap={{ default: 'gapSm' }}
              >
                <FlexItem>
                  <Title headingLevel="h2" size="md">
                    Throughput
                  </Title>
                </FlexItem>
                <FlexItem>
                  <Flex gap={{ default: 'gapSm' }}>
                    <Label color="blue" isCompact>
                      Down {formatRate(data.throughput.current_down_bps)}
                    </Label>
                    <Label color="purple" isCompact>
                      Up {formatRate(data.throughput.current_up_bps)}
                    </Label>
                  </Flex>
                </FlexItem>
              </Flex>
            </CardTitle>
            <CardBody>
              <div ref={chartRef} className="dbkt-chart">
                <Chart
                  ariaTitle="Throughput over time"
                  containerComponent={
                    <ChartVoronoiContainer
                      labels={({ datum }) => `${datum.name}: ${datum.y} ${tpUnit} (${datum.timeLabel})`}
                      constrainToVisibleArea
                    />
                  }
                  height={240}
                  width={chartWidth}
                  maxDomain={{ y: maxY * 1.2 }}
                  minDomain={{ y: 0 }}
                  padding={{ bottom: 42, left: narrow ? 64 : 78, right: narrow ? 24 : 40, top: 16 }}
                  themeColor={ChartThemeColor.multiOrdered}
                >
                  <ChartAxis
                    tickCount={narrow ? 3 : 5}
                    tickFormat={(t) => downSeries[Number(t)]?.timeLabel ?? ''}
                  />
                  <ChartAxis dependentAxis showGrid tickFormat={(v) => `${v} ${tpUnit}`} />
                  <ChartGroup>
                    <ChartArea data={downSeries} interpolation="monotoneX" labelComponent={<ChartLabel />} />
                    <ChartArea data={upSeries} interpolation="monotoneX" labelComponent={<ChartLabel />} />
                  </ChartGroup>
                </Chart>
              </div>
            </CardBody>
          </Card>
        </GridItem>

        <GridItem xl={4} span={12}>
          <Card isFullHeight>
            <CardTitle>
              <Title headingLevel="h2" size="md">
                Services
              </Title>
            </CardTitle>
            <CardBody>
              <div className="dbkt-service-row">
                <span>S3 gateway</span>
                <Label color="green" isCompact>
                  {data.s3_addr}
                </Label>
              </div>
              <div className="dbkt-service-row">
                <span>Virtual Drives (NBD)</span>
                <Label color={data.nbd_enabled ? 'green' : 'grey'} isCompact>
                  {data.nbd_enabled ? data.nbd_addr || '10809' : 'Disabled'}
                </Label>
              </div>
              <div className="dbkt-service-row">
                <span>Volume driver</span>
                <Label color={data.volume_plugin_enabled ? 'blue' : 'grey'} isCompact>
                  {data.volume_plugin_enabled ? `${data.health.active_mounts} mounted` : 'Disabled'}
                </Label>
              </div>
              <div className="dbkt-service-row">
                <span>Key management</span>
                <Label
                  color={data.kms_provider === 'oci-kms' || data.kms_provider === 'vault-transit' || data.vault_enabled ? 'green' : 'grey'}
                  isCompact
                >
                  {kmsLabel} {data.envelope_mode ? '· DBK2' : '· DBK1'}
                </Label>
              </div>
              <div className="dbkt-service-row">
                <span>Transport TLS</span>
                <Label color={data.s3_tls_enabled || data.ui_tls_enabled ? 'green' : 'grey'} isCompact>
                  {data.s3_tls_enabled && data.ui_tls_enabled
                    ? 'HTTPS (S3 + UI)'
                    : data.s3_tls_enabled
                      ? 'HTTPS (S3)'
                      : data.ui_tls_enabled
                        ? 'HTTPS (UI)'
                        : 'HTTP (Proxy)'}
                </Label>
              </div>
              <div className="dbkt-service-row">
                <span>S3 requests</span>
                <strong>{data.health.s3_requests_total.toLocaleString()}</strong>
              </div>
              <div className="dbkt-service-row">
                <span>Cloud sync</span>
                <Label color={(data.health.writeback_failed ?? 0) > 0 ? 'red' : 'green'} isCompact>
                  {(data.health.writeback_failed ?? 0) > 0
                    ? `${data.health.writeback_failed} permanent failures · check logs`
                    : 'Healthy'}
                </Label>
              </div>
              <div className="dbkt-service-row">
                <span>Last catalog backup</span>
                <span>{formatRelativeUnix(data.health.last_catalog_backup_unix)}</span>
              </div>
              <Flex gap={{ default: 'gapSm' }} style={{ marginTop: 'var(--pf-t--global--spacer--md)' }}>
                <Button variant="secondary" size="sm" isLoading={sweeping} isDisabled={sweeping} onClick={handleSweep}>
                  Purge expired
                </Button>
                <Button variant="secondary" size="sm" onClick={() => setRestoreOpen(true)}>
                  Restore catalog
                </Button>
              </Flex>
            </CardBody>
          </Card>
        </GridItem>
      </Grid>

      <Modal variant="small" isOpen={capModalOpen} onClose={closeCapModal} aria-labelledby="cap-modal-title">
        <ModalHeader
          title="Storage cap"
          labelId="cap-modal-title"
          description="Limit how much of your Drive this instance can use. You can change it at any time."
        />
        <ModalBody>
          {capSubmitErr && (
            <HelperText style={{ marginBottom: 'var(--pf-t--global--spacer--md)' }}>
              <HelperTextItem variant="error">{capSubmitErr}</HelperTextItem>
            </HelperText>
          )}
          <Form
            onSubmit={(e) => {
              e.preventDefault();
              setCapTouched(true);
              if (!capInvalid) applyStorageCap(Math.round(Number(customGiB) * GIB), `${customGiB} GiB`);
            }}
          >
            <FormGroup label="Presets" role="group" fieldId="cap-presets">
              <Flex gap={{ default: 'gapSm' }}>
                {presets.map((p) => (
                  <Button
                    key={p.label}
                    variant="secondary"
                    isDisabled={savingCap || p.bytes < data.storage.used_bytes}
                    onClick={() => applyStorageCap(p.bytes, p.label)}
                  >
                    {p.label}
                  </Button>
                ))}
                <Button variant="tertiary" isDisabled={savingCap} onClick={() => applyStorageCap(0, 'auto-detect')}>
                  Auto-detect
                </Button>
              </Flex>
            </FormGroup>
            <FormGroup label="Custom limit (GiB)" fieldId="custom-cap-gib">
              <TextInput
                id="custom-cap-gib"
                type="number"
                inputMode="decimal"
                min={1}
                placeholder="e.g. 500"
                value={customGiB}
                validated={capErr ? 'error' : 'default'}
                onBlur={() => setCapTouched(true)}
                onChange={(_e, v) => {
                  setCustomGiB(v);
                  setCapSubmitErr('');
                }}
              />
              <FormHelperText>
                <HelperText>
                  <HelperTextItem variant={capErr ? 'error' : 'default'}>
                    {capErr || `Currently using ${formatBytes(data.storage.used_bytes)}.`}
                  </HelperTextItem>
                </HelperText>
              </FormHelperText>
            </FormGroup>
          </Form>
        </ModalBody>
        <ModalFooter>
          <Button
            variant="primary"
            isLoading={savingCap}
            isDisabled={savingCap || capInvalid}
            onClick={() => applyStorageCap(Math.round(Number(customGiB) * GIB), `${customGiB} GiB`)}
          >
            Apply
          </Button>
          <Button variant="link" onClick={closeCapModal}>
            Cancel
          </Button>
        </ModalFooter>
      </Modal>

      <Modal
        variant="small"
        isOpen={restoreOpen}
        onClose={() => !restoring && setRestoreOpen(false)}
        aria-labelledby="restore-modal-title"
      >
        <ModalHeader
          title="Restore catalog from remote snapshot"
          labelId="restore-modal-title"
        />
        <ModalBody>
          <Content component="p">
            This downloads and decrypts the latest encrypted <code>catalog.dbkt.snap</code> from your
            configured storage backend and replaces the local metadata catalog.
          </Content>
          <Content component="small">
            Use this for disaster recovery on a new server after configuring the matching master key or KMS
            and Google Drive connection.
          </Content>
        </ModalBody>
        <ModalFooter>
          <Button
            variant="primary"
            isLoading={restoring}
            isDisabled={restoring}
            onClick={handleRestoreCatalog}
          >
            Restore catalog
          </Button>
          <Button variant="link" isDisabled={restoring} onClick={() => setRestoreOpen(false)}>
            Cancel
          </Button>
        </ModalFooter>
      </Modal>
    </Flex>
  );
};
