import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  CardBody,
  CardTitle,
  Checkbox,
  ClipboardCopyButton,
  CodeBlock,
  CodeBlockAction,
  CodeBlockCode,
  Content,
  EmptyState,
  EmptyStateActions,
  EmptyStateBody,
  EmptyStateFooter,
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
  Progress,
  ProgressSize,
  Spinner,
  TextInput,
  Title,
} from '@patternfly/react-core';
import { Table, Tbody, Td, Th, Thead, Tr } from '@patternfly/react-table';
import {
  EditIcon,
  PlugIcon,
  PlusCircleIcon,
  ServerIcon,
  SyncAltIcon,
  TrashIcon,
  UnpluggedIcon,
} from '@patternfly/react-icons';
import { DrivesResponse, VirtualDriveItem, api, copyText, errorMessage, formatBytes } from '../api';

type ToastFn = (title: string, variant?: 'success' | 'danger' | 'info' | 'warning') => void;

interface Props {
  onToast: ToastFn;
  onDataChanged: () => void;
}

const GIB = 1024 * 1024 * 1024;
const DRIVE_NAME_RE = /^[a-z0-9][a-z0-9-]{1,46}[a-z0-9]$/;

export const DrivesView: React.FC<Props> = ({ onToast, onDataChanged }) => {
  const [data, setData] = useState<DrivesResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [errMsg, setErrMsg] = useState('');

  // Create modal
  const [createOpen, setCreateOpen] = useState(false);
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState('');
  const [newSizeGiB, setNewSizeGiB] = useState('20');
  const [newIPs, setNewIPs] = useState('');
  const [newRO, setNewRO] = useState(false);
  const [newNotes, setNewNotes] = useState('');

  // Edit/Resize modal
  const [editDrive, setEditDrive] = useState<VirtualDriveItem | null>(null);
  const [savingEdit, setSavingEdit] = useState(false);
  const [editSizeGiB, setEditSizeGiB] = useState('');
  const [editSizeTouched, setEditSizeTouched] = useState(false);
  const [editIPs, setEditIPs] = useState('');
  const [editRO, setEditRO] = useState(false);
  const [editNotes, setEditNotes] = useState('');

  // Attach modal
  const [attachDrive, setAttachDrive] = useState<VirtualDriveItem | null>(null);

  // Delete confirmation modal
  const [deleteTarget, setDeleteTarget] = useState<VirtualDriveItem | null>(null);
  const [deleting, setDeleting] = useState(false);

  const load = useCallback(async () => {
    try {
      const res = await api.listDrives();
      setData(res);
      setErrMsg('');
    } catch (err) {
      setErrMsg(errorMessage(err, 'Failed to load virtual drives.'));
    } finally {
      setLoading(false);
    }
  }, []);

  const hasDeleting = Boolean(data?.drives.some((d) => d.state === 'deleting'));

  useEffect(() => {
    load();
    const t = setInterval(
      () => {
        if (document.visibilityState === 'visible') load();
      },
      hasDeleting ? 2000 : 10000
    );
    return () => clearInterval(t);
  }, [load, hasDeleting]);

  const pool = data?.pool;
  const allocPct =
    pool && pool.total_bytes > 0
      ? Math.min(100, Math.round((pool.allocated_bytes / pool.total_bytes) * 100))
      : 0;

  const parseIPs = (raw: string) =>
    raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

  const handleCreate = async () => {
    const name = newName.trim().toLowerCase();
    if (!DRIVE_NAME_RE.test(name)) {
      onToast('Drive name must be 3-48 lowercase letters, digits, or hyphens', 'warning');
      return;
    }
    const gib = Number(newSizeGiB);
    if (!Number.isFinite(gib) || gib <= 0) {
      onToast('Enter a valid size in GiB', 'warning');
      return;
    }
    const sizeBytes = Math.round(gib * GIB);
    setCreating(true);
    try {
      await api.createDrive({
        name,
        size_bytes: sizeBytes,
        allowed_ips: parseIPs(newIPs),
        readonly: newRO,
        notes: newNotes.trim(),
      });
      setCreateOpen(false);
      setNewName('');
      setNewSizeGiB('20');
      setNewIPs('');
      setNewRO(false);
      setNewNotes('');
      onToast(`Created virtual drive "${name}" (${formatBytes(sizeBytes)})`, 'success');
      load();
      onDataChanged();
    } catch (err) {
      onToast(errorMessage(err, 'Failed to create virtual drive.'), 'danger');
    } finally {
      setCreating(false);
    }
  };

  const openEdit = (d: VirtualDriveItem) => {
    setEditDrive(d);
    setEditSizeGiB((d.size_bytes / GIB).toFixed(2).replace(/\.00$/, ''));
    setEditSizeTouched(false);
    setEditIPs((d.allowed_ips || []).join(', '));
    setEditRO(d.readonly);
    setEditNotes(d.notes || '');
  };

  const editSizeError = (() => {
    if (!editDrive || !editSizeTouched) return '';
    const gib = Number(editSizeGiB);
    if (!Number.isFinite(gib) || gib <= 0) {
      return 'Enter a valid positive size in GiB.';
    }
    const candidateBytes = Math.round(gib * GIB);
    if (candidateBytes < editDrive.size_bytes) {
      return `Virtual drives are grow-only to prevent filesystem corruption; size cannot be smaller than ${formatBytes(editDrive.size_bytes)}.`;
    }
    if (pool && pool.total_bytes > 0 && candidateBytes - editDrive.size_bytes > pool.unallocated_bytes) {
      return `Exceeds unallocated pool capacity (${formatBytes(pool.unallocated_bytes)} available).`;
    }
    return '';
  })();

  const handleSaveEdit = async () => {
    if (!editDrive) return;
    if (editSizeError) {
      onToast(editSizeError, 'warning');
      return;
    }
    setSavingEdit(true);
    try {
      const payload: Parameters<typeof api.updateDrive>[1] = {
        has_ips: true,
        allowed_ips: parseIPs(editIPs),
        readonly: editRO,
        notes: editNotes.trim(),
      };
      if (editSizeTouched) {
        const gib = Number(editSizeGiB);
        if (!Number.isFinite(gib) || gib <= 0) {
          onToast('Enter a valid size in GiB', 'warning');
          setSavingEdit(false);
          return;
        }
        const newSizeBytes = Math.round(gib * GIB);
        if (newSizeBytes < editDrive.size_bytes) {
          onToast('Virtual drives cannot be shrunk below their current allocation.', 'warning');
          setSavingEdit(false);
          return;
        }
        if (newSizeBytes > editDrive.size_bytes) {
          payload.size_bytes = newSizeBytes;
        }
      }
      await api.updateDrive(editDrive.name, payload);
      setEditDrive(null);
      onToast(`Updated virtual drive "${editDrive.name}"`, 'success');
      load();
      onDataChanged();
    } catch (err) {
      onToast(errorMessage(err, 'Failed to update virtual drive.'), 'danger');
    } finally {
      setSavingEdit(false);
    }
  };

  const handleDetach = async (d: VirtualDriveItem) => {
    try {
      const res = await api.detachDrive(d.name);
      onToast(
        res.detached_clients > 0
          ? `Detached ${res.detached_clients} client(s) from "${d.name}"`
          : `"${d.name}" is already detached`,
        'info'
      );
      load();
    } catch (err) {
      onToast(errorMessage(err, 'Failed to detach drive.'), 'danger');
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      const res = await api.deleteDrive(deleteTarget.name);
      if (res.deleting || res.status === 'deleting') {
        onToast(`Deletion of "${deleteTarget.name}" started in background`, 'info');
      } else {
        onToast(`Deleted "${deleteTarget.name}" and returned ${formatBytes(deleteTarget.size_bytes)} to the pool`, 'success');
      }
      setDeleteTarget(null);
      load();
      onDataChanged();
    } catch (err) {
      onToast(errorMessage(err, 'Failed to delete virtual drive.'), 'danger');
    } finally {
      setDeleting(false);
    }
  };

  const copySnippet = async (label: string, text: string) => {
    const ok = await copyText(text);
    onToast(ok ? `Copied ${label}` : 'Copy failed — select and copy manually.', ok ? 'success' : 'warning');
  };

  const nbdHost = data?.nbd_host || window.location.hostname || '127.0.0.1';
  const nbdPort = data?.nbd_port || '10809';

  return (
    <Flex direction={{ default: 'column' }} gap={{ default: 'gapMd' }}>
      <Flex
        justifyContent={{ default: 'justifyContentSpaceBetween' }}
        alignItems={{ default: 'alignItemsCenter' }}
        gap={{ default: 'gapSm' }}
      >
        <FlexItem>
          <Title headingLevel="h1" size="xl">
            Virtual Drives
          </Title>
          <Content component="small">
            Carve hard-allocated physical drives out of this storage pool and attach them to other VMs over NBD.
          </Content>
        </FlexItem>
        <FlexItem>
          <Flex gap={{ default: 'gapSm' }}>
            <Button variant="secondary" size="sm" icon={<SyncAltIcon />} onClick={load}>
              Refresh
            </Button>
            <Button
              variant="primary"
              size="sm"
              icon={<PlusCircleIcon />}
              onClick={() => setCreateOpen(true)}
            >
              Create virtual drive
            </Button>
          </Flex>
        </FlexItem>
      </Flex>

      {errMsg && <Alert variant="danger" isInline title={errMsg} />}

      {data && !data.nbd_enabled && (
        <Alert
          variant="info"
          isInline
          title="Multi-VM NBD listener is currently disabled"
        >
          Start this container with <code>DBKT_NBD_ENABLED=true</code> (and expose port <code>10809</code>) so
          other VMs can attach these virtual drives via <code>nbd-client</code>.
        </Alert>
      )}

      {pool && (
        <Card>
          <CardTitle>
            <Flex
              justifyContent={{ default: 'justifyContentSpaceBetween' }}
              alignItems={{ default: 'alignItemsCenter' }}
            >
              <Title headingLevel="h2" size="md">
                Storage Pool Allocation (Strict Hard Quota)
              </Title>
              <Label isCompact color={data?.nbd_enabled ? 'green' : 'grey'}>
                {data?.nbd_enabled ? `NBD ${nbdHost}:${nbdPort}` : 'NBD Disabled'}
              </Label>
            </Flex>
          </CardTitle>
          <CardBody>
            <Grid hasGutter style={{ marginBottom: 'var(--pf-t--global--spacer--md)' }}>
              <GridItem md={3} sm={6} span={12}>
                <div className="dbkt-stat-label">Total Pool</div>
                <Title headingLevel="h3" size="lg">
                  {pool.total_bytes > 0 ? formatBytes(pool.total_bytes) : 'Unlimited'}
                </Title>
              </GridItem>
              <GridItem md={3} sm={6} span={12}>
                <div className="dbkt-stat-label">Allocated to Drives</div>
                <Title headingLevel="h3" size="lg">
                  {formatBytes(pool.allocated_bytes)}
                </Title>
              </GridItem>
              <GridItem md={3} sm={6} span={12}>
                <div className="dbkt-stat-label">Unallocated Free</div>
                <Title headingLevel="h3" size="lg">
                  {pool.total_bytes > 0 ? formatBytes(pool.unallocated_bytes) : '—'}
                </Title>
              </GridItem>
              <GridItem md={3} sm={6} span={12}>
                <div className="dbkt-stat-label">Actual Cloud Used</div>
                <Title headingLevel="h3" size="lg">
                  {formatBytes(pool.used_bytes)}
                </Title>
              </GridItem>
            </Grid>
            {pool.total_bytes > 0 && (
              <Progress
                value={allocPct}
                size={ProgressSize.sm}
                title="Pool allocation"
                label={`${formatBytes(pool.allocated_bytes)} of ${formatBytes(pool.total_bytes)} allocated (${allocPct}%)`}
                variant={allocPct >= 95 ? 'danger' : allocPct >= 80 ? 'warning' : undefined}
              />
            )}
          </CardBody>
        </Card>
      )}

      <Card>
        <CardBody>
          {loading ? (
            <div style={{ textAlign: 'center', padding: 32 }}>
              <Spinner aria-label="Loading virtual drives" />
            </div>
          ) : !data || data.drives.length === 0 ? (
            <EmptyState headingLevel="h2" icon={ServerIcon} titleText="No virtual drives yet">
              <EmptyStateBody>
                Create a virtual drive to assign dedicated storage from this pool to another Linux VM.
              </EmptyStateBody>
              <EmptyStateFooter>
                <EmptyStateActions>
                  <Button variant="primary" onClick={() => setCreateOpen(true)}>
                    Create virtual drive
                  </Button>
                </EmptyStateActions>
              </EmptyStateFooter>
            </EmptyState>
          ) : (
            <div className="dbkt-table-wrap">
              <Table aria-label="Virtual drives" variant="compact">
                <Thead>
                  <Tr>
                    <Th modifier="nowrap">Drive</Th>
                    <Th modifier="nowrap">Allocated</Th>
                    <Th modifier="nowrap">Used</Th>
                    <Th modifier="nowrap">Allowed IPs</Th>
                    <Th modifier="nowrap">Mode</Th>
                    <Th modifier="nowrap">Status</Th>
                    <Th modifier="nowrap" screenReaderText="Actions" />
                  </Tr>
                </Thead>
                <Tbody>
                  {data.drives.map((d) => {
                    const isDeleting = d.state === 'deleting';
                    return (
                    <Tr key={d.name}>
                      <Td dataLabel="Drive">
                        <strong className="dbkt-mono">{d.name}</strong>
                        {d.notes && (
                          <div>
                            <Content component="small">{d.notes}</Content>
                          </div>
                        )}
                      </Td>
                      <Td dataLabel="Allocated" modifier="nowrap">{formatBytes(d.size_bytes)}</Td>
                      <Td dataLabel="Used" modifier="nowrap">{formatBytes(d.used_bytes)}</Td>
                      <Td dataLabel="Allowed IPs">
                        {d.allowed_ips.length === 0 ? (
                          <Label isCompact color="grey">
                            Any IP
                          </Label>
                        ) : (
                          <Flex gap={{ default: 'gapXs' }}>
                            {d.allowed_ips.map((ip) => (
                              <Label key={ip} isCompact color="blue">
                                {ip}
                              </Label>
                            ))}
                          </Flex>
                        )}
                      </Td>
                      <Td dataLabel="Mode" modifier="nowrap">
                        <Label isCompact color={d.readonly ? 'orange' : 'teal'}>
                          {d.readonly ? 'Read-only' : 'Read / Write'}
                        </Label>
                      </Td>
                      <Td dataLabel="Status" modifier="nowrap">
                        {isDeleting ? (
                          <Label isCompact color="orange" icon={<Spinner size="sm" aria-label="Deleting" />}>
                            Deleting
                          </Label>
                        ) : d.attached ? (
                          <Label isCompact color="green">
                            Attached: {d.client_ip}
                          </Label>
                        ) : (
                          <Label isCompact color="grey">
                            Detached
                          </Label>
                        )}
                      </Td>
                      <Td isActionCell modifier="nowrap">
                        <Flex
                          gap={{ default: 'gapXs' }}
                          flexWrap={{ default: 'nowrap' }}
                          alignItems={{ default: 'alignItemsCenter' }}
                          justifyContent={{ default: 'justifyContentFlexEnd' }}
                        >
                          <Button
                            variant="secondary"
                            size="sm"
                            icon={<PlugIcon />}
                            isDisabled={isDeleting}
                            onClick={() => setAttachDrive(d)}
                          >
                            Attach
                          </Button>
                          <Button
                            variant="plain"
                            aria-label={`Edit ${d.name}`}
                            isDisabled={isDeleting}
                            onClick={() => openEdit(d)}
                          >
                            <EditIcon />
                          </Button>
                          {d.attached && !isDeleting && (
                            <Button
                              variant="plain"
                              aria-label={`Force detach ${d.name}`}
                              onClick={() => handleDetach(d)}
                            >
                              <UnpluggedIcon />
                            </Button>
                          )}
                          <Button
                            variant="plain"
                            isDanger
                            aria-label={`Delete ${d.name}`}
                            isDisabled={d.attached || isDeleting}
                            onClick={() => setDeleteTarget(d)}
                          >
                            <TrashIcon />
                          </Button>
                        </Flex>
                      </Td>
                    </Tr>
                    );
                  })}
                </Tbody>
              </Table>
            </div>
          )}
        </CardBody>
      </Card>

      {/* Create Virtual Drive Modal */}
      <Modal
        variant="small"
        isOpen={createOpen}
        onClose={() => !creating && setCreateOpen(false)}
        aria-labelledby="create-drive-title"
      >
        <ModalHeader
          title="Create virtual drive"
          labelId="create-drive-title"
          description={
            pool && pool.total_bytes > 0
              ? `Unallocated pool capacity: ${formatBytes(pool.unallocated_bytes)} of ${formatBytes(pool.total_bytes)}.`
              : 'Assign a dedicated virtual hard drive to attach to a Linux VM.'
          }
        />
        <ModalBody>
          <Form
            onSubmit={(e) => {
              e.preventDefault();
              handleCreate();
            }}
          >
            <FormGroup label="Drive name" isRequired fieldId="drv-name">
              <TextInput
                id="drv-name"
                value={newName}
                onChange={(_e, v) => setNewName(v)}
                placeholder="e.g. vm1-immich-data"
                isRequired
              />
              <FormHelperText>
                <HelperText>
                  <HelperTextItem>3–48 lowercase letters, digits, or hyphens.</HelperTextItem>
                </HelperText>
              </FormHelperText>
            </FormGroup>
            <FormGroup label="Allocated size (GiB)" isRequired fieldId="drv-size">
              <TextInput
                id="drv-size"
                type="number"
                min={0.02}
                step="any"
                value={newSizeGiB}
                onChange={(_e, v) => setNewSizeGiB(v)}
                isRequired
              />
              <FormHelperText>
                <HelperText>
                  <HelperTextItem>Strictly reserved from your pool (never over-committed).</HelperTextItem>
                </HelperText>
              </FormHelperText>
            </FormGroup>
            <FormGroup label="Allowed VM IP(s) or CIDR (optional)" fieldId="drv-ips">
              <TextInput
                id="drv-ips"
                value={newIPs}
                onChange={(_e, v) => setNewIPs(v)}
                placeholder="e.g. 172.16.0.10 or 10.0.0.0/24"
              />
              <FormHelperText>
                <HelperText>
                  <HelperTextItem>Leave blank to allow any IP on your private network.</HelperTextItem>
                </HelperText>
              </FormHelperText>
            </FormGroup>
            <FormGroup label="Notes (optional)" fieldId="drv-notes">
              <TextInput
                id="drv-notes"
                value={newNotes}
                onChange={(_e, v) => setNewNotes(v)}
                placeholder="e.g. Assigned to VM-2 for PostgreSQL backups"
              />
            </FormGroup>
            <Checkbox
              id="drv-ro"
              label="Read-only drive (allows multiple VMs to mount simultaneously)"
              isChecked={newRO}
              onChange={(_e, checked) => setNewRO(checked)}
            />
          </Form>
        </ModalBody>
        <ModalFooter>
          <Button variant="primary" isLoading={creating} isDisabled={creating} onClick={handleCreate}>
            Create drive
          </Button>
          <Button variant="link" isDisabled={creating} onClick={() => setCreateOpen(false)}>
            Cancel
          </Button>
        </ModalFooter>
      </Modal>

      {/* Edit / Resize Modal */}
      <Modal
        variant="small"
        isOpen={Boolean(editDrive)}
        onClose={() => !savingEdit && setEditDrive(null)}
        aria-labelledby="edit-drive-title"
      >
        <ModalHeader
          title={editDrive ? `Edit ${editDrive.name}` : 'Edit virtual drive'}
          labelId="edit-drive-title"
        />
        <ModalBody>
          <Form
            onSubmit={(e) => {
              e.preventDefault();
              handleSaveEdit();
            }}
          >
            <FormGroup label="Allocated size (GiB, grow-only)" fieldId="edit-size">
              <TextInput
                id="edit-size"
                type="number"
                step="any"
                validated={editSizeError ? 'error' : 'default'}
                value={editSizeGiB}
                onChange={(_e, v) => {
                  setEditSizeGiB(v);
                  setEditSizeTouched(true);
                }}
              />
              <FormHelperText>
                <HelperText>
                  {editSizeError ? (
                    <HelperTextItem variant="error">{editSizeError}</HelperTextItem>
                  ) : (
                    <HelperTextItem>
                      Current: {editDrive ? formatBytes(editDrive.size_bytes) : '—'}. After growing, reconnect the VM and run <code>sudo xfs_growfs /mnt/{editDrive?.name || 'drive'}</code> (or <code>sudo resize2fs /dev/nbd0</code> for ext4).
                    </HelperTextItem>
                  )}
                </HelperText>
              </FormHelperText>
            </FormGroup>
            <FormGroup label="Allowed VM IP(s) or CIDR" fieldId="edit-ips">
              <TextInput
                id="edit-ips"
                value={editIPs}
                onChange={(_e, v) => setEditIPs(v)}
                placeholder="e.g. 172.16.0.10, 172.16.0.11"
              />
            </FormGroup>
            <FormGroup label="Notes" fieldId="edit-notes">
              <TextInput id="edit-notes" value={editNotes} onChange={(_e, v) => setEditNotes(v)} />
            </FormGroup>
            <Checkbox
              id="edit-ro"
              label="Read-only drive"
              isChecked={editRO}
              onChange={(_e, checked) => setEditRO(checked)}
            />
          </Form>
        </ModalBody>
        <ModalFooter>
          <Button
            variant="primary"
            isLoading={savingEdit}
            isDisabled={savingEdit || Boolean(editSizeError)}
            onClick={handleSaveEdit}
          >
            Save changes
          </Button>
          <Button variant="link" isDisabled={savingEdit} onClick={() => setEditDrive(null)}>
            Cancel
          </Button>
        </ModalFooter>
      </Modal>

      {/* Attach to VM Modal */}
      <Modal
        variant="medium"
        isOpen={Boolean(attachDrive)}
        onClose={() => setAttachDrive(null)}
        aria-labelledby="attach-drive-title"
      >
        <ModalHeader
          title={attachDrive ? `Attach "${attachDrive.name}" to a Linux VM` : 'Attach drive'}
          labelId="attach-drive-title"
          description="Run these commands on the target VM to mount this virtual drive as a local physical disk."
        />
        <ModalBody>
          {attachDrive && (
            <Flex direction={{ default: 'column' }} gap={{ default: 'gapMd' }}>
              <Alert variant="info" isInline isPlain title="XFS is recommended for virtual drives">
                XFS uses ~8 Allocation Groups (vs. 65,536 ext4 block groups on multi-TiB drives), allocates inodes
                dynamically, formats an 8 TiB drive in ~2 seconds with minimal metadata writes, and has no
                background <code>ext4lazyinit</code> write storm.
              </Alert>
              <div>
                <Title headingLevel="h3" size="md" style={{ marginBottom: 6 }}>
                  1. First-time attach &amp; format (XFS — recommended)
                </Title>
                {(() => {
                  const cmd = `sudo apt install -y nbd-client xfsprogs && sudo modprobe nbd
sudo nbd-client ${nbdHost} ${nbdPort} -N ${attachDrive.name} /dev/nbd0 -b 4096
sudo mkfs.xfs -K /dev/nbd0
sudo mkdir -p /mnt/${attachDrive.name}
sudo mount -t xfs -o discard,noatime /dev/nbd0 /mnt/${attachDrive.name}`;
                  return (
                    <CodeBlock
                      className="dbkt-code"
                      actions={
                        <CodeBlockAction>
                          <ClipboardCopyButton
                            id="copy-attach-first"
                            textId="code-attach-first"
                            aria-label="Copy first-time attach commands"
                            variant="plain"
                            onClick={() => copySnippet('first-time attach commands', cmd)}
                          >
                            Copy
                          </ClipboardCopyButton>
                        </CodeBlockAction>
                      }
                    >
                      <CodeBlockCode id="code-attach-first">{cmd}</CodeBlockCode>
                    </CodeBlock>
                  );
                })()}
                <Content component="small" style={{ display: 'block', marginTop: 6 }}>
                  Small drives (&lt;100 GiB) only: if you prefer ext4, use{' '}
                  <code>sudo mkfs.ext4 -E nodiscard,lazy_itable_init=1,lazy_journal_init=1 /dev/nbd0</code>.
                </Content>
              </div>

              <div>
                <Title headingLevel="h3" size="md" style={{ marginBottom: 6 }}>
                  2. Re-attach existing formatted drive (no format)
                </Title>
                {(() => {
                  const mountOpts = attachDrive.readonly ? 'ro,noatime,norecovery' : 'discard,noatime';
                  const cmd = `sudo modprobe nbd
sudo nbd-client ${nbdHost} ${nbdPort} -N ${attachDrive.name} /dev/nbd0 -b 4096
sudo mount -t xfs -o ${mountOpts} /dev/nbd0 /mnt/${attachDrive.name}`;
                  return (
                    <CodeBlock
                      className="dbkt-code"
                      actions={
                        <CodeBlockAction>
                          <ClipboardCopyButton
                            id="copy-attach-reuse"
                            textId="code-attach-reuse"
                            aria-label="Copy re-attach commands"
                            variant="plain"
                            onClick={() => copySnippet('re-attach commands', cmd)}
                          >
                            Copy
                          </ClipboardCopyButton>
                        </CodeBlockAction>
                      }
                    >
                      <CodeBlockCode id="code-attach-reuse">{cmd}</CodeBlockCode>
                    </CodeBlock>
                  );
                })()}
              </div>

              <div>
                <Title headingLevel="h3" size="md" style={{ marginBottom: 6 }}>
                  3. Auto-mount on VM boot (systemd + auto-reconnect)
                </Title>
                {(() => {
                  const mountOpts = attachDrive.readonly ? 'ro,noatime,norecovery' : 'discard,noatime';
                  const cmd = `sudo tee /etc/systemd/system/drive-bucket-nbd-${attachDrive.name}.service >/dev/null <<'EOF'
[Unit]
Description=drive-bucket Virtual Drive (${attachDrive.name})
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=/sbin/modprobe nbd
ExecStartPre=/bin/mkdir -p /mnt/${attachDrive.name}
ExecStart=/bin/sh -c '/usr/sbin/nbd-client -persist ${nbdHost} ${nbdPort} -N ${attachDrive.name} /dev/nbd0 -b 4096 && /bin/mount -t xfs -o ${mountOpts} /dev/nbd0 /mnt/${attachDrive.name}'
ExecStop=/bin/sh -c '/bin/umount /mnt/${attachDrive.name} || true; /usr/sbin/nbd-client -d /dev/nbd0 || true'

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now drive-bucket-nbd-${attachDrive.name}.service`;
                  return (
                    <CodeBlock
                      className="dbkt-code"
                      actions={
                        <CodeBlockAction>
                          <ClipboardCopyButton
                            id="copy-attach-systemd"
                            textId="code-attach-systemd"
                            aria-label="Copy systemd auto-mount unit"
                            variant="plain"
                            onClick={() => copySnippet('systemd auto-mount unit', cmd)}
                          >
                            Copy
                          </ClipboardCopyButton>
                        </CodeBlockAction>
                      }
                    >
                      <CodeBlockCode id="code-attach-systemd">{cmd}</CodeBlockCode>
                    </CodeBlock>
                  );
                })()}
              </div>

              <div>
                <Title headingLevel="h3" size="md" style={{ marginBottom: 6 }}>
                  4. Detach cleanly
                </Title>
                {(() => {
                  const cmd = `sudo umount /mnt/${attachDrive.name} && sudo nbd-client -d /dev/nbd0`;
                  return (
                    <CodeBlock
                      className="dbkt-code"
                      actions={
                        <CodeBlockAction>
                          <ClipboardCopyButton
                            id="copy-detach"
                            textId="code-detach"
                            aria-label="Copy detach command"
                            variant="plain"
                            onClick={() => copySnippet('detach command', cmd)}
                          >
                            Copy
                          </ClipboardCopyButton>
                        </CodeBlockAction>
                      }
                    >
                      <CodeBlockCode id="code-detach">{cmd}</CodeBlockCode>
                    </CodeBlock>
                  );
                })()}
              </div>
            </Flex>
          )}
        </ModalBody>
        <ModalFooter>
          <Button variant="primary" onClick={() => setAttachDrive(null)}>
            Done
          </Button>
        </ModalFooter>
      </Modal>

      {/* Delete Drive Modal */}
      <Modal
        variant="small"
        isOpen={Boolean(deleteTarget)}
        onClose={() => !deleting && setDeleteTarget(null)}
        aria-labelledby="delete-drive-title"
      >
        <ModalHeader title="Delete virtual drive?" labelId="delete-drive-title" />
        <ModalBody>
          <Content component="p">
            Permanently delete <strong>{deleteTarget?.name}</strong> and all encrypted blocks stored in it?
            Its <strong>{deleteTarget ? formatBytes(deleteTarget.size_bytes) : ''}</strong> allocation will be
            immediately returned to your storage pool while cloud chunks are purged asynchronously in the background.
          </Content>
        </ModalBody>
        <ModalFooter>
          <Button variant="danger" isLoading={deleting} isDisabled={deleting} onClick={handleDelete}>
            Delete drive
          </Button>
          <Button variant="link" isDisabled={deleting} onClick={() => setDeleteTarget(null)}>
            Cancel
          </Button>
        </ModalFooter>
      </Modal>
    </Flex>
  );
};
