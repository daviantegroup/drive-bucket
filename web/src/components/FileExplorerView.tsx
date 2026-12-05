import React, { useEffect, useRef, useState } from 'react';
import {
  Alert,
  Breadcrumb,
  BreadcrumbItem,
  Button,
  Card,
  CardBody,
  CardTitle,
  ClipboardCopy,
  Content,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Drawer,
  DrawerActions,
  DrawerCloseButton,
  DrawerContent,
  DrawerContentBody,
  DrawerHead,
  DrawerPanelBody,
  DrawerPanelContent,
  EmptyState,
  EmptyStateBody,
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
  SearchInput,
  Spinner,
  TextInput,
  Title,
  ToggleGroup,
  ToggleGroupItem,
  Toolbar,
  ToolbarContent,
  ToolbarItem,
} from '@patternfly/react-core';
import { Table, Thead, Tr, Th, Tbody, Td } from '@patternfly/react-table';
import {
  FolderIcon,
  FileIcon,
  UploadIcon,
  PlusIcon,
  TrashIcon,
  DownloadIcon,
  LinkIcon,
  EditIcon,
  ClockIcon,
} from '@patternfly/react-icons';
import {
  BucketInfo,
  FileItem,
  FolderItem,
  PreviewResponse,
  api,
  formatBytes,
} from '../api';
import { validateBucketName, validateEntryName } from '../validation';

interface Props {
  maxUploadBytes?: number;
  onToast: (title: string, variant?: 'success' | 'danger' | 'info' | 'warning') => void;
  onDataChanged: () => void;
}

export const FileExplorerView: React.FC<Props> = ({ maxUploadBytes, onToast, onDataChanged }) => {
  const [buckets, setBuckets] = useState<BucketInfo[]>([]);
  const [curBucket, setCurBucket] = useState('');
  const [curPrefix, setCurPrefix] = useState('');
  const [folders, setFolders] = useState<FolderItem[]>([]);
  const [files, setFiles] = useState<FileItem[]>([]);
  const [loadingFiles, setLoadingFiles] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [search, setSearch] = useState('');
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(new Set());
  const [selectedPrefixes, setSelectedPrefixes] = useState<Set<string>>(new Set());

  // Inspector Drawer state
  const [inspected, setInspected] = useState<FileItem | null>(null);
  const [preview, setPreview] = useState<PreviewResponse | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);

  // Upload state
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const uploadAbortRef = useRef<AbortController | null>(null);
  const [uploadState, setUploadState] = useState<{ name: string; pct: number } | null>(null);
  const [dragOver, setDragOver] = useState(false);

  // Modals
  const [bucketModalOpen, setBucketModalOpen] = useState(false);
  const [newBucketName, setNewBucketName] = useState('');
  const [newBucketTTL, setNewBucketTTL] = useState('0');
  const [newBucketEncrypted, setNewBucketEncrypted] = useState(true);
  const [bucketTouched, setBucketTouched] = useState(false);
  const [bucketModalErr, setBucketModalErr] = useState('');

  const [ttlModalOpen, setTtlModalOpen] = useState(false);
  const [editTTL, setEditTTL] = useState('0');

  const [folderModalOpen, setFolderModalOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState('');
  const [folderTouched, setFolderTouched] = useState(false);
  const [folderModalErr, setFolderModalErr] = useState('');

  const [renameModalOpen, setRenameModalOpen] = useState(false);
  const [renameTarget, setRenameTarget] = useState('');
  const [renameTouched, setRenameTouched] = useState(false);
  const [renameModalErr, setRenameModalErr] = useState('');

  const [shareModalOpen, setShareModalOpen] = useState(false);
  const [shareExp, setShareExp] = useState(3600);
  const [shareUrl, setShareUrl] = useState('');

  const [deleteConfirmOpen, setDeleteConfirmOpen] = useState(false);
  const [deleteSingleKey, setDeleteSingleKey] = useState<string | null>(null);

  const bucketNameErr = bucketTouched ? validateBucketName(newBucketName) : null;
  const folderNameErr = folderTouched ? validateEntryName(newFolderName, 'Folder name') : null;
  const renameNameErr = renameTouched ? validateEntryName(renameTarget, 'File name') : null;

  const loadBuckets = async (selectName?: string) => {
    try {
      const res = await api.listBuckets();
      setBuckets(res.buckets);
      const target = selectName || curBucket || res.buckets[0]?.name || '';
      if (target && res.buckets.some((b) => b.name === target)) {
        setCurBucket(target);
      } else if (res.buckets.length > 0) {
        setCurBucket(res.buckets[0].name);
      } else {
        setCurBucket('');
        setFolders([]);
        setFiles([]);
      }
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to load buckets', 'danger');
    }
  };

  const loadFiles = async (bucket: string, prefix: string) => {
    if (!bucket) {
      setFolders([]);
      setFiles([]);
      return;
    }
    setLoadingFiles(true);
    setLoadError('');
    try {
      const res = await api.listFiles(bucket, prefix);
      setFolders(res.folders || []);
      setFiles(res.files || []);
      setSelectedKeys(new Set());
      setSelectedPrefixes(new Set());
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to list files';
      setLoadError(msg);
      onToast(msg, 'danger');
    } finally {
      setLoadingFiles(false);
    }
  };

  useEffect(() => {
    loadBuckets();
  }, []);

  useEffect(() => {
    if (curBucket) {
      loadFiles(curBucket, curPrefix);
    }
  }, [curBucket, curPrefix]);

  const openInspector = async (item: FileItem) => {
    setInspected(item);
    setPreview(null);
    setPreviewLoading(true);
    try {
      const p = await api.previewFile(curBucket, item.key);
      setPreview(p);
    } catch {
      setPreview(null);
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleUploadList = async (list: FileList | File[]) => {
    if (!curBucket) {
      onToast('Create or select a bucket first', 'danger');
      return;
    }
    const arr = Array.from(list);
    for (const file of arr) {
      if (maxUploadBytes && file.size > maxUploadBytes) {
        onToast(
          `${file.name} exceeds the ${formatBytes(maxUploadBytes)} upload limit.`,
          'danger'
        );
        continue;
      }
      const key = `${curPrefix}${file.name}`;
      const ctrl = new AbortController();
      uploadAbortRef.current = ctrl;
      setUploadState({ name: file.name, pct: 0 });
      try {
        await api.uploadFile(
          curBucket,
          key,
          file,
          (pct) => setUploadState({ name: file.name, pct }),
          ctrl.signal
        );
        onToast(`Uploaded ${file.name}`, 'success');
      } catch (err) {
        onToast(err instanceof Error ? err.message : `Upload failed: ${file.name}`, 'danger');
        if (ctrl.signal.aborted) break;
      }
    }
    uploadAbortRef.current = null;
    setUploadState(null);
    await loadFiles(curBucket, curPrefix);
    await loadBuckets(curBucket);
    onDataChanged();
  };

  const handleCreateBucket = async () => {
    setBucketTouched(true);
    const vErr = validateBucketName(newBucketName);
    if (vErr) return;
    setBucketModalErr('');
    try {
      const created = newBucketName.trim();
      await api.createBucket(created, Number(newBucketTTL), newBucketEncrypted);
      setBucketModalOpen(false);
      setNewBucketName('');
      setNewBucketTTL('0');
      setNewBucketEncrypted(true);
      setBucketTouched(false);
      setCurPrefix('');
      setInspected(null);
      await loadBuckets(created);
      onToast(
        `Created ${newBucketEncrypted ? 'encrypted' : 'plaintext (Native Drive)'} bucket "${created}"`,
        'success'
      );
      onDataChanged();
    } catch (err) {
      setBucketModalErr(err instanceof Error ? err.message : 'Failed to create bucket');
    }
  };

  const handleDeleteCurrentBucket = async () => {
    if (!curBucket) return;
    try {
      await api.deleteBucket(curBucket);
      onToast(`Deleted bucket "${curBucket}"`, 'info');
      setCurBucket('');
      setCurPrefix('');
      setInspected(null);
      await loadBuckets();
      onDataChanged();
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Bucket must be empty before deleting', 'danger');
    }
  };

  const handleSaveTTL = async () => {
    if (!curBucket) return;
    try {
      await api.setBucketRetention(curBucket, Number(editTTL));
      setTtlModalOpen(false);
      await loadBuckets(curBucket);
      onToast(`Updated retention policy for "${curBucket}"`, 'success');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to update retention', 'danger');
    }
  };

  const handleCreateFolder = async () => {
    if (!curBucket) return;
    setFolderTouched(true);
    const vErr = validateEntryName(newFolderName, 'Folder name');
    if (vErr) return;
    setFolderModalErr('');
    const clean = newFolderName.trim();
    try {
      await api.createFolder(curBucket, `${curPrefix}${clean}`);
      setFolderModalOpen(false);
      setNewFolderName('');
      setFolderTouched(false);
      await loadFiles(curBucket, curPrefix);
      onToast(`Created folder "${clean}/"`, 'success');
    } catch (err) {
      setFolderModalErr(err instanceof Error ? err.message : 'Failed to create folder');
    }
  };

  const handleRename = async () => {
    if (!inspected) return;
    setRenameTouched(true);
    const vErr = validateEntryName(renameTarget, 'File name');
    if (vErr) return;
    setRenameModalErr('');
    const newKey = `${curPrefix}${renameTarget.trim()}`;
    try {
      const updated = await api.renameFile(curBucket, inspected.key, newKey);
      setRenameModalOpen(false);
      setRenameTouched(false);
      setInspected({ ...inspected, key: updated.key, name: renameTarget.trim() });
      await loadFiles(curBucket, curPrefix);
      onToast(`Renamed to ${renameTarget.trim()}`, 'success');
    } catch (err) {
      setRenameModalErr(err instanceof Error ? err.message : 'Rename failed');
    }
  };

  const handleConfirmDelete = async () => {
    try {
      const keys = deleteSingleKey ? [deleteSingleKey] : Array.from(selectedKeys);
      const prefixes = deleteSingleKey ? [] : Array.from(selectedPrefixes);
      const res = await api.deleteFiles(curBucket, keys, prefixes);
      setDeleteConfirmOpen(false);
      setDeleteSingleKey(null);
      if (inspected && keys.includes(inspected.key)) {
        setInspected(null);
      }
      await loadFiles(curBucket, curPrefix);
      await loadBuckets(curBucket);
      onDataChanged();
      if (res.failed > 0) {
        onToast(`Deleted ${res.deleted}; ${res.failed} failed.`, 'warning');
      } else {
        onToast(`Deleted ${res.deleted} item(s)`, 'info');
      }
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Delete failed', 'danger');
    }
  };

  const openShareForInspected = async (expSec = 3600) => {
    if (!inspected) return;
    setShareExp(expSec);
    setShareModalOpen(true);
    try {
      const res = await api.presignFile(curBucket, inspected.key, expSec);
      setShareUrl(res.url);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to generate presigned URL', 'danger');
    }
  };

  const q = search.trim().toLowerCase();
  const visibleFolders = folders.filter((f) => !q || f.name.toLowerCase().includes(q));
  const visibleFiles = files.filter((f) => !q || f.name.toLowerCase().includes(q));
  const totalSelected = selectedKeys.size + selectedPrefixes.size;
  const activeBucketMeta = buckets.find((b) => b.name === curBucket);

  const prefixParts = curPrefix.split('/').filter(Boolean);

  const isImage =
    inspected &&
    (['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/avif'].includes(
      inspected.content_type
    ) ||
      /\.(png|jpe?g|gif|webp|avif)$/i.test(inspected.name));

  const panelContent = inspected ? (
    <DrawerPanelContent defaultSize="340px" minSize="300px">
      <DrawerHead>
        <div>
          <Content component="small">Object Inspector</Content>
          <Title headingLevel="h3" size="md" style={{ wordBreak: 'break-all' }}>
            {inspected.name}
          </Title>
        </div>
        <DrawerActions>
          <DrawerCloseButton onClick={() => setInspected(null)} />
        </DrawerActions>
      </DrawerHead>
      <DrawerPanelBody>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          {isImage ? (
            <img
              src={`/api/files/download?bucket=${encodeURIComponent(curBucket)}&key=${encodeURIComponent(inspected.key)}&inline=1`}
              alt={inspected.name}
              style={{
                maxWidth: '100%',
                maxHeight: 200,
                objectFit: 'contain',
                borderRadius: 6,
                border: '1px solid var(--pf-t--global--border--color--default)',
              }}
            />
          ) : (
            <pre className="dbkt-preview-box">
              {previewLoading
                ? 'Loading preview...'
                : preview?.is_text
                  ? preview.text || '(Empty file)'
                  : `Binary file (${inspected.content_type || 'application/octet-stream'})`}
            </pre>
          )}

          <DescriptionList isHorizontal isCompact>
            <DescriptionListGroup>
              <DescriptionListTerm>Storage Mode</DescriptionListTerm>
              <DescriptionListDescription>
                <Label isCompact color={inspected.encrypted ? 'green' : 'orange'}>
                  {inspected.encrypted ? 'Encrypted (AES-256-GCM)' : 'Plaintext (Native Drive)'}
                </Label>
              </DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>Plaintext Size</DescriptionListTerm>
              <DescriptionListDescription>{formatBytes(inspected.size)}</DescriptionListDescription>
            </DescriptionListGroup>
            {inspected.encrypted && (
              <DescriptionListGroup>
                <DescriptionListTerm>Ciphertext Size</DescriptionListTerm>
                <DescriptionListDescription>{formatBytes(inspected.cipher_size)}</DescriptionListDescription>
              </DescriptionListGroup>
            )}
            <DescriptionListGroup>
              <DescriptionListTerm>Sync State</DescriptionListTerm>
              <DescriptionListDescription>
                <Label isCompact color={inspected.synced ? 'green' : 'orange'}>
                  {inspected.synced ? 'Synced' : 'Queued'}
                </Label>
              </DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>ETag</DescriptionListTerm>
              <DescriptionListDescription style={{ fontFamily: 'monospace', fontSize: 12 }}>
                {inspected.etag.slice(0, 16)}…
              </DescriptionListDescription>
            </DescriptionListGroup>
          </DescriptionList>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <Button
              variant="primary"
              icon={<DownloadIcon />}
              component="a"
              href={`/api/files/download?bucket=${encodeURIComponent(curBucket)}&key=${encodeURIComponent(inspected.key)}`}
            >
              {inspected.encrypted ? 'Download Decrypted' : 'Download'}
            </Button>
            <Button
              variant="secondary"
              icon={<LinkIcon />}
              onClick={() => openShareForInspected(3600)}
            >
              Create Presigned Link
            </Button>
            <Button
              variant="secondary"
              icon={<EditIcon />}
              onClick={() => {
                setRenameTarget(inspected.name);
                setRenameModalOpen(true);
              }}
            >
              Rename Object
            </Button>
            <Button
              variant="danger"
              icon={<TrashIcon />}
              onClick={() => {
                setDeleteSingleKey(inspected.key);
                setDeleteConfirmOpen(true);
              }}
            >
              Delete Object
            </Button>
          </div>
        </div>
      </DrawerPanelBody>
    </DrawerPanelContent>
  ) : null;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <input
        ref={fileInputRef}
        type="file"
        multiple
        style={{ display: 'none' }}
        onChange={(e) => {
          if (e.target.files?.length) {
            handleUploadList(e.target.files);
            e.target.value = '';
          }
        }}
      />

      <Flex
        justifyContent={{ default: 'justifyContentSpaceBetween' }}
        alignItems={{ default: 'alignItemsCenter' }}
        flexWrap={{ default: 'wrap' }}
        gap={{ default: 'gapMd' }}
      >
        <FlexItem>
          <Title headingLevel="h1" size="xl">
            Files
          </Title>
        </FlexItem>
        <FlexItem>
          <Flex gap={{ default: 'gapSm' }} flexWrap={{ default: 'wrap' }}>
            <Button variant="secondary" icon={<PlusIcon />} onClick={() => setBucketModalOpen(true)}>
              New Bucket
            </Button>
            <Button
              variant="secondary"
              icon={<FolderIcon />}
              isDisabled={!curBucket}
              onClick={() => setFolderModalOpen(true)}
            >
              New Folder
            </Button>
            <Button
              variant="primary"
              icon={<UploadIcon />}
              isDisabled={!curBucket || !!uploadState}
              onClick={() => fileInputRef.current?.click()}
            >
              Upload Files
            </Button>
          </Flex>
        </FlexItem>
      </Flex>

      {uploadState && (
        <Card>
          <CardBody>
            <Flex alignItems={{ default: 'alignItemsCenter' }} gap={{ default: 'gapMd' }}>
              <FlexItem flex={{ default: 'flex_1' }}>
                <Progress value={uploadState.pct} title={`Uploading ${uploadState.name}`} />
              </FlexItem>
              <FlexItem>
                <Button
                  variant="link"
                  isDanger
                  size="sm"
                  onClick={() => uploadAbortRef.current?.abort()}
                >
                  Cancel
                </Button>
              </FlexItem>
            </Flex>
          </CardBody>
        </Card>
      )}

      {loadError && (
        <Alert
          variant="danger"
          isInline
          title={loadError}
          actionLinks={
            <Button variant="link" isInline onClick={() => loadFiles(curBucket, curPrefix)}>
              Retry
            </Button>
          }
        />
      )}

      <Grid hasGutter>
        {/* Left Bucket Rail */}
        <GridItem xl={3} lg={4} sm={12}>
          <Card>
            <CardTitle>
              <Flex justifyContent={{ default: 'justifyContentSpaceBetween' }} alignItems={{ default: 'alignItemsCenter' }}>
                <Title headingLevel="h2" size="md">
                  Buckets
                </Title>
                <Label isCompact>{buckets.length}</Label>
              </Flex>
            </CardTitle>
            <CardBody>
              {buckets.length === 0 ? (
                <Content component="small">No buckets yet. Click New Bucket to start.</Content>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                  {buckets.map((b) => {
                    const days = Math.round(b.retention_seconds / 86400);
                    return (
                      <button
                        key={b.name}
                        className={`dbkt-bucket-item ${b.name === curBucket ? 'is-active' : ''}`}
                        onClick={() => {
                          setCurBucket(b.name);
                          setCurPrefix('');
                          setInspected(null);
                        }}
                      >
                        <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {b.name}
                        </span>
                        <Flex gap={{ default: 'gapXs' }} alignItems={{ default: 'alignItemsCenter' }}>
                          {!b.encrypted && (
                            <Label isCompact color="orange">
                              Plain
                            </Label>
                          )}
                          {days > 0 && (
                            <Label isCompact color="blue">
                              {days}d
                            </Label>
                          )}
                          <Content component="small" style={{ opacity: 0.85 }}>
                            {b.object_count}
                          </Content>
                        </Flex>
                      </button>
                    );
                  })}
                </div>
              )}

              {activeBucketMeta && (
                <div
                  style={{
                    marginTop: 16,
                    paddingTop: 12,
                    borderTop: '1px solid var(--pf-t--global--border--color--default)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 8,
                  }}
                >
                  <Flex alignItems={{ default: 'alignItemsCenter' }} justifyContent={{ default: 'justifyContentSpaceBetween' }}>
                    <Content component="small">
                      Total: <strong>{formatBytes(activeBucketMeta.total_bytes)}</strong>
                    </Content>
                    <Label isCompact color={activeBucketMeta.encrypted ? 'green' : 'orange'}>
                      {activeBucketMeta.encrypted ? 'Encrypted' : 'Plaintext (Drive)'}
                    </Label>
                  </Flex>
                  <Flex gap={{ default: 'gapSm' }}>
                    <Button
                      variant="secondary"
                      size="sm"
                      icon={<ClockIcon />}
                      onClick={() => {
                        setEditTTL(String(Math.round(activeBucketMeta.retention_seconds / 86400)));
                        setTtlModalOpen(true);
                      }}
                    >
                      TTL
                    </Button>
                    <Button
                      variant="danger"
                      size="sm"
                      icon={<TrashIcon />}
                      isDisabled={activeBucketMeta.object_count > 0}
                      onClick={handleDeleteCurrentBucket}
                    >
                      Delete
                    </Button>
                  </Flex>
                </div>
              )}
            </CardBody>
          </Card>
        </GridItem>

        {/* Main Table + Slide-Over Inspector Drawer */}
        <GridItem xl={9} lg={8} sm={12} style={{ minWidth: 0 }}>
          <Card>
            <Drawer isExpanded={!!inspected}>
              <DrawerContent panelContent={panelContent}>
                <DrawerContentBody>
                  <div
                    onDragOver={(e) => {
                      e.preventDefault();
                      setDragOver(true);
                    }}
                    onDragLeave={() => setDragOver(false)}
                    onDrop={(e) => {
                      e.preventDefault();
                      setDragOver(false);
                      if (e.dataTransfer.files?.length) {
                        handleUploadList(e.dataTransfer.files);
                      }
                    }}
                    style={{
                      padding: '16px 20px',
                      outline: dragOver
                        ? '2px dashed var(--pf-t--global--color--brand--default)'
                        : 'none',
                      outlineOffset: -4,
                    }}
                  >
                    <Toolbar>
                      <ToolbarContent alignItems="center">
                        <ToolbarItem style={{ flex: '1 1 200px', minWidth: 0 }}>
                          <Breadcrumb>
                            <BreadcrumbItem
                              isActive={!curPrefix}
                              onClick={() => {
                                setCurPrefix('');
                                setInspected(null);
                              }}
                              style={{ cursor: 'pointer' }}
                            >
                              {curBucket || 'No bucket selected'}
                            </BreadcrumbItem>
                            {prefixParts.map((part, idx) => {
                              const p = prefixParts.slice(0, idx + 1).join('/') + '/';
                              const isLast = idx === prefixParts.length - 1;
                              return (
                                <BreadcrumbItem
                                  key={p}
                                  isActive={isLast}
                                  onClick={() => {
                                    if (!isLast) {
                                      setCurPrefix(p);
                                      setInspected(null);
                                    }
                                  }}
                                  style={{ cursor: isLast ? 'default' : 'pointer' }}
                                >
                                  {part}
                                </BreadcrumbItem>
                              );
                            })}
                          </Breadcrumb>
                        </ToolbarItem>
                        <ToolbarItem style={{ flex: '1 1 180px', maxWidth: 260 }}>
                          <SearchInput
                            placeholder="Filter by name..."
                            value={search}
                            onChange={(_e, v) => setSearch(v)}
                            onClear={() => setSearch('')}
                          />
                        </ToolbarItem>
                        {totalSelected > 0 && (
                          <ToolbarItem>
                            <Button
                              variant="danger"
                              size="sm"
                              icon={<TrashIcon />}
                              onClick={() => {
                                setDeleteSingleKey(null);
                                setDeleteConfirmOpen(true);
                              }}
                            >
                              Delete ({totalSelected})
                            </Button>
                          </ToolbarItem>
                        )}
                      </ToolbarContent>
                    </Toolbar>

                    {loadingFiles ? (
                      <div style={{ display: 'flex', justifyContent: 'center', padding: 36 }}>
                        <Spinner aria-label="Loading files" />
                      </div>
                    ) : visibleFolders.length === 0 && visibleFiles.length === 0 ? (
                      <EmptyState titleText={curBucket ? 'No files' : 'No bucket selected'}>
                        <EmptyStateBody>
                          Drop files here or click Upload Files.
                        </EmptyStateBody>
                      </EmptyState>
                    ) : (
                      <div className="dbkt-table-wrap">
                        <Table aria-label="Encrypted objects table" variant="compact">
                          <Thead>
                            <Tr>
                              <Th
                                select={{
                                  onSelect: (_e, isSelecting) => {
                                    if (isSelecting) {
                                      setSelectedPrefixes(new Set(visibleFolders.map((f) => f.prefix)));
                                      setSelectedKeys(new Set(visibleFiles.map((f) => f.key)));
                                    } else {
                                      setSelectedPrefixes(new Set());
                                      setSelectedKeys(new Set());
                                    }
                                  },
                                  isSelected:
                                    visibleFolders.length + visibleFiles.length > 0 &&
                                    totalSelected === visibleFolders.length + visibleFiles.length,
                                }}
                                aria-label="Select all"
                              />
                              <Th>Name</Th>
                              <Th modifier="nowrap">Size</Th>
                              <Th modifier="nowrap">Sync</Th>
                              <Th modifier="nowrap">Modified</Th>
                              <Th modifier="fitContent">Actions</Th>
                            </Tr>
                          </Thead>
                          <Tbody>
                            {visibleFolders.map((folder, fIdx) => (
                              <Tr key={folder.prefix}>
                                <Td
                                  select={{
                                    rowIndex: fIdx,
                                    isSelected: selectedPrefixes.has(folder.prefix),
                                    onSelect: (_e, isSel) => {
                                      const next = new Set(selectedPrefixes);
                                      if (isSel) next.add(folder.prefix);
                                      else next.delete(folder.prefix);
                                      setSelectedPrefixes(next);
                                    },
                                  }}
                                />
                                <Td dataLabel="Name">
                                  <Button
                                    variant="link"
                                    isInline
                                    icon={<FolderIcon />}
                                    onClick={() => {
                                      setCurPrefix(folder.prefix);
                                      setInspected(null);
                                    }}
                                  >
                                    {folder.name}/
                                  </Button>
                                </Td>
                                <Td dataLabel="Size" modifier="nowrap">{folder.count} items</Td>
                                <Td dataLabel="Sync">—</Td>
                                <Td dataLabel="Modified">—</Td>
                                <Td dataLabel="Actions">
                                  <Button
                                    variant="secondary"
                                    size="sm"
                                    onClick={() => {
                                      setCurPrefix(folder.prefix);
                                      setInspected(null);
                                    }}
                                  >
                                    Open
                                  </Button>
                                </Td>
                              </Tr>
                            ))}
                            {visibleFiles.map((file, idx) => (
                              <Tr
                                key={file.key}
                                isClickable
                                isRowSelected={inspected?.key === file.key}
                                onRowClick={() => openInspector(file)}
                              >
                                <Td
                                  onClick={(e) => e.stopPropagation()}
                                  select={{
                                    rowIndex: visibleFolders.length + idx,
                                    isSelected: selectedKeys.has(file.key),
                                    onSelect: (_e, isSel) => {
                                      const next = new Set(selectedKeys);
                                      if (isSel) next.add(file.key);
                                      else next.delete(file.key);
                                      setSelectedKeys(next);
                                    },
                                  }}
                                />
                                <Td dataLabel="Name">
                                  <Flex alignItems={{ default: 'alignItemsCenter' }} flexWrap={{ default: 'nowrap' }} gap={{ default: 'gapSm' }}>
                                    <FileIcon style={{ flexShrink: 0 }} />
                                    <span style={{ wordBreak: 'break-all' }}>{file.name}</span>
                                  </Flex>
                                </Td>
                                <Td dataLabel="Size" modifier="nowrap">{formatBytes(file.size)}</Td>
                                <Td dataLabel="Sync" modifier="nowrap">
                                  <Label isCompact color={file.synced ? 'green' : 'orange'}>
                                    {file.synced ? 'Synced' : 'Queued'}
                                  </Label>
                                </Td>
                                <Td dataLabel="Modified" modifier="nowrap">
                                  {new Date(file.last_modified).toLocaleString()}
                                </Td>
                                <Td dataLabel="Actions" onClick={(e) => e.stopPropagation()}>
                                  <Button
                                    variant="secondary"
                                    size="sm"
                                    onClick={() => openInspector(file)}
                                  >
                                    Inspect
                                  </Button>
                                </Td>
                              </Tr>
                            ))}
                          </Tbody>
                        </Table>
                      </div>
                    )}
                  </div>
                </DrawerContentBody>
              </DrawerContent>
            </Drawer>
          </Card>
        </GridItem>
      </Grid>

      {/* Create Bucket Modal */}
      <Modal
        variant="small"
        isOpen={bucketModalOpen}
        onClose={() => {
          setBucketModalOpen(false);
          setBucketTouched(false);
          setBucketModalErr('');
        }}
      >
        <ModalHeader title="New bucket" />
        <ModalBody>
          {bucketModalErr && (
            <Alert variant="danger" isInline title={bucketModalErr} style={{ marginBottom: 14 }} />
          )}
          <Form
            onSubmit={(e) => {
              e.preventDefault();
              handleCreateBucket();
            }}
          >
            <FormGroup label="Bucket Name" isRequired fieldId="new-bucket-name">
              <TextInput
                id="new-bucket-name"
                value={newBucketName}
                placeholder="e.g. media-archive"
                validated={bucketNameErr ? 'error' : 'default'}
                onChange={(_e, v) => {
                  setNewBucketName(v);
                  setBucketTouched(true);
                  setBucketModalErr('');
                }}
              />
              {bucketNameErr && (
                <FormHelperText>
                  <HelperText>
                    <HelperTextItem variant="error">{bucketNameErr}</HelperTextItem>
                  </HelperText>
                </FormHelperText>
              )}
            </FormGroup>
            <FormGroup label="Storage Encryption" fieldId="new-bucket-encryption">
              <ToggleGroup aria-label="Bucket encryption mode">
                <ToggleGroupItem
                  text="Encrypted (AES-256-GCM)"
                  isSelected={newBucketEncrypted}
                  onChange={() => setNewBucketEncrypted(true)}
                />
                <ToggleGroupItem
                  text="Plaintext (Native Drive)"
                  isSelected={!newBucketEncrypted}
                  onChange={() => setNewBucketEncrypted(false)}
                />
              </ToggleGroup>
              {!newBucketEncrypted && (
                <Alert
                  variant="warning"
                  isInline
                  isPlain
                  title="Files stored unencrypted in Google Drive folders"
                  style={{ marginTop: 8 }}
                >
                  Objects are uploaded with real filenames and nested folders (<code>&lt;root&gt;/&lt;bucket&gt;/&lt;path&gt;</code>)
                  so you can browse and download them directly in Google Drive if this server is offline. Google Drive
                  can inspect unencrypted files.
                </Alert>
              )}
            </FormGroup>
            <FormGroup label="Auto-Expire TTL (optional)">
              <ToggleGroup aria-label="Auto-expire retention">
                {[
                  { value: '0', label: 'Never' },
                  { value: '7', label: '7d' },
                  { value: '30', label: '30d' },
                  { value: '90', label: '90d' },
                  { value: '365', label: '365d' },
                ].map((opt) => (
                  <ToggleGroupItem
                    key={opt.value}
                    text={opt.label}
                    isSelected={newBucketTTL === opt.value}
                    onChange={() => setNewBucketTTL(opt.value)}
                  />
                ))}
              </ToggleGroup>
            </FormGroup>
          </Form>
        </ModalBody>
        <ModalFooter>
          <Button
            variant="primary"
            isDisabled={!!validateBucketName(newBucketName)}
            onClick={handleCreateBucket}
          >
            Create Bucket
          </Button>
          <Button
            variant="link"
            onClick={() => {
              setBucketModalOpen(false);
              setBucketTouched(false);
              setBucketModalErr('');
            }}
          >
            Cancel
          </Button>
        </ModalFooter>
      </Modal>

      {/* Bucket Retention TTL Modal */}
      <Modal variant="small" isOpen={ttlModalOpen} onClose={() => setTtlModalOpen(false)}>
        <ModalHeader title={`Retention Policy: ${curBucket}`} />
        <ModalBody>
          <FormGroup label="Auto-Expire Objects After">
            <ToggleGroup aria-label="Bucket retention policy">
              {[
                { value: '0', label: 'Never' },
                { value: '7', label: '7d' },
                { value: '30', label: '30d' },
                { value: '90', label: '90d' },
                { value: '365', label: '365d' },
              ].map((opt) => (
                <ToggleGroupItem
                  key={opt.value}
                  text={opt.label}
                  isSelected={editTTL === opt.value}
                  onChange={() => setEditTTL(opt.value)}
                />
              ))}
            </ToggleGroup>
          </FormGroup>
        </ModalBody>
        <ModalFooter>
          <Button variant="primary" onClick={handleSaveTTL}>
            Save Policy
          </Button>
          <Button variant="link" onClick={() => setTtlModalOpen(false)}>
            Cancel
          </Button>
        </ModalFooter>
      </Modal>

      {/* Create Folder Modal */}
      <Modal
        variant="small"
        isOpen={folderModalOpen}
        onClose={() => {
          setFolderModalOpen(false);
          setFolderTouched(false);
          setFolderModalErr('');
        }}
      >
        <ModalHeader title="Create Folder" />
        <ModalBody>
          {folderModalErr && (
            <Alert variant="danger" isInline title={folderModalErr} style={{ marginBottom: 14 }} />
          )}
          <Form
            onSubmit={(e) => {
              e.preventDefault();
              handleCreateFolder();
            }}
          >
            <FormGroup label="Folder Name" isRequired fieldId="new-folder-name">
              <TextInput
                id="new-folder-name"
                value={newFolderName}
                placeholder="e.g. movies"
                validated={folderNameErr ? 'error' : 'default'}
                onChange={(_e, v) => {
                  setNewFolderName(v);
                  setFolderTouched(true);
                  setFolderModalErr('');
                }}
              />
              {folderNameErr && (
                <FormHelperText>
                  <HelperText>
                    <HelperTextItem variant="error">{folderNameErr}</HelperTextItem>
                  </HelperText>
                </FormHelperText>
              )}
            </FormGroup>
          </Form>
        </ModalBody>
        <ModalFooter>
          <Button
            variant="primary"
            isDisabled={!!validateEntryName(newFolderName, 'Folder name')}
            onClick={handleCreateFolder}
          >
            Create Folder
          </Button>
          <Button
            variant="link"
            onClick={() => {
              setFolderModalOpen(false);
              setFolderTouched(false);
              setFolderModalErr('');
            }}
          >
            Cancel
          </Button>
        </ModalFooter>
      </Modal>

      {/* Rename Modal */}
      <Modal
        variant="small"
        isOpen={renameModalOpen}
        onClose={() => {
          setRenameModalOpen(false);
          setRenameTouched(false);
          setRenameModalErr('');
        }}
      >
        <ModalHeader title="Rename Object" />
        <ModalBody>
          {renameModalErr && (
            <Alert variant="danger" isInline title={renameModalErr} style={{ marginBottom: 14 }} />
          )}
          <Form
            onSubmit={(e) => {
              e.preventDefault();
              handleRename();
            }}
          >
            <FormGroup label="New File Name" isRequired fieldId="rename-input">
              <TextInput
                id="rename-input"
                value={renameTarget}
                validated={renameNameErr ? 'error' : 'default'}
                onChange={(_e, v) => {
                  setRenameTarget(v);
                  setRenameTouched(true);
                  setRenameModalErr('');
                }}
              />
              {renameNameErr && (
                <FormHelperText>
                  <HelperText>
                    <HelperTextItem variant="error">{renameNameErr}</HelperTextItem>
                  </HelperText>
                </FormHelperText>
              )}
            </FormGroup>
          </Form>
        </ModalBody>
        <ModalFooter>
          <Button
            variant="primary"
            isDisabled={!!validateEntryName(renameTarget, 'File name')}
            onClick={handleRename}
          >
            Rename
          </Button>
          <Button
            variant="link"
            onClick={() => {
              setRenameModalOpen(false);
              setRenameTouched(false);
              setRenameModalErr('');
            }}
          >
            Cancel
          </Button>
        </ModalFooter>
      </Modal>

      {/* Presigned Share Link Modal */}
      <Modal variant="medium" isOpen={shareModalOpen} onClose={() => setShareModalOpen(false)}>
        <ModalHeader
          title="Share link"
          description="Temporary presigned download URL for this object."
        />
        <ModalBody>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <ToggleGroup aria-label="Presigned URL expiration">
              {[
                { label: '15 min', sec: 900 },
                { label: '1 hour', sec: 3600 },
                { label: '24 hours', sec: 86400 },
                { label: '7 days', sec: 604800 },
              ].map((opt) => (
                <ToggleGroupItem
                  key={opt.sec}
                  text={opt.label}
                  isSelected={shareExp === opt.sec}
                  onChange={() => openShareForInspected(opt.sec)}
                />
              ))}
            </ToggleGroup>
            <ClipboardCopy isReadOnly hoverTip="Copy" clickTip="Copied">
              {shareUrl}
            </ClipboardCopy>
          </div>
        </ModalBody>
        <ModalFooter>
          <Button variant="primary" onClick={() => setShareModalOpen(false)}>
            Done
          </Button>
        </ModalFooter>
      </Modal>

      {/* Delete Confirmation Modal */}
      <Modal variant="small" isOpen={deleteConfirmOpen} onClose={() => setDeleteConfirmOpen(false)}>
        <ModalHeader title="Confirm Delete" titleIconVariant="warning" />
        <ModalBody>
          {deleteSingleKey
            ? `Permanently delete "${deleteSingleKey}" from local cache and Google Drive?`
            : `Permanently delete ${totalSelected} selected item(s) from local cache and Google Drive?`}
        </ModalBody>
        <ModalFooter>
          <Button variant="danger" onClick={handleConfirmDelete}>
            Delete Permanently
          </Button>
          <Button variant="link" onClick={() => setDeleteConfirmOpen(false)}>
            Cancel
          </Button>
        </ModalFooter>
      </Modal>
    </div>
  );
};
