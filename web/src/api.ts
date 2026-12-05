export interface MeResponse {
  authenticated: boolean;
  username?: string;
  csrf_token?: string;
  version: string;
  commit: string;
}

export interface ThroughputPoint {
  ts: number;
  down_bps: number;
  up_bps: number;
}

export interface OverviewResponse {
  version: string;
  commit: string;
  backend: string;
  vault_enabled: boolean;
  kms_provider?: string;
  active_key_id?: string;
  envelope_mode?: boolean;
  s3_tls_enabled?: boolean;
  ui_tls_enabled?: boolean;
  nbd_enabled?: boolean;
  nbd_addr?: string;
  pool?: PoolSummary;
  s3_addr: string;
  public_s3_url: string;
  region: string;
  volume_plugin_enabled: boolean;
  max_upload_bytes?: number;
  server_time_unix?: number;
  storage: {
    used_bytes: number;
    cap_bytes: number;
    auto_detected: boolean;
    max_storage_bytes: number;
  };
  daily_upload: {
    used_bytes: number;
    cap_bytes: number;
    pending_uploads: number;
  };
  cache: {
    used_bytes: number;
    max_bytes: number;
    items: number;
    hits: number;
    misses: number;
    hit_ratio: number;
  };
  throughput: {
    window: string;
    current_down_bps: number;
    current_up_bps: number;
    series: ThroughputPoint[];
  };
  health: {
    s3_healthy: boolean;
    active_mounts: number;
    vault_enabled: boolean;
    last_catalog_backup_unix: number;
    s3_requests_total: number;
    /** Async write-back uploads that permanently failed (objects remain pinned locally). */
    writeback_failed?: number;
  };
}

export interface BucketInfo {
  name: string;
  created_at: string;
  retention_seconds: number;
  encrypted: boolean;
  object_count: number;
  total_bytes: number;
}

export interface FolderItem {
  name: string;
  prefix: string;
  count: number;
}

export interface FileItem {
  key: string;
  name: string;
  size: number;
  cipher_size: number;
  etag: string;
  content_type: string;
  synced: boolean;
  encrypted: boolean;
  last_modified: string;
}

export interface FilesResponse {
  bucket: string;
  prefix: string;
  folders: FolderItem[];
  files: FileItem[];
}

export interface PoolSummary {
  total_bytes: number;
  allocated_bytes: number;
  unallocated_bytes: number;
  used_bytes: number;
  auto_detected: boolean;
}

export interface VirtualDriveItem {
  name: string;
  bucket: string;
  size_bytes: number;
  used_bytes: number;
  block_size: number;
  allowed_ips: string[];
  readonly: boolean;
  notes?: string;
  state?: 'active' | 'deleting';
  created_at: string;
  attached: boolean;
  client_ip?: string;
  client_count: number;
  attached_at?: string;
}

export interface DrivesResponse {
  pool: PoolSummary;
  nbd_enabled: boolean;
  nbd_host: string;
  nbd_port: string;
  drives: VirtualDriveItem[];
}

export interface S3KeyItem {
  name: string;
  access_key: string;
  secret_key?: string;
  role: 'readonly' | 'readwrite' | 'admin';
  buckets?: string[];
  managed?: boolean;
}

export interface PreviewResponse {
  key: string;
  size: number;
  content_type: string;
  is_text: boolean;
  truncated: boolean;
  text: string;
}

export interface VolumeInfo {
  name: string;
  bucket: string;
  mountpoint: string;
  read_only: boolean;
  mounted: boolean;
  ref_count: number;
  created_at: string;
}

export interface GDriveStatus {
  backend: string;
  supported: boolean;
  configured: boolean;
  connected: boolean;
  client_id_preview?: string;
  root_folder?: string;
  vault_enabled: boolean;
  callback_url: string;
  quota_total_bytes?: number;
  quota_used_bytes?: number;
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

let onUnauthorized: (() => void) | null = null;
export function setUnauthorizedHandler(fn: (() => void) | null) {
  onUnauthorized = fn;
}

const CSRF_HEADER = { 'X-Requested-With': 'drive-bucket-ui' };
let csrfToken = '';

async function req<T>(url: string, init?: RequestInit, skipAuthRedirect = false): Promise<T> {
  let res: Response;
  try {
    res = await fetch(url, {
      credentials: 'same-origin',
      ...init,
      headers: {
        ...CSRF_HEADER,
        ...(csrfToken ? { 'X-CSRF-Token': csrfToken } : {}),
        ...(init?.headers || {}),
      },
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw err;
    }
    throw new ApiError('Unable to reach server. Check your connection.', 0);
  }

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && !skipAuthRedirect && onUnauthorized) {
      onUnauthorized();
    }
    throw new ApiError(data.error || `Request failed (${res.status})`, res.status);
  }
  return data as T;
}

export const api = {
  me: async () => {
    const res = await req<MeResponse>('/api/auth/me', undefined, true);
    if (res.authenticated && res.csrf_token) {
      csrfToken = res.csrf_token;
    } else if (!res.authenticated) {
      csrfToken = '';
    }
    return res;
  },
  login: async (username: string, password: string) => {
    const res = await req<MeResponse>(
      '/api/auth/login',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      },
      true
    );
    if (res.csrf_token) {
      csrfToken = res.csrf_token;
    }
    return res;
  },
  logout: async () => {
    try {
      return await req<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }, true);
    } finally {
      csrfToken = '';
    }
  },
  overview: (window: string) =>
    req<OverviewResponse>(`/api/overview?window=${encodeURIComponent(window)}`),
  setStorageCap: (maxStorageBytes: number) =>
    req<{ max_storage_bytes: number }>('/api/storage/cap', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ max_storage_bytes: maxStorageBytes }),
    }),
  backupCatalog: () =>
    req<{ ok: boolean; last_catalog_backup_unix: number }>('/api/actions/backup-catalog', {
      method: 'POST',
    }),
  restoreCatalog: () =>
    req<{ ok: boolean; buckets: number; objects: number }>('/api/actions/restore-catalog', {
      method: 'POST',
    }),
  listS3Keys: () => req<{ keys: S3KeyItem[] }>('/api/s3-keys'),
  createS3Key: (name: string, role: 'readonly' | 'readwrite' | 'admin', buckets: string[]) =>
    req<S3KeyItem>('/api/s3-keys', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, role, buckets }),
    }),
  deleteS3Key: (accessKey: string) =>
    req<{ deleted: boolean }>(`/api/s3-keys/${encodeURIComponent(accessKey)}`, {
      method: 'DELETE',
    }),
  listDrives: () => req<DrivesResponse>('/api/drives'),
  createDrive: (payload: {
    name: string;
    size_bytes: number;
    allowed_ips: string[];
    readonly: boolean;
    notes: string;
  }) =>
    req<VirtualDriveItem>('/api/drives', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  updateDrive: (
    name: string,
    payload: {
      size_bytes?: number;
      allowed_ips?: string[];
      has_ips?: boolean;
      readonly?: boolean;
      notes?: string;
    }
  ) =>
    req<VirtualDriveItem>(`/api/drives/${encodeURIComponent(name)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  detachDrive: (name: string) =>
    req<{ detached_clients: number }>(`/api/drives/${encodeURIComponent(name)}/detach`, {
      method: 'POST',
    }),
  deleteDrive: (name: string) =>
    req<{ deleted?: boolean; deleting?: boolean; status?: string; name?: string }>(
      `/api/drives/${encodeURIComponent(name)}`,
      {
        method: 'DELETE',
      }
    ),
  sweepExpired: () =>
    req<{ deleted: number }>('/api/actions/sweep-expired', { method: 'POST' }),
  listBuckets: () => req<{ buckets: BucketInfo[] }>('/api/buckets'),
  createBucket: (name: string, retentionDays: number, encrypted = true) =>
    req<{ name: string; encrypted: boolean }>('/api/buckets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, retention_days: retentionDays, encrypted }),
    }),
  deleteBucket: (name: string) =>
    req<{ ok: boolean }>(`/api/buckets/${encodeURIComponent(name)}`, { method: 'DELETE' }),
  setBucketRetention: (name: string, retentionDays: number) =>
    req<{ ok: boolean }>(`/api/buckets/${encodeURIComponent(name)}/retention`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ retention_days: retentionDays }),
    }),
  listFiles: (bucket: string, prefix: string) =>
    req<FilesResponse>(
      `/api/files?bucket=${encodeURIComponent(bucket)}&prefix=${encodeURIComponent(prefix)}`
    ),
  createFolder: (bucket: string, path: string) =>
    req<{ prefix: string }>('/api/files/folder', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bucket, path }),
    }),
  previewFile: (bucket: string, key: string) =>
    req<PreviewResponse>(
      `/api/files/preview?bucket=${encodeURIComponent(bucket)}&key=${encodeURIComponent(key)}`
    ),
  renameFile: (bucket: string, oldKey: string, newKey: string) =>
    req<FileItem>('/api/files/rename', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bucket, old_key: oldKey, new_key: newKey }),
    }),
  deleteFiles: (bucket: string, keys: string[], prefixes: string[]) =>
    req<{ deleted: number; failed: number }>('/api/files/delete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bucket, keys, prefixes }),
    }),
  presignFile: (bucket: string, key: string, expiresSeconds: number) =>
    req<{ url: string; expires_seconds: number }>('/api/files/presign', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bucket, key, expires_seconds: expiresSeconds }),
    }),
  listVolumes: () =>
    req<{ volume_plugin_enabled: boolean; volumes: VolumeInfo[] }>('/api/volumes'),

  gdriveStatus: () => req<GDriveStatus>('/api/gdrive/status'),
  gdriveSaveCredentials: (body: {
    client_secret_json?: string;
    client_id?: string;
    client_secret?: string;
  }) =>
    req<{ configured: boolean; client_id_preview: string }>('/api/gdrive/credentials', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  gdriveStartOAuth: (mode: 'auto' | 'manual') =>
    req<{ auth_url: string; redirect_uri: string; state: string; mode: string }>(
      '/api/gdrive/oauth/start',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode }),
      }
    ),
  gdriveCompleteOAuth: (input: string) =>
    req<{ connected: boolean }>('/api/gdrive/oauth/complete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ input }),
    }),
  gdriveTest: () =>
    req<{ ok: boolean; quota_total_bytes: number; quota_used_bytes: number }>('/api/gdrive/test', {
      method: 'POST',
    }),
  gdriveDisconnect: () =>
    req<{ connected: boolean }>('/api/gdrive/disconnect', { method: 'POST' }),

  uploadFile: (
    bucket: string,
    key: string,
    file: File,
    onProgress: (pct: number) => void,
    signal?: AbortSignal
  ): Promise<FileItem> =>
    new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      const url = `/api/files/upload?bucket=${encodeURIComponent(bucket)}&key=${encodeURIComponent(key)}`;
      xhr.open('POST', url, true);
      xhr.withCredentials = true;
      xhr.setRequestHeader('X-Requested-With', 'drive-bucket-ui');
      if (csrfToken) {
        xhr.setRequestHeader('X-CSRF-Token', csrfToken);
      }
      if (file.type) {
        xhr.setRequestHeader('Content-Type', file.type);
      }
      if (signal) {
        if (signal.aborted) {
          xhr.abort();
          reject(new ApiError('Upload cancelled.', 0));
          return;
        }
        signal.addEventListener('abort', () => xhr.abort(), { once: true });
      }
      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable && ev.total > 0) {
          onProgress(Math.round((ev.loaded / ev.total) * 100));
        }
      };
      xhr.onload = () => {
        try {
          const parsed = JSON.parse(xhr.responseText || '{}');
          if (xhr.status >= 200 && xhr.status < 300) {
            resolve(parsed as FileItem);
          } else {
            if (xhr.status === 401 && onUnauthorized) onUnauthorized();
            reject(new ApiError(parsed.error || `Upload failed (${xhr.status})`, xhr.status));
          }
        } catch {
          reject(new ApiError(`Upload failed (${xhr.status})`, xhr.status));
        }
      };
      xhr.onabort = () => reject(new ApiError('Upload cancelled.', 0));
      xhr.onerror = () => reject(new ApiError('Network error during upload.', 0));
      xhr.send(file);
    }),
};

export function errorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export function isAbortError(err: unknown): boolean {
  return err instanceof DOMException && err.name === 'AbortError';
}

/**
 * Copies text to the clipboard. navigator.clipboard is only available on HTTPS or
 * localhost, so plain-HTTP LAN deployments fall back to a hidden textarea.
 */
export async function copyText(text: string): Promise<boolean> {
  if (window.isSecureContext && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // fall through to the legacy path
    }
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.top = '-1000px';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch {
    ok = false;
  }
  document.body.removeChild(ta);
  return ok;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const val = bytes / Math.pow(1024, i);
  return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
}

export function formatRate(bps: number): string {
  if (!Number.isFinite(bps) || bps <= 0) return '0 B/s';
  if (bps < 1024) return `${bps.toFixed(0)} B/s`;
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${(bps / (1024 * 1024)).toFixed(1)} MB/s`;
}

export function formatRelativeUnix(unixSec: number): string {
  if (!unixSec) return 'Never';
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - unixSec);
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}
