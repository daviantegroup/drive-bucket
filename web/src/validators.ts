// Client-side validation mirrors the server rules in internal/webui/server.go and
// internal/metadata (bucket names). The server always re-validates.

const BUCKET_RE = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f]/;

export const MAX_NAME_LEN = 255;
export const MAX_KEY_LEN = 1024;

/** Returns an error message, or '' when valid. */
export function validateBucketName(name: string, existing: string[] = []): string {
  if (!name) return 'Bucket name is required.';
  if (name.length < 3 || name.length > 63) return 'Must be 3–63 characters.';
  if (/[A-Z]/.test(name)) return 'Use lowercase letters only.';
  if (!BUCKET_RE.test(name)) {
    return 'Use lowercase letters, numbers, dots, and hyphens. Start and end with a letter or number.';
  }
  if (name.includes('..')) return 'Cannot contain consecutive dots.';
  if (IPV4_RE.test(name)) return 'Cannot be formatted as an IP address.';
  if (existing.includes(name)) return 'A bucket with this name already exists.';
  return '';
}

/** Validates a single file or folder name (no slashes). */
export function validateItemName(name: string, existing: string[] = [], kind = 'Name'): string {
  if (!name) return `${kind} is required.`;
  if (name !== name.trim()) return `${kind} cannot start or end with spaces.`;
  if (name.includes('/')) return `${kind} cannot contain "/".`;
  if (name === '.' || name === '..') return `${kind} cannot be "." or "..".`;
  if (CONTROL_RE.test(name)) return `${kind} cannot contain control characters.`;
  if (new TextEncoder().encode(name).length > MAX_NAME_LEN) return `${kind} must be ${MAX_NAME_LEN} bytes or fewer.`;
  if (existing.includes(name)) return `An item named "${name}" already exists here.`;
  return '';
}

/** Validates a storage cap in GiB. Returns an error message, or '' when valid. */
export function validateCapGiB(raw: string, usedBytes: number): string {
  if (!raw.trim()) return 'Enter a size in GiB.';
  const n = Number(raw);
  if (!Number.isFinite(n)) return 'Enter a number.';
  if (n <= 0) return 'Must be greater than 0.';
  if (n > 1024 * 1024) return 'Must be 1,048,576 GiB (1 PiB) or less.';
  if (n * 1024 ** 3 < usedBytes) return 'Cap is below current usage; new writes would be rejected.';
  return '';
}
