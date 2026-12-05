import { validateBucketName as vb, validateCapGiB, validateItemName } from './validators';

export function validateBucketName(raw: string, existing: string[] = []): string | null {
  return vb(raw.trim(), existing) || null;
}

export function validateEntryName(raw: string, label = 'Name', existing: string[] = []): string | null {
  return validateItemName(raw.trim(), existing, label) || null;
}

export function validateCustomCapGiB(raw: string, usedBytes = 0): string | null {
  return validateCapGiB(raw, usedBytes) || null;
}

export async function copyToClipboard(text: string): Promise<boolean> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fallback for non-HTTPS LAN origins
    }
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}
