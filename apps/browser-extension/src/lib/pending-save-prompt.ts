import type { SaveCaptureQueuedResponse } from "@/lib/protocol";

export type PendingSavePromptEntry = {
  tabId: number;
  fillOrigin: string;
  expiresAt: number;
  displayedAt?: number | null;
  prompt: SaveCaptureQueuedResponse;
};

export type PendingSavePreparationEntry = {
  tabId: number;
  fillOrigin: string;
  expiresAt: number;
};

export type NavigationCommitDetails = {
  frameId: number;
  url?: string;
  transitionType?: string;
  transitionQualifiers?: string[];
};

const USER_INTENT_TRANSITION_TYPES = new Set([
  "typed",
  "auto_bookmark",
  "generated",
  "keyword",
  "keyword_generated",
  "start_page",
]);

function httpOriginOrNull(rawUrl: string | undefined): string | null {
  if (!rawUrl) return null;
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === "http:" || parsed.protocol === "https:" ? parsed.origin : null;
  } catch {
    return null;
  }
}

export function pendingSavePromptForPage(
  entries: Iterable<readonly [string, PendingSavePromptEntry]>,
  page: { tabId: number; fillOrigin?: string },
  frameId: number | undefined,
  now = Date.now(),
): { prompt: SaveCaptureQueuedResponse | null; expiredCaptureIds: string[] } {
  if ((frameId ?? 0) !== 0) return { prompt: null, expiredCaptureIds: [] };
  const expiredCaptureIds: string[] = [];
  let latest: PendingSavePromptEntry | null = null;
  for (const [captureId, pending] of entries) {
    if (pending.expiresAt <= now) {
      expiredCaptureIds.push(captureId);
      continue;
    }
    if (pending.tabId !== page.tabId) continue;
    if (!latest || pending.expiresAt > latest.expiresAt) latest = pending;
  }
  return { prompt: latest?.prompt ?? null, expiredCaptureIds };
}

export function pendingSavePreparationForPage(
  entries: Iterable<readonly [string, PendingSavePreparationEntry]>,
  page: { tabId: number; fillOrigin?: string },
  frameId: number | undefined,
  now = Date.now(),
): { captureId: string | null; expiredCaptureIds: string[] } {
  if ((frameId ?? 0) !== 0) return { captureId: null, expiredCaptureIds: [] };
  const expiredCaptureIds: string[] = [];
  let latest: { captureId: string; expiresAt: number } | null = null;
  for (const [captureId, preparing] of entries) {
    if (preparing.expiresAt <= now) {
      expiredCaptureIds.push(captureId);
      continue;
    }
    if (preparing.tabId !== page.tabId) continue;
    if (!latest || preparing.expiresAt > latest.expiresAt) latest = { captureId, expiresAt: preparing.expiresAt };
  }
  return { captureId: latest?.captureId ?? null, expiredCaptureIds };
}

export function shouldDiscardSaveCaptureOnNavigation(
  details: NavigationCommitDetails,
  entry: { fillOrigin: string; displayed: boolean },
): boolean {
  if (details.frameId !== 0) return false;
  const qualifiers = details.transitionQualifiers ?? [];
  if (qualifiers.includes("forward_back") || qualifiers.includes("from_address_bar")) return true;
  if (details.transitionType && USER_INTENT_TRANSITION_TYPES.has(details.transitionType)) return true;
  if (
    qualifiers.includes("server_redirect")
    || qualifiers.includes("client_redirect")
    || details.transitionType === "form_submit"
  ) {
    return false;
  }
  const nextOrigin = httpOriginOrNull(details.url);
  if (nextOrigin !== null && nextOrigin === entry.fillOrigin) return false;
  if (entry.displayed) return true;
  if (details.transitionType === "reload") return true;
  return false;
}
