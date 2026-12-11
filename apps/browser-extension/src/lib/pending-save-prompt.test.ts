import { describe, expect, it } from "vitest";

import type { SaveCaptureQueuedResponse } from "./protocol";
import {
  pendingSavePreparationForPage,
  pendingSavePromptForPage,
  shouldDiscardSaveCaptureOnNavigation,
  type PendingSavePreparationEntry,
  type PendingSavePromptEntry,
} from "./pending-save-prompt";

function entry(captureId: string, overrides: Partial<PendingSavePromptEntry> = {}): PendingSavePromptEntry {
  const prompt: SaveCaptureQueuedResponse = {
    status: "queued",
    captureId,
    hostname: "example.test",
    labels: ["登录信息"],
    update: false,
    expiresAt: 2_000,
    actions: { login: "new" },
  };
  return { tabId: 7, fillOrigin: "https://example.test", expiresAt: 2_000, prompt, ...overrides };
}

describe("pending save prompt navigation binding", () => {
  it("returns only the latest unexpired prompt for the same top-level tab across origins", () => {
    const expiredId = crypto.randomUUID();
    const olderId = crypto.randomUUID();
    const latestId = crypto.randomUUID();
    const entries = new Map<string, PendingSavePromptEntry>([
      [expiredId, entry(expiredId, { expiresAt: 999 })],
      [olderId, entry(olderId, { expiresAt: 1_500 })],
      [crypto.randomUUID(), entry(crypto.randomUUID(), { tabId: 8, expiresAt: 4_000 })],
      [latestId, entry(latestId, { fillOrigin: "https://sso.example.test", expiresAt: 3_000 })],
    ]);

    const result = pendingSavePromptForPage(entries, { tabId: 7, fillOrigin: "https://app.example.test" }, 0, 1_000);

    expect(result.prompt?.captureId).toBe(latestId);
    expect(result.expiredCaptureIds).toEqual([expiredId]);
  });

  it("does not expose a pending prompt to a child frame", () => {
    const captureId = crypto.randomUUID();
    const result = pendingSavePromptForPage(
      new Map([[captureId, entry(captureId)]]),
      { tabId: 7, fillOrigin: "https://example.test" },
      2,
      1_000,
    );

    expect(result).toEqual({ prompt: null, expiredCaptureIds: [] });
  });

  it("binds in-progress preparation to the same top-level tab across origins and expires it", () => {
    const captureId = crypto.randomUUID();
    const expiredId = crypto.randomUUID();
    const entries = new Map<string, PendingSavePreparationEntry>([
      [captureId, { tabId: 7, fillOrigin: "https://sso.example.test", expiresAt: 2_000 }],
      [expiredId, { tabId: 7, fillOrigin: "https://example.test", expiresAt: 999 }],
      [crypto.randomUUID(), { tabId: 8, fillOrigin: "https://example.test", expiresAt: 3_000 }],
    ]);

    expect(pendingSavePreparationForPage(entries, { tabId: 7, fillOrigin: "https://app.example.test" }, 0, 1_000))
      .toEqual({ captureId, expiredCaptureIds: [expiredId] });
    expect(pendingSavePreparationForPage(entries, { tabId: 7, fillOrigin: "https://app.example.test" }, 2, 1_000))
      .toEqual({ captureId: null, expiredCaptureIds: [] });
  });

  it("discards only on user-intent, history back/forward, cross-origin reload, or post-display cross-origin links", () => {
    const baseEntry = { fillOrigin: "https://sso.example.test", displayed: false };

    // Ignores subframes
    expect(shouldDiscardSaveCaptureOnNavigation({
      frameId: 3, url: "https://other.test/", transitionType: "typed", transitionQualifiers: ["from_address_bar"],
    }, baseEntry)).toBe(false);

    // Explicit user-intent / address bar / history back-forward -> discard
    for (const transitionType of ["typed", "auto_bookmark", "generated", "keyword", "keyword_generated", "start_page"]) {
      expect(shouldDiscardSaveCaptureOnNavigation({
        frameId: 0, url: "https://sso.example.test/home", transitionType,
      }, baseEntry)).toBe(true);
    }
    expect(shouldDiscardSaveCaptureOnNavigation({
      frameId: 0, url: "https://sso.example.test/login", transitionType: "link", transitionQualifiers: ["forward_back"],
    }, baseEntry)).toBe(true);
    expect(shouldDiscardSaveCaptureOnNavigation({
      frameId: 0, url: "https://sso.example.test/home", transitionType: "link", transitionQualifiers: ["from_address_bar"],
    }, baseEntry)).toBe(true);

    // Redirects and form_submit survive regardless of cross-origin or displayed state
    expect(shouldDiscardSaveCaptureOnNavigation({
      frameId: 0, url: "https://app.example.test/callback", transitionType: "link", transitionQualifiers: ["server_redirect"],
    }, { fillOrigin: "https://sso.example.test", displayed: true })).toBe(false);
    expect(shouldDiscardSaveCaptureOnNavigation({
      frameId: 0, url: "https://app.example.test/callback", transitionType: "link", transitionQualifiers: ["client_redirect"],
    }, baseEntry)).toBe(false);
    expect(shouldDiscardSaveCaptureOnNavigation({
      frameId: 0, url: "https://app.example.test/callback", transitionType: "form_submit",
    }, baseEntry)).toBe(false);

    // Same-origin link/reload survives even after displayed
    expect(shouldDiscardSaveCaptureOnNavigation({
      frameId: 0, url: "https://sso.example.test/dashboard", transitionType: "link",
    }, { fillOrigin: "https://sso.example.test", displayed: true })).toBe(false);
    expect(shouldDiscardSaveCaptureOnNavigation({
      frameId: 0, url: "https://sso.example.test/dashboard", transitionType: "reload",
    }, { fillOrigin: "https://sso.example.test", displayed: true })).toBe(false);

    // Cross-origin link survives ONLY before displayed; once displayed, outbound cross-origin link discards
    expect(shouldDiscardSaveCaptureOnNavigation({
      frameId: 0, url: "https://app.example.test/home", transitionType: "link",
    }, { fillOrigin: "https://sso.example.test", displayed: false })).toBe(false);
    expect(shouldDiscardSaveCaptureOnNavigation({
      frameId: 0, url: "https://third-party.test/", transitionType: "link",
    }, { fillOrigin: "https://sso.example.test", displayed: true })).toBe(true);

    // Cross-origin reload discards
    expect(shouldDiscardSaveCaptureOnNavigation({
      frameId: 0, url: "https://app.example.test/", transitionType: "reload",
    }, baseEntry)).toBe(true);
  });
});
