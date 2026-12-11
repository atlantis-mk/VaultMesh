import { startDeviceAssist, deviceAssistAction, cancelDeviceAssists, deviceAssistTabActivated } from "@/lib/device-assist-background";
import {
  ContentMessageSchema,
  DiscoveryFrameResponseSchema,
  type DiscoveryFrame,
  type ContentMessage,
  type FillRequest,
  AutofillCandidateSchema,
  EmailOtpCandidateSchema,
  PopupMessageSchema,
  MAX_FIELDS_PER_REQUEST,
  type SaveCaptureQueuedResponse,
} from "@/lib/protocol";
import { ApprovedFillSchema } from "@/lib/protocol";
import {
  backgroundDesktopRpc,
  DesktopRpcError,
  isDesktopRpcRuntimeMessage,
  setPossibleUnlockObserver,
} from "@/lib/desktop-rpc";
import { persistentNativeConnection } from "@/lib/native-connection";
import { AutofillAttemptRegistry } from "@/lib/autofill-attempts";
import { SAVE_CAPTURE_DECISION_TIMEOUT_MS, SAVE_CAPTURE_HARD_TIMEOUT_MS } from "@/lib/save-capture-countdown";
import { runCaptureSaveOnce } from "@/lib/capture-save-gate";
import { rememberedLoginSelection, rememberLoginSelection } from "@/lib/autofill-preferences";
import { chooseAutomaticLogin, fieldsForLoginSelection, rankLoginCandidates, shouldQueueFillConfirmation, shouldReplaceExistingFields, shouldWaitForLoginPair } from "@/lib/autofill-selection";
import { sameOriginFrameIds } from "@/lib/frame-origin";
import type { CapturedCard, CapturedIdentity, CapturedLogin, CapturedSaveData, CapturedSecret, CapturedSshCredential } from "@/lib/save-capture";
import { cardCaptureStatusInput } from "@/lib/save-capture-card";
import { buildIdentityUpdate, identityMatchesCapture, identityUpdateChanges, type ExistingIdentity } from "@/lib/save-capture-identity";
import { routeLoginCaptureByDefault, routeLoginCaptureByUsername } from "@/lib/save-capture-routing";
import { capturedSecretAddInput } from "@/lib/save-capture-secret";
import { pendingSavePreparationForPage, pendingSavePromptForPage, shouldDiscardSaveCaptureOnNavigation } from "@/lib/pending-save-prompt";
import {
  DEFAULT_PLUGIN_SECURITY_POLICY,
  idleDetectionIntervalSeconds,
  loadPluginSecurityPolicy,
  shouldLockForIdleState,
  type BrowserIdleState,
  type PluginSecurityPolicy,
} from "@/lib/plugin-security-policy";
import { PasskeyBrowserFactory } from "@/lib/passkey-browser-adapter";
import { createPasskeyBroker } from "@/lib/passkey-broker";
import { clearPasskeyDiagnostics, readPasskeyDiagnostics, recordPasskeyDiagnostic } from "@/lib/passkey-diagnostics";
import { PopupWorkspaceMemoryCache } from "@/lib/popup-workspace-cache";
import {
  accountStageKey,
  currentLoginAccounts,
  fillEmailOtpForActiveTab,
  fillEmailOtpForTab,
  getAutofillAvailability,
  getAutofillCandidates,
  getEmailOtpCandidates,
  getHttpPageUrl,
  getHttpOrigin,
  isTrustedExtensionPage,
  startAutomaticFillForTab,
  startFillForActiveTab,
  startFillForTab,
  trustedPage,
} from "@/lib/background-fill";

const CONTEXT_MENU_ID = "vaultmesh-request-fill";
const NATIVE_RECONNECT_ALARM = "vaultmesh-native-reconnect";
const EMAIL_OTP_POLL_MS = 3_000;
const automaticAttempts = new AutofillAttemptRegistry();
const popupWorkspaceCache = new PopupWorkspaceMemoryCache();
type PendingPluginFill = {
  token: string;
  tabId: number;
  targetOrigin: string;
  targetPageUrl: string;
  selectedItem: NonNullable<FillRequest["selectedItem"]>;
  requiresPassword: boolean;
  expiresAt: number;
  target?: import("@/lib/protocol").AutofillTarget;
  targetFrameId?: number;
  preserveExistingAccount?: boolean;
};
let pendingPluginFill: PendingPluginFill | null = null;
// Best-effort hint that the desktop vault is already unlocked, so page-triggered
// operations only trigger one warm-up per lock→unlock transition.
let desktopUnlockedHint = false;
let activePluginSecurityPolicy = DEFAULT_PLUGIN_SECURITY_POLICY;
let emailOtpPollTimer: ReturnType<typeof setInterval> | null = null;
const emailOtpBoostedTabs = new Map<number, string>();
type BrowserActionApi = typeof browser.action;
const extensionAction = (browser as unknown as {
  action?: BrowserActionApi;
  browserAction?: BrowserActionApi;
}).action ?? (browser as unknown as { browserAction?: BrowserActionApi }).browserAction;

export default defineBackground(() => {
  let activeBiometricSession: string | null = null;
  const passkeyAdapter = PasskeyBrowserFactory.create();
  // WebAuthn requests arrive from the page-level shim (ADR-0057); there is no
  // browser-wide authenticator proxy to keep attached.
  const passkeyBroker = createPasskeyBroker({
    isEnabled: () => activePluginSecurityPolicy.passkeyProxyEnabled !== false,
    isSupported: () => passkeyAdapter.isSupported,
    defaultMode: (operation) => (operation === "create" ? activePluginSecurityPolicy.passkeyCreateDefault : activePluginSecurityPolicy.passkeyGetDefault),
    log: (message) => {
      console.info(message);
      void recordPasskeyDiagnostic(message);
    },
    frames: async (tabId) => (await browser.webNavigation.getAllFrames({ tabId }) ?? []).map((frame) => ({
      frameId: frame.frameId,
      parentFrameId: frame.parentFrameId,
      url: frame.url,
    })),
    showPrompt: async (page, prompt) => {
      try {
        const response = await browser.tabs.sendMessage(page.tabId, { kind: "vaultmesh.passkey-prompt.show", prompt }, { frameId: 0 });
        return (response as { status?: unknown } | undefined)?.status === "shown";
      } catch {
        return false;
      }
    },
    hidePrompt: (page, token) => {
      void browser.tabs.sendMessage(page.tabId, { kind: "vaultmesh.passkey-prompt.hide", token }, { frameId: 0 }).catch(() => undefined);
    },
    openPrompt: () => passkeyAdapter.openPromptWindow(),
  });

  // Popup and page-originated unlock requests collapse into one desktop request.
  let inFlightBrowserUnlock: Promise<BrowserUnlockOutcome> | null = null;

  async function applyUnlockedSession(): Promise<void> {
    desktopUnlockedHint = true;
    await passkeyBroker.syncUnlockState().catch(() => undefined);
    await warmPopupWorkspaceCache();
    await syncEmailOtpPolling();
  }

  function requestBrowserUnlock(): Promise<BrowserUnlockOutcome> {
    if (!inFlightBrowserUnlock) {
      inFlightBrowserUnlock = runBrowserUnlock(applyUnlockedSession).finally(() => {
        inFlightBrowserUnlock = null;
      });
    }
    return inFlightBrowserUnlock;
  }
  activeRequestBrowserUnlock = requestBrowserUnlock;

  // A page-triggered autofill/passkey operation may unlock the vault through the
  // desktop window; mirror that into the popup cache, passkey state and OTP polling.
  setPossibleUnlockObserver(() => {
    if (desktopUnlockedHint) return;
    void backgroundDesktopRpc("vault.status").then((status) => {
      if ((status as { unlocked?: unknown }).unlocked === true) return applyUnlockedSession();
      return undefined;
    }).catch(() => undefined);
  });

  // The background worker, rather than the popup, owns the native
  // connection. An open native port also keeps the MV3 worker available.
  persistentNativeConnection.start();
  persistentNativeConnection.onDisconnected(() => {
    desktopUnlockedHint = false;
    activeBiometricSession = null;
    popupWorkspaceCache.clear();
    discardAllSaveCaptures({ force: true });
    stopEmailOtpPolling();
    void cancelDeviceAssists();
  });
  void warmPopupWorkspaceCache();
  void syncEmailOtpPolling();
  void refreshPluginSecurityPolicy();
  void browser.alarms.create(NATIVE_RECONNECT_ALARM, { periodInMinutes: 1 });
  browser.runtime.onStartup.addListener(() => {
    popupWorkspaceCache.clear();
    persistentNativeConnection.ensureConnected();
    void syncEmailOtpPolling();
    void warmPopupWorkspaceCache();
    void refreshPluginSecurityPolicy().then((policy) => {
      if (policy.lockOnBrowserRestart) lockExtensionWithRetry(3);
    });
  });
  browser.idle.onStateChanged.addListener((state) => {
    if (shouldLockForIdleState(activePluginSecurityPolicy, state as BrowserIdleState)) {
      void lockExtension();
    }
  });
  browser.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === NATIVE_RECONNECT_ALARM) {
      persistentNativeConnection.ensureConnected();
    }
  });
  browser.tabs.onActivated.addListener(({ tabId, windowId }) => {
    void deviceAssistTabActivated(tabId, windowId);
  });
  browser.tabs.onRemoved.addListener((tabId) => {
    automaticAttempts.reset(tabId);
    passkeyBroker.cancelPage(tabId);
    for (const key of stagedAccounts.keys()) if (key.startsWith(`${tabId}:`)) stagedAccounts.delete(key);
    for (const key of currentLoginAccounts.keys()) if (key.startsWith(`${tabId}:`)) currentLoginAccounts.delete(key);
    for (const [captureId, pending] of pendingCredentialCaptures) if (pending.tabId === tabId) discardSaveCapture(captureId);
    for (const [captureId, preparing] of preparingCredentialCaptures) if (preparing.tabId === tabId) discardPreparingSaveCapture(captureId);
    void stopEmailOtpBoostForTab(tabId);
    void cancelDeviceAssists(tabId);
  });
  browser.webNavigation.onCommitted.addListener((details) => {
    void cancelDeviceAssists(details.tabId, details.frameId);
    passkeyBroker.cancelPage(details.tabId, details.frameId === 0 ? undefined : details.frameId);
    if (details.frameId === 0) {
      automaticAttempts.reset(details.tabId);
      void stopEmailOtpBoostForTab(details.tabId);
      for (const [captureId, pending] of Array.from(pendingCredentialCaptures.entries())) {
        if (pending.tabId !== details.tabId || savingCaptures.has(captureId)) continue;
        const settledDisplay = pending.displayedAt != null && (Date.now() - pending.displayedAt >= 2_000);
        if (shouldDiscardSaveCaptureOnNavigation(details, { fillOrigin: pending.fillOrigin, displayed: settledDisplay })) {
          discardSaveCapture(captureId, { force: true });
        }
      }
      for (const [captureId, preparing] of Array.from(preparingCredentialCaptures.entries())) {
        if (preparing.tabId !== details.tabId) continue;
        if (shouldDiscardSaveCaptureOnNavigation(details, { fillOrigin: preparing.fillOrigin, displayed: false })) {
          discardPreparingSaveCapture(captureId);
        }
      }
    }
  });
  browser.webNavigation.onHistoryStateUpdated.addListener((details) => {
    void cancelDeviceAssists(details.tabId, details.frameId);
    passkeyBroker.cancelHistoryNavigation(details.tabId, details.frameId, details.url);
    if (details.frameId === 0) {
      automaticAttempts.reset(details.tabId);
    }
    // Same-origin iframe routes keep their content script and document id too.
    // Every affected frame must retire discovery handles before the next scan.
    void browser.tabs.sendMessage(details.tabId, { kind: "vaultmesh.autofill-rescan" }, { frameId: details.frameId }).catch(() => undefined);
  });
  browser.webNavigation.onCompleted.addListener((details) => {
    if (details.frameId === 0) void presentPendingSavePromptForTab(details.tabId);
  });
  browser.notifications.onButtonClicked.addListener((notificationId, buttonIndex) => {
    if (!notificationId.startsWith(CREDENTIAL_NOTIFICATION_PREFIX)) return;
    const captureId = notificationId.slice(CREDENTIAL_NOTIFICATION_PREFIX.length);
    if (buttonIndex === 0) void saveCapture(captureId);
    else if (!savingCaptures.has(captureId)) discardSaveCapture(captureId, { force: true });
  });
  browser.notifications.onClicked.addListener((notificationId) => {
    if (!notificationId.startsWith(CREDENTIAL_NOTIFICATION_PREFIX)) return;
    const captureId = notificationId.slice(CREDENTIAL_NOTIFICATION_PREFIX.length);
    const pending = pendingCredentialCaptures.get(captureId);
    if (!pending) return;
    void browser.tabs.get(pending.tabId).then(async (tab) => {
      if (tab?.windowId != null) {
        await browser.windows.update(tab.windowId, { focused: true }).catch(() => undefined);
      }
      await browser.tabs.update(pending.tabId, { active: true }).catch(() => undefined);
      await presentPendingSavePromptForTab(pending.tabId);
    }).catch(() => undefined);
  });
  browser.runtime.onInstalled.addListener(() => {
    popupWorkspaceCache.clear();
    persistentNativeConnection.ensureConnected();
    browser.contextMenus.removeAll().then(() => {
      browser.contextMenus.create({
        id: CONTEXT_MENU_ID,
        title: "使用 VaultMesh 填充当前表单",
        contexts: ["page", "editable"],
        documentUrlPatterns: ["http://*/*", "https://*/*"],
      });
    });
  });

  browser.commands.onCommand.addListener((command) => {
    if (command === "request-identity-fill") {
      void extensionAction?.openPopup();
    }
  });

  browser.contextMenus.onClicked.addListener((info, tab) => {
    if (info.menuItemId === CONTEXT_MENU_ID && tab?.id != null) {
      void extensionAction?.openPopup();
    }
  });

  let deviceAssistSupported = false;
  browser.runtime.onMessage.addListener(async (message, sender) => {
    if (isDesktopRpcRuntimeMessage(message)) {
      if (!isTrustedExtensionPage(sender)) {
        return { kind: "vaultmesh.host-status", status: "invalid-message", requestId: message.request.requestId };
      }
      const authenticationId = message.request.input.sessionId;
      if (message.request.operation === 'biometric.authentication.start' && typeof authenticationId === 'string') activeBiometricSession = authenticationId;
      if (message.request.operation === 'biometric.authentication.poll' && (typeof authenticationId !== 'string' || authenticationId !== activeBiometricSession)) {
        return { kind: "vaultmesh.host-status", status: "invalid-message", requestId: message.request.requestId };
      }
      if (message.request.operation === 'biometric.authentication.cancel' && authenticationId === activeBiometricSession) activeBiometricSession = null;
      if (message.request.operation === 'vault.lock' || message.request.operation === 'browser.pairing.revoke') {
        popupWorkspaceCache.clear();
        desktopUnlockedHint = false;
      }
      const response = await persistentNativeConnection.request(message.request);
      popupWorkspaceCache.observeRpcResponse(message.request.operation, response);
      if (message.request.operation === "biometric.authentication.poll" && isBiometricUnlockResponse(response)) activeBiometricSession = null;
      if (['vault.create', 'vault.unlock', 'biometric.unlock', 'pin.unlock'].includes(message.request.operation) || (message.request.operation === 'biometric.authentication.poll' && isBiometricUnlockResponse(response))) void passkeyBroker.syncUnlockState();
      if (['vault.create', 'vault.unlock', 'biometric.unlock', 'pin.unlock'].includes(message.request.operation) || (message.request.operation === 'biometric.authentication.poll' && isBiometricUnlockResponse(response))) startEmailOtpPolling();
      if (
        message.request.operation === 'vault.lock'
        || message.request.operation === 'browser.pairing.revoke'
        || (['vault.change-password', 'pin.enable', 'pin.disable'].includes(message.request.operation) && isSuccessfulRpcResponse(response))
      ) {
        clearUnlockedSessionState();
      }
            return response;
    }

    const parsed = PopupMessageSchema.safeParse(message);
    if (!parsed.success) {
      return undefined;
    }
    if (parsed.data.kind === "vaultmesh.popup-workspace-cache.get") {
      if (!isTrustedExtensionPage(sender)) return { status: "empty" as const };
      const cached = popupWorkspaceCache.read();
      return cached ? { status: "ready" as const, ...cached } : { status: "empty" as const };
    }
    if (parsed.data.kind === "vaultmesh.popup-suggestions.get") {
      if (!isTrustedExtensionPage(sender)) return { status: "unsupported-page" as const, candidateIds: [] };
      const [tab] = await browser.tabs.query({ active: true, lastFocusedWindow: true });
      const topOrigin = getHttpOrigin(tab?.url);
      const pageUrl = getHttpPageUrl(tab?.url);
      if (!topOrigin || !pageUrl) return { status: "unsupported-page" as const, candidateIds: [] };
      const results = await Promise.all(
        // Card and identity candidates are field-contextual and the popup has
        // no originating field. Only ask for target-bound kinds here; card and
        // identity stay available in the complete list without being falsely
        // presented as current-page suggestions.
        (["login", "secret", "ssh"] as const).map((fieldKind) =>
          getAutofillCandidates(topOrigin, fieldKind, pageUrl, "unknown"),
        ),
      );
      if (results.some((result) => result.status !== "ready")) {
        return {
          status: results.some((result) => result.status === "locked") ? "locked" as const : "unavailable" as const,
          candidateIds: [],
        };
      }
      return {
        status: "ready" as const,
        candidateIds: [...new Set(results.flatMap((result) => result.candidates.map((candidate) => candidate.id)))],
      };
    }
    if (parsed.data.kind === "vaultmesh.save-capture-popup.get") {
      if (!isTrustedExtensionPage(sender)) return { status: "none" as const };
      return pendingSaveCaptureForActiveTab();
    }
    if (parsed.data.kind === "vaultmesh.save-capture-popup.decision") {
      if (!isTrustedExtensionPage(sender)) return { status: "unsupported-page" as const };
      if (parsed.data.decision === "ignore") {
        if (savingCaptures.has(parsed.data.captureId)) return { status: "failed" as const };
        const pending = pendingCredentialCaptures.get(parsed.data.captureId);
        if (!pending || pending.expiresAt <= Date.now()) {
          discardSaveCapture(parsed.data.captureId, { force: true });
          return { status: "expired" as const };
        }
        discardSaveCapture(parsed.data.captureId, { force: true });
        return { status: "discarded" as const };
      }
      return saveCapture(parsed.data.captureId);
    }
    if (parsed.data.kind === "vaultmesh.security-policy.updated") {
      if (!isTrustedExtensionPage(sender)) return { status: "unsupported-page" as const };
      await refreshPluginSecurityPolicy();
      return { status: "updated" as const };
    }
    if (parsed.data.kind === "vaultmesh.device-assist-capabilities") {
      if (!isTrustedExtensionPage(sender) && !trustedPage(sender)) return { supported: false };
      if (deviceAssistSupported) return { supported: true };
      try { const result = await backgroundDesktopRpc("device.assist.capabilities"); deviceAssistSupported = (result as {version?:number})?.version === 1; return { supported: deviceAssistSupported }; }
      catch { return { supported: false }; }
    }
    if (parsed.data.kind === "vaultmesh.device-assist-start" || parsed.data.kind === "vaultmesh.device-assist-action") {
      const popup = isTrustedExtensionPage(sender);
      const page = popup ? null : trustedPage(sender);
      if (!popup && (!page || page.fillOrigin !== page.topOrigin)) return { status: "unsupported-page" };
      if (parsed.data.kind === "vaultmesh.device-assist-action") {
        return deviceAssistAction(parsed.data.id, parsed.data.action, parsed.data.candidateId, { popup, tabId: sender.tab?.id, frameId: sender.frameId ?? 0 });
      }
      if (popup) {
        const [tab] = await browser.tabs.query({ active: true, lastFocusedWindow: true });
        const origin = getHttpOrigin(tab?.url);
        if (tab?.id == null || !tab.url || !origin) return { status: "unsupported-page" };
        return startDeviceAssist({ popup: true, tabId: tab.id, frameId: 0, origin, pageUrl: tab.url }, parsed.data.assistKind);
      }
      if (!page || !parsed.data.target) return { status: "unsupported-page" };
      return startDeviceAssist({ popup: false, tabId: page.tabId, frameId: sender.frameId ?? 0, origin: page.topOrigin, pageUrl: page.framePageUrl, target: parsed.data.target }, parsed.data.assistKind);
    }
    if (parsed.data.kind === "vaultmesh.email-otp-fill") {
      if (!isTrustedExtensionPage(sender)) return { status: "unsupported-page" as const };
      return fillEmailOtpForActiveTab(parsed.data.candidateId);
    }
    if (parsed.data.kind === "vaultmesh.start-fill") {
      if (!isTrustedExtensionPage(sender)) return { status: "unsupported-page" as const };
      if (parsed.data.fillConfirmationToken) {
        const pending = currentPendingPluginFill(parsed.data.fillConfirmationToken);
        if (!pending) return { status: "request-expired" as const, errorMessage: "填充确认请求已过期，请重新选择。" };
        const result = await startFillForTab(pending.tabId, pending.selectedItem, {
          mode: "selection",
          targetOrigin: pending.targetOrigin,
          targetPageUrl: pending.targetPageUrl,
          masterPassword: parsed.data.masterPassword,
          target: pending.target,
          targetFrameId: pending.targetFrameId,
          preserveExistingAccount: pending.preserveExistingAccount,
        });
        if (result.status === "filled" && pending.selectedItem.kind === "login") {
          await rememberLoginSelection(pending.targetOrigin, pending.selectedItem.id).catch(() => undefined);
        }
        if (result.status === "filled" && pendingPluginFill?.token === pending.token) pendingPluginFill = null;
        return result;
      }
      return startFillForActiveTab(parsed.data.selectedItem, parsed.data.masterPassword);
    }
    if (parsed.data.kind === "vaultmesh.fill-confirmation.get") {
      if (!isTrustedExtensionPage(sender)) return null;
      const pending = currentPendingPluginFill();
      return pending ? { fillConfirmationToken: pending.token, selectedItem: pending.selectedItem, requiresPassword: pending.requiresPassword } : null;
    }
    if (parsed.data.kind === "vaultmesh.passkey-unlock.get") {
      if (!isTrustedExtensionPage(sender)) return null;
      return passkeyBroker.currentPrompt();
    }
    if (parsed.data.kind === "vaultmesh.passkey-unlock.decline") {
      if (!isTrustedExtensionPage(sender)) return { status: "unsupported-page" as const };
      return { status: passkeyBroker.choose(parsed.data.token, "native") ? "declined" as const : "expired" as const };
    }
    if (parsed.data.kind === "vaultmesh.passkey-diagnostics.get") {
      if (!isTrustedExtensionPage(sender)) return { entries: [] };
      return { entries: await readPasskeyDiagnostics() };
    }
    if (parsed.data.kind === "vaultmesh.passkey-diagnostics.clear") {
      if (!isTrustedExtensionPage(sender)) return { status: "unsupported-page" as const };
      await clearPasskeyDiagnostics();
      return { status: "cleared" as const };
    }
    if (parsed.data.kind === "vaultmesh.passkey-choice") {
      // The extension popup may answer any prompt; the in-page dialog is the
      // top frame of the requesting tab and may answer only that tab's prompts.
      let tabId: number | undefined;
      if (!isTrustedExtensionPage(sender)) {
        const answering = trustedPage(sender);
        if (!answering || answering.frameId !== 0) return { status: "unsupported-page" as const };
        tabId = answering.tabId;
      }
      return {
        status: passkeyBroker.choose(
          parsed.data.token,
          parsed.data.choice,
          parsed.data.remember === true,
          tabId,
          parsed.data.itemId,
        ) ? "chosen" as const : "expired" as const,
      };
    }
    if (parsed.data.kind === "vaultmesh.passkey-site-mode.updated") {
      if (!isTrustedExtensionPage(sender)) return { status: "unsupported-page" as const };
      passkeyBroker.onSiteModeChanged(parsed.data.origin, parsed.data.mode);
      return { status: "updated" as const };
    }
    if (parsed.data.kind === "vaultmesh.fill-confirmation.cancel") {
      if (!isTrustedExtensionPage(sender)) return { status: "unsupported-page" as const };
      if (pendingPluginFill?.token === parsed.data.fillConfirmationToken) pendingPluginFill = null;
      return { status: "cancelled" as const };
    }
    if (parsed.data.kind === "vaultmesh.browser-unlock.request") {
      // The popup may close as soon as the desktop unlock window takes focus, so
      // this worker (not the popup) owns the in-flight request.
      if (!isTrustedExtensionPage(sender)) return { status: "unsupported-page" as const };
      if (parsed.data.automatic && passkeyBroker.currentPrompt()) return { status: "passkey-prompt" as const };
      return requestBrowserUnlock();
    }
    const page = trustedPage(sender);
    if (!page) return { status: "unsupported-page" as const, candidates: [] };
    // The origin is the browser-verified sender origin, never page-supplied data.
    if (parsed.data.kind === "vaultmesh.passkey.request" && parsed.data.operation === "availability") {
      const available = await passkeyBroker.availability({ tabId: page.tabId, frameId: page.frameId, origin: page.fillOrigin, pageUrl: page.framePageUrl });
      return { status: "ok" as const, responseJson: JSON.stringify({ available }) };
    }
    if (parsed.data.kind === "vaultmesh.passkey.request") {
      return passkeyBroker.handle(
        { id: parsed.data.id, operation: parsed.data.operation as "create" | "get", optionsJson: parsed.data.optionsJson },
        { tabId: page.tabId, frameId: page.frameId, origin: page.fillOrigin, pageUrl: page.framePageUrl },
      );
    }
    if (parsed.data.kind === "vaultmesh.passkey.note") {
      void recordPasskeyDiagnostic(`[VaultMesh Passkey] ${page.fillOrigin} -> browser (${parsed.data.reason}, decided in page)`);
      return { status: "noted" as const };
    }
    if (parsed.data.kind === "vaultmesh.passkey.abort") {
      passkeyBroker.abort({ tabId: page.tabId, frameId: page.frameId, origin: page.fillOrigin, pageUrl: page.framePageUrl }, parsed.data.id);
      return { status: "aborted" as const };
    }
    if (parsed.data.kind === "vaultmesh.passkey-conditional.select") {
      return passkeyBroker.resolveConditional(
        { tabId: page.tabId, frameId: page.frameId, origin: page.fillOrigin, pageUrl: page.framePageUrl },
        parsed.data.requestId,
        { action: "vaultmesh", itemId: parsed.data.itemId, credentialId: parsed.data.credentialId },
      );
    }
    if (parsed.data.kind === "vaultmesh.passkey-conditional.native") {
      return passkeyBroker.resolveConditional(
        { tabId: page.tabId, frameId: page.frameId, origin: page.fillOrigin, pageUrl: page.framePageUrl },
        parsed.data.requestId,
        { action: "native" },
      );
    }
    if (parsed.data.kind === "vaultmesh.autofill-state") return getAutofillAvailability();
    if (parsed.data.kind === "vaultmesh.open-unlock") {
      // Page-originated unlock shares the popup's single in-flight desktop request.
      return requestBrowserUnlock();
    }
    if (parsed.data.kind === "vaultmesh.open-popup") {
      if (PasskeyBrowserFactory.currentTarget() === "firefox" || typeof extensionAction?.openPopup !== "function") {
        return { status: "unsupported" as const };
      }
      try {
        await extensionAction.openPopup();
        return { status: "opened" as const };
      } catch {
        return { status: "unavailable" as const };
      }
    }
    if (parsed.data.kind === "vaultmesh.autofill-candidates") {
      const result = await getAutofillCandidates(page.fillOrigin, parsed.data.fieldKind, page.framePageUrl, parsed.data.pageContext);
      const passkeyCandidates = parsed.data.fieldKind === "login" && parsed.data.pageContext !== "otp" && parsed.data.pageContext !== "signup"
        ? passkeyBroker.conditionalCandidates({ tabId: page.tabId, frameId: page.frameId, origin: page.fillOrigin, pageUrl: page.framePageUrl })
        : [];
      const effectiveResult = result.status === "unavailable" && passkeyCandidates.length > 0
        ? { ...result, status: "locked" as const, requiresUnlock: true }
        : result;
      if (effectiveResult.status !== "ready" || parsed.data.pageContext !== "otp" || page.fillOrigin !== page.topOrigin) {
        return passkeyCandidates.length > 0 ? { ...effectiveResult, passkeyCandidates } : effectiveResult;
      }
      const emailOtp = await getEmailOtpCandidates(page.topOrigin);
      return { ...effectiveResult, emailOtpCandidates: emailOtp.status === "ready" ? emailOtp.candidates : [] };
    }
    if (parsed.data.kind === "vaultmesh.email-otp-select") {
      if (page.fillOrigin !== page.topOrigin) return { status: "unsupported-page" as const };
      return fillEmailOtpForTab(page.tabId, page.topOrigin, page.framePageUrl, parsed.data.candidateId, parsed.data.target, sender.frameId ?? 0);
    }
    if (parsed.data.kind === "vaultmesh.save-capture-pending") return pendingSaveCaptureForPage(page, sender.frameId, parsed.data.visible === true);
    if (parsed.data.kind === "vaultmesh.otp-watch-requested") {
      try {
        await backgroundDesktopRpc("email.otp.watch", { topOrigin: page.topOrigin, active: true });
        emailOtpBoostedTabs.set(page.tabId, page.topOrigin);
        startEmailOtpPolling();
      } catch {
        // TOTP candidates remain available when Email OTP is disabled or unavailable.
      }
      const result = await getAutofillCandidates(page.fillOrigin, "login", page.framePageUrl, "otp");
      return { status: result.status === "ready" ? "watching" as const : result.status };
    }
    if (parsed.data.kind === "vaultmesh.autofill-select") {
      const result = await startFillForTab(page.tabId, parsed.data.selectedItem, {
        mode: "selection",
        targetOrigin: page.fillOrigin,
        targetPageUrl: page.framePageUrl,
        preserveExistingAccount: parsed.data.replaceExistingAccount !== true,
        target: parsed.data.target,
        targetFrameId: sender.frameId ?? 0,
      });
      if (result.status === "filled" && parsed.data.selectedItem.kind === "login") {
        await rememberLoginSelection(page.fillOrigin, parsed.data.selectedItem.id).catch(() => undefined);
      }
      // The desktop broker handles one-shot temporary unlock and master-password
      // re-prompt in its protected desktop unlock window. If a fallback runtime
      // returns `re-prompt-required`, queue the popup confirmation instead of
      // turning a required re-prompt into a silent failure.
      if (!shouldQueueFillConfirmation(parsed.data.selectedItem, result.status)) return result;
      pendingPluginFill = {
        token: crypto.randomUUID(),
        tabId: page.tabId,
        targetOrigin: page.fillOrigin,
        targetPageUrl: page.framePageUrl,
        selectedItem: parsed.data.selectedItem,
        requiresPassword: true,
        expiresAt: Date.now() + 60_000,
        target: parsed.data.target,
        targetFrameId: sender.frameId ?? 0,
        preserveExistingAccount: parsed.data.replaceExistingAccount !== true,
      };
      await extensionAction?.openPopup();
      return { status: "confirmation-required" as const };
    }
    if (parsed.data.kind === "vaultmesh.save-capture-confirmed") {
      const queued = await queueSaveCapture({ ...parsed.data, pageContext: "unknown" }, page, { notify: false });
      if (queued.status !== "queued") return queued;
      return saveCapture(queued.captureId, { notify: false });
    }
    if (parsed.data.kind === "vaultmesh.account-stage") return stageAccount(parsed.data, page);
    if (parsed.data.kind === "vaultmesh.save-capture-decision") return decideSaveCapture(parsed.data, { tabId: page.tabId, frameId: page.frameId });
    if (parsed.data.kind === "vaultmesh.save-capture") return queueSaveCapture(parsed.data, page);
    if (!automaticAttempts.begin(page.tabId, page.fillOrigin, parsed.data.signature, parsed.data.documentId)) return { status: "already-attempted" as const };
    return startAutomaticFillForTab(page.tabId, page.fillOrigin, parsed.data.pageContext === "otp" ? "otp" : "login", page.framePageUrl, parsed.data.target, sender.frameId ?? 0);
  });
});

async function refreshPluginSecurityPolicy(): Promise<PluginSecurityPolicy> {
  activePluginSecurityPolicy = await loadPluginSecurityPolicy();
  browser.idle.setDetectionInterval(idleDetectionIntervalSeconds(activePluginSecurityPolicy));
  return activePluginSecurityPolicy;
}

async function warmPopupWorkspaceCache(): Promise<void> {
  try {
    const status = await backgroundDesktopRpc("vault.status") as { unlocked?: unknown };
    if (status.unlocked !== true) {
      popupWorkspaceCache.clear();
      return;
    }
    popupWorkspaceCache.storeSnapshot(await backgroundDesktopRpc("vault.workspace"));
  } catch {
    popupWorkspaceCache.clear();
  }
}

async function syncEmailOtpPolling(): Promise<void> {
  try {
    const status = await backgroundDesktopRpc("vault.status") as { unlocked?: unknown };
    if (status.unlocked === true) startEmailOtpPolling();
    else stopEmailOtpPolling();
  } catch {
    stopEmailOtpPolling();
    void cancelDeviceAssists();
  }
}

function startEmailOtpPolling(): void {
  if (emailOtpPollTimer) return;
  const poll = () => void backgroundDesktopRpc("email.otp.poll").catch((error) => {
    if (error instanceof DesktopRpcError && error.code === "unlock-required") stopEmailOtpPolling();
  });
  poll();
  emailOtpPollTimer = setInterval(poll, EMAIL_OTP_POLL_MS);
}

function stopEmailOtpPolling(): void {
  if (emailOtpPollTimer) clearInterval(emailOtpPollTimer);
  emailOtpPollTimer = null;
  emailOtpBoostedTabs.clear();
}

async function stopEmailOtpBoostForTab(tabId: number): Promise<void> {
  const origin = emailOtpBoostedTabs.get(tabId);
  emailOtpBoostedTabs.delete(tabId);
  if (!origin) return;
  await backgroundDesktopRpc("email.otp.watch", { topOrigin: origin, active: false }).catch(() => undefined);
}

type BrowserUnlockOutcome =
  | { status: "unlocked" }
  | { status: "cancelled" | "unavailable"; errorMessage: string };

/** Sends the gesture-bound `browser.unlock.request` and, on success, runs the
 * post-unlock synchronisation. Failures never throw into the message channel. */
async function runBrowserUnlock(onUnlocked: () => Promise<void>): Promise<BrowserUnlockOutcome> {
  try {
    const result = await backgroundDesktopRpc("browser.unlock.request") as { unlocked?: unknown } | null;
    if (result?.unlocked !== true) return { status: "cancelled", errorMessage: "已取消桌面端解锁，可点击下方按钮重试。" };
    await onUnlocked().catch(() => undefined);
    return { status: "unlocked" };
  } catch (error) {
    if (error instanceof DesktopRpcError) {
      const unavailable = error.code === "desktop-unavailable" || error.code === "unpaired";
      return { status: unavailable ? "unavailable" : "cancelled", errorMessage: error.message };
    }
    return { status: "unavailable", errorMessage: "无法连接 VaultMesh 桌面端，请确认桌面端正在运行。" };
  }
}

async function lockExtension(onLocked: () => void | Promise<void> = () => {}): Promise<boolean> {
  popupWorkspaceCache.clear();
  desktopUnlockedHint = false;
  discardAllSaveCaptures({ force: true });
  try {
    await backgroundDesktopRpc("vault.lock");
    await onLocked();
    return true;
  } catch {
    return false;
  }
}

function lockExtensionWithRetry(attemptsRemaining = 3, onLocked: () => void | Promise<void> = () => {}): void {
  void lockExtension(onLocked).then((locked) => {
    if (locked || attemptsRemaining <= 1) return;
    persistentNativeConnection.ensureConnected();
    setTimeout(() => lockExtensionWithRetry(attemptsRemaining - 1, onLocked), 1_000);
  });
}

let activeRequestBrowserUnlock: (() => Promise<BrowserUnlockOutcome>) | null = null;

const CREDENTIAL_NOTIFICATION_PREFIX = "vaultmesh-credential-";
type SaveCapture = { captureId: string; pageUrl: string; pageContext: import("@/lib/protocol").PageContext; data: CapturedSaveData };
type PendingCredentialCapture = {
  capture: SaveCapture;
  tabId: number;
  fillOrigin: string;
  createdAt: number;
  hardExpiresAt: number;
  displayedAt: number | null;
  expiresAt: number;
  timer: ReturnType<typeof setTimeout>;
  prompt: SaveCaptureQueuedResponse;
  requiresUnlock?: boolean;
};
const pendingCredentialCaptures = new Map<string, PendingCredentialCapture>();
const preparingCredentialCaptures = new Map<string, { tabId: number; fillOrigin: string; expiresAt: number; timer: ReturnType<typeof setTimeout> }>();
const stagedAccounts = new Map<string, { username: string; expiresAt: number }>();

function currentPendingPluginFill(token?: string): PendingPluginFill | null {
  if (!pendingPluginFill || pendingPluginFill.expiresAt <= Date.now() || token && pendingPluginFill.token !== token) {
    if (pendingPluginFill?.expiresAt && pendingPluginFill.expiresAt <= Date.now()) pendingPluginFill = null;
    return null;
  }
  return pendingPluginFill;
}

function stageAccount(message: { pageUrl: string; username: string }, page: { tabId: number; fillOrigin: string }) {
  if (new URL(message.pageUrl).origin !== page.fillOrigin) return { status: "unsupported-page" as const };
  const key = accountStageKey(page.tabId, page.fillOrigin);
  const account = { username: message.username, expiresAt: Date.now() + 5 * 60_000 };
  stagedAccounts.set(key, account);
  currentLoginAccounts.set(key, account);
  return { status: "staged" as const };
}

async function queueSaveCapture(
  capture: SaveCapture,
  page: { tabId: number; topOrigin: string; fillOrigin: string; pageUrl: string; framePageUrl: string },
  options: { notify?: boolean } = {},
) {
  if (new URL(capture.pageUrl).origin !== page.fillOrigin) return { status: "unsupported-page" as const };
  discardPreparingSaveCapture(capture.captureId);
  const timer = setTimeout(() => discardPreparingSaveCapture(capture.captureId), 120_000);
  preparingCredentialCaptures.set(capture.captureId, {
    tabId: page.tabId,
    fillOrigin: page.fillOrigin,
    expiresAt: Date.now() + 120_000,
    timer,
  });
  try {
    return await prepareSaveCapture(capture, page, options);
  } finally {
    discardPreparingSaveCapture(capture.captureId);
  }
}

function isUnlockRequiredError(error: unknown): boolean {
  return error instanceof DesktopRpcError && error.code === "unlock-required";
}

type ReconcileCaptureResult =
  | { status: "ready"; capture: SaveCapture; deferredUnlock: boolean }
  | { status: "unchanged" | "account-check-failed" | "save-check-failed"; captureId: string };

async function reconcileCaptureWithVault(
  initialCapture: SaveCapture,
  fillOrigin: string,
  options: { allowDeferredUnlock: boolean },
): Promise<ReconcileCaptureResult> {
  let capture = initialCapture;
  let deferredUnlock = false;
  let submittedLogin = capture.data.login;
  let loginCandidates: Array<{ id: string; subtitle: string }> | null = null;
  if (submittedLogin && !submittedLogin.username && !submittedLogin.loginId && capture.pageContext === "password-change") {
    try {
      const defaultLoginId = await rememberedLoginSelection(fillOrigin);
      if (!defaultLoginId) return { status: "account-check-failed", captureId: capture.captureId };
      loginCandidates = await loginCandidatesForCapture(submittedLogin, capture.pageUrl, capture.pageContext, fillOrigin);
      const routedLogin = routeLoginCaptureByDefault(submittedLogin, loginCandidates, defaultLoginId);
      if (!routedLogin.loginId) return { status: "account-check-failed", captureId: capture.captureId };
      submittedLogin = routedLogin;
      capture = { ...capture, data: { ...capture.data, login: routedLogin } };
    } catch (error) {
      if (options.allowDeferredUnlock && isUnlockRequiredError(error)) {
        deferredUnlock = true;
      } else {
        return { status: "account-check-failed", captureId: capture.captureId };
      }
    }
  }
  if (!deferredUnlock && submittedLogin?.username) {
    try {
      const candidates = loginCandidates
        ?? await loginCandidatesForCapture(submittedLogin, capture.pageUrl, capture.pageContext, fillOrigin);
      const routedLogin = routeLoginCaptureByUsername(submittedLogin, candidates);
      if (routedLogin.loginId) {
        const comparison = await backgroundDesktopRpc("browser.login.password-changed", {
          id: routedLogin.loginId,
          password: routedLogin.password,
        }) as { changed?: unknown };
        if (typeof comparison.changed !== "boolean") throw new Error("Invalid password comparison response");
        if (!comparison.changed) {
          if (!capture.data.identity && !capture.data.card && !capture.data.secrets?.length && !capture.data.sshCredentials?.length) {
            return { status: "unchanged", captureId: capture.captureId };
          }
          const { login: _unchangedLogin, ...remainingData } = capture.data;
          capture = { ...capture, data: remainingData };
        } else {
          capture = { ...capture, data: { ...capture.data, login: routedLogin } };
        }
      } else {
        capture = { ...capture, data: { ...capture.data, login: routedLogin } };
      }
    } catch (error) {
      if (options.allowDeferredUnlock && isUnlockRequiredError(error)) {
        deferredUnlock = true;
      } else {
        // A failed lookup is not evidence that the account is new. Stop here so
        // the UI can report the verification failure instead of offering a
        // misleading new-account save that could create a duplicate.
        return { status: "account-check-failed", captureId: capture.captureId };
      }
    }
  } else if (!deferredUnlock && submittedLogin?.loginId) {
    const { loginId: _discardedLoginId, ...newLogin } = submittedLogin;
    capture = { ...capture, data: { ...capture.data, login: newLogin } };
  }
  if (!deferredUnlock && capture.data.identity) {
    try {
      const plan = await planIdentityCapture(capture.data.identity);
      if (plan.changed) capture = { ...capture, data: { ...capture.data, identity: plan.identity } };
      else {
        const { identity: _unchangedIdentity, ...remainingData } = capture.data;
        capture = { ...capture, data: remainingData };
      }
    } catch (error) {
      if (options.allowDeferredUnlock && isUnlockRequiredError(error)) {
        deferredUnlock = true;
      } else {
        return { status: "save-check-failed", captureId: capture.captureId };
      }
    }
  }
  if (!deferredUnlock && capture.data.card) {
    try {
      const plannedCard = await planCardCapture(capture.data.card);
      if (plannedCard) capture = { ...capture, data: { ...capture.data, card: plannedCard } };
      else {
        const { card: _unchangedCard, ...remainingData } = capture.data;
        capture = { ...capture, data: remainingData };
      }
    } catch (error) {
      if (options.allowDeferredUnlock && isUnlockRequiredError(error)) {
        deferredUnlock = true;
      } else {
        return { status: "save-check-failed", captureId: capture.captureId };
      }
    }
  }
  if (!deferredUnlock && !capture.data.login && !capture.data.identity && !capture.data.card && !capture.data.secrets?.length && !capture.data.sshCredentials?.length) {
    return { status: "unchanged", captureId: capture.captureId };
  }
  return { status: "ready", capture, deferredUnlock };
}

async function prepareSaveCapture(
  capture: SaveCapture,
  page: { tabId: number; topOrigin: string; fillOrigin: string; pageUrl: string; framePageUrl: string },
  options: { notify?: boolean },
) {
  const stagedKey = accountStageKey(page.tabId, page.fillOrigin);
  const staged = stagedAccounts.get(stagedKey);
  if (capture.data.login && !capture.data.login.username && staged && staged.expiresAt > Date.now()) {
    capture = { ...capture, data: { ...capture.data, login: { ...capture.data.login, username: staged.username } } };
  }
  stagedAccounts.delete(stagedKey);
  if (capture.data.login?.username) currentLoginAccounts.set(stagedKey, { username: capture.data.login.username, expiresAt: Date.now() + 5 * 60_000 });
  const reconciled = await reconcileCaptureWithVault(capture, page.fillOrigin, { allowDeferredUnlock: true });
  if (!preparingCredentialCaptures.has(capture.captureId)) return { status: "discarded" as const, captureId: capture.captureId };
  if (reconciled.status !== "ready") return reconciled;
  capture = reconciled.capture;
  let requiresUnlock = reconciled.deferredUnlock;
  if (!requiresUnlock && !desktopUnlockedHint && !capture.data.login && !capture.data.identity && !capture.data.card) {
    try {
      const vaultStatus = await backgroundDesktopRpc("vault.status") as { unlocked?: unknown };
      if (vaultStatus?.unlocked !== true) requiresUnlock = true;
    } catch {
      // Leave requiresUnlock false; save phase will surface unavailable desktop if needed.
    }
  }
  if (!preparingCredentialCaptures.has(capture.captureId)) return { status: "discarded" as const, captureId: capture.captureId };
  const hostname = new URL(capture.pageUrl).hostname;
  const labels = [
    capture.data.login ? "登录信息" : "",
    capture.data.identity ? "个人资料/地址" : "",
    capture.data.card ? "支付卡" : "",
    capture.data.secrets?.length ? `机密信息（${capture.data.secrets.length}）` : "",
    capture.data.sshCredentials?.length ? `SSH 凭据（${capture.data.sshCredentials.length}）` : "",
  ].filter(Boolean);
  const loginUpdate = Boolean(capture.data.login?.loginId);
  const actions = {
    ...(capture.data.login ? { login: capture.data.login.loginId ? "update" as const : "new" as const } : {}),
    ...(capture.data.identity ? { identity: capture.data.identity.identityId ? "update" as const : "new" as const } : {}),
    ...(capture.data.card ? { card: capture.data.card.cardId ? "update" as const : "new" as const } : {}),
    ...(capture.data.secrets?.length ? { secret: "new" as const } : {}),
    ...(capture.data.sshCredentials?.length ? { ssh: "new" as const } : {}),
  };
  const captureUpdate = Boolean(capture.data.login?.loginId || capture.data.identity?.identityId || capture.data.card?.cardId);
  // Keep login capture wording action-specific: an existing item means the
  // submitted secret is a password update, not another new account.
  const actionValues = Object.values(actions);
  const promptTitle = labels.length === 1 && capture.data.login
    ? loginUpdate ? "更新密码？" : "保存新账号？"
    : labels.length === 1 && capture.data.identity
      ? actions.identity === "update" ? "更新个人资料？" : "保存个人资料？"
    : labels.length === 1 && capture.data.card
        ? actions.card === "update" ? "更新支付卡？" : "保存支付卡？"
      : labels.length === 1 && capture.data.secrets?.length
        ? "保存机密信息？"
      : labels.length === 1 && capture.data.sshCredentials?.length
        ? "保存 SSH 凭据？"
        : actionValues.every((action) => action === "update")
          ? "更新这些信息？"
          : actionValues.some((action) => action === "update") ? "保存并更新这些信息？" : "保存这些信息？";
  const now = Date.now();
  const hardExpiresAt = now + SAVE_CAPTURE_HARD_TIMEOUT_MS;
  const prompt: SaveCaptureQueuedResponse = {
    status: "queued",
    captureId: capture.captureId,
    hostname,
    labels,
    update: captureUpdate,
    ...(requiresUnlock ? { requiresUnlock: true } : {}),
    expiresAt: hardExpiresAt,
    actions,
  };
  for (const [existingId, existing] of Array.from(pendingCredentialCaptures.entries())) {
    if (existing.tabId === page.tabId && !savingCaptures.has(existingId)) {
      discardSaveCapture(existingId, { force: true });
    }
  }
  discardSaveCapture(capture.captureId, { force: true });
  const timer = setTimeout(() => discardSaveCapture(capture.captureId, { force: true }), SAVE_CAPTURE_HARD_TIMEOUT_MS);
  pendingCredentialCaptures.set(capture.captureId, {
    capture,
    tabId: page.tabId,
    fillOrigin: page.fillOrigin,
    createdAt: now,
    hardExpiresAt,
    displayedAt: null,
    expiresAt: hardExpiresAt,
    timer,
    prompt,
    requiresUnlock,
  });
  void setSaveCaptureBadge(page.tabId, true);
  if (options.notify !== false) {
    void presentPendingSavePromptForTab(page.tabId);
    void notifySaveCapture({
      captureId: capture.captureId,
      title: promptTitle,
      requiresUnlock,
      actionValues,
    });
  }
  return prompt;
}

async function notifySaveCapture(details: {
  captureId: string;
  title: string;
  requiresUnlock: boolean;
  actionValues: Array<"new" | "update">;
}): Promise<void> {
  const permission = await browser.notifications.getPermissionLevel().catch(() => "denied" as const);
  if (permission !== "granted") return;
  const pending = pendingCredentialCaptures.get(details.captureId);
  if (!pending) return;
  const isFirefox = PasskeyBrowserFactory.currentTarget() === "firefox";
  await browser.notifications.create(`${CREDENTIAL_NOTIFICATION_PREFIX}${details.captureId}`, {
    type: "basic",
    iconUrl: browser.runtime.getURL("/icon.svg"),
    title: details.title,
    message: details.requiresUnlock
      ? "已锁定：请尽快点击保存并解锁 VaultMesh；未确认不会写入。"
      : "请尽快确认是否保存；未确认不会写入保险库。",
    ...(isFirefox
      ? {}
      : {
          buttons: [
            { title: details.actionValues.every((action) => action === "update") ? "更新" : details.actionValues.some((action) => action === "update") ? "确认" : "保存" },
            { title: "忽略" },
          ],
          priority: 2,
        }),
  }).catch(() => undefined);
}

function markSaveCaptureDisplayed(captureId: string, now = Date.now()): SaveCaptureQueuedResponse | null {
  const pending = pendingCredentialCaptures.get(captureId);
  if (!pending) return null;
  if (!savingCaptures.has(captureId) && pending.expiresAt <= now) {
    discardSaveCapture(captureId, { force: true });
    return null;
  }
  if (pending.displayedAt == null) {
    pending.displayedAt = now;
    const nextExpiresAt = Math.min(pending.hardExpiresAt, now + SAVE_CAPTURE_DECISION_TIMEOUT_MS);
    pending.expiresAt = nextExpiresAt;
    pending.prompt = { ...pending.prompt, expiresAt: nextExpiresAt };
    if (!savingCaptures.has(captureId)) {
      clearTimeout(pending.timer);
      pending.timer = setTimeout(() => discardSaveCapture(captureId, { force: true }), Math.max(0, nextExpiresAt - now));
    }
  }
  return pending.prompt;
}

function pendingSaveCaptureForPage(
  page: { tabId: number; fillOrigin?: string },
  frameId: number | undefined,
  visible = false,
): SaveCaptureQueuedResponse | { status: "preparing"; captureId: string } | { status: "none" } {
  const selected = pendingSavePromptForPage(pendingCredentialCaptures, page, frameId);
  for (const captureId of selected.expiredCaptureIds) discardSaveCapture(captureId, { force: true });
  if (selected.prompt) {
    if (!visible) return selected.prompt;
    return markSaveCaptureDisplayed(selected.prompt.captureId) ?? { status: "none" };
  }
  const preparing = pendingSavePreparationForPage(preparingCredentialCaptures, page, frameId);
  for (const captureId of preparing.expiredCaptureIds) discardPreparingSaveCapture(captureId);
  return preparing.captureId ? { status: "preparing", captureId: preparing.captureId } : { status: "none" };
}

async function presentPendingSavePromptForTab(tabId: number): Promise<void> {
  const selected = pendingSavePromptForPage(pendingCredentialCaptures, { tabId }, 0);
  for (const captureId of selected.expiredCaptureIds) discardSaveCapture(captureId, { force: true });
  if (!selected.prompt) return;
  const reply = await browser.tabs.sendMessage(
    tabId,
    { kind: "vaultmesh.save-capture-ready", prompt: selected.prompt },
    { frameId: 0 },
  ).catch(() => null) as { status?: unknown; visible?: unknown } | null;
  if (reply?.status === "shown" && reply?.visible === true) {
    const synced = markSaveCaptureDisplayed(selected.prompt.captureId);
    if (synced && synced.expiresAt !== selected.prompt.expiresAt) {
      void browser.tabs.sendMessage(
        tabId,
        { kind: "vaultmesh.save-capture-ready", prompt: synced },
        { frameId: 0 },
      ).catch(() => undefined);
    }
  }
}

async function pendingSaveCaptureForActiveTab(): Promise<SaveCaptureQueuedResponse | { status: "none" }> {
  const [tab] = await browser.tabs.query({ active: true, lastFocusedWindow: true });
  if (tab?.id == null) return { status: "none" };
  const selected = pendingSavePromptForPage(pendingCredentialCaptures, { tabId: tab.id }, 0);
  for (const captureId of selected.expiredCaptureIds) discardSaveCapture(captureId, { force: true });
  if (!selected.prompt) return { status: "none" };
  return markSaveCaptureDisplayed(selected.prompt.captureId) ?? { status: "none" };
}

async function setSaveCaptureBadge(tabId: number, visible: boolean): Promise<void> {
  await Promise.allSettled([
    extensionAction?.setBadgeBackgroundColor({ tabId, color: "#b42318" }),
    extensionAction?.setBadgeText({ tabId, text: visible ? "!" : "" }),
    extensionAction?.setTitle({ tabId, title: visible ? "VaultMesh：等待确认保存" : "VaultMesh" }),
  ]);
}

async function loginCandidatesForCapture(
  login: CapturedLogin,
  pageUrl: string,
  pageContext: import("@/lib/protocol").PageContext,
  fillOrigin: string,
): Promise<Array<{ id: string; subtitle: string }>> {
  // Resolve the explicitly filled source item first.  This needs only one
  // authoritative vault query and is the normal password-change path.
  const summaries = await backgroundDesktopRpc("items.list") as Array<{ id: string; username: string; url?: string | null }>;
  if (login.loginId) {
    const source = summaries.find((summary) => summary.id === login.loginId);
    if (source) return [{ id: source.id, subtitle: source.username }];
  }

  // A manually entered account has no source id, so ask the desktop's same
  // site matcher.  It includes primary and additional URLs and is the same
  // matcher used by autofill.  Run it after items.list instead of in parallel:
  // one transient request failure must never silently mean "new account".
  const autofillResult = await backgroundDesktopRpc("browser.autofill.candidates", {
    topOrigin: fillOrigin,
    pageUrl,
    fieldKind: "login",
    pageContext,
  }) as { candidates?: Array<{ id: string; subtitle: string }> };
  return autofillResult.candidates ?? [];
}

async function planIdentityCapture(identity: CapturedIdentity): Promise<{ identity: CapturedIdentity; changed: boolean }> {
  let existing: ExistingIdentity | null = null;
  if (identity.identityId) {
    existing = await backgroundDesktopRpc("identities.detail", { id: identity.identityId }) as ExistingIdentity;
  } else {
    const summaries = await backgroundDesktopRpc("identities.list") as Array<{ id: string }>;
    const matches: ExistingIdentity[] = [];
    for (const summary of summaries.slice(0, 100)) {
      const detail = await backgroundDesktopRpc("identities.detail", { id: summary.id }) as ExistingIdentity;
      if (identityMatchesCapture(detail, identity)) matches.push(detail);
    }
    existing = matches.length === 1 ? matches[0]! : null;
  }
  if (!existing) {
    const { identityId: _staleIdentityId, ...newIdentity } = identity;
    return { identity: newIdentity, changed: true };
  }
  const routed = { ...identity, identityId: existing.id };
  return { identity: routed, changed: identityUpdateChanges(existing, buildIdentityUpdate(existing, routed)) };
}

async function planCardCapture(card: CapturedCard): Promise<CapturedCard | null> {
  const result = await backgroundDesktopRpc("browser.card.capture-status", cardCaptureStatusInput(card)) as { status?: unknown; cardId?: unknown };
  if (result.status === "unchanged" && typeof result.cardId === "string") return null;
  if (result.status === "update" && typeof result.cardId === "string") return { ...card, cardId: result.cardId };
  if (result.status === "new") {
    const { cardId: _staleCardId, ...newCard } = card;
    return newCard;
  }
  throw new Error("Invalid card capture status response");
}

async function decideSaveCapture(
  decision: { captureId: string; decision: "save" | "ignore" },
  page: { tabId: number; frameId: number },
) {
  if (page.frameId !== 0) return { status: "unsupported-page" as const };
  const pending = pendingCredentialCaptures.get(decision.captureId);
  if (!pending || (!savingCaptures.has(decision.captureId) && pending.expiresAt <= Date.now())) {
    discardSaveCapture(decision.captureId, { force: true });
    return { status: "expired" as const };
  }
  if (pending.tabId !== page.tabId) return { status: "unsupported-page" as const };
  if (decision.decision === "ignore") {
    if (savingCaptures.has(decision.captureId)) return { status: "failed" as const };
    discardSaveCapture(decision.captureId, { force: true });
    return { status: "discarded" as const };
  }
  return saveCapture(decision.captureId);
}

const savingCaptures = new Map<string, ReturnType<typeof performSaveCapture>>();

function saveCapture(captureId: string, options: { notify?: boolean } = {}) {
  return runCaptureSaveOnce(savingCaptures, captureId, () => performSaveCapture(captureId, options));
}

async function performSaveCapture(captureId: string, options: { notify?: boolean } = {}) {
  const pending = pendingCredentialCaptures.get(captureId);
  if (!pending || pending.expiresAt <= Date.now()) {
    discardSaveCapture(captureId);
    return { status: "expired" as const };
  }
  // Pause the decision expiry timer as soon as the user confirms Save so
  // waiting for the desktop unlock window does not prematurely discard data.
  clearTimeout(pending.timer);
  let capture = pending.capture;
  let needsUnlock = Boolean(pending.requiresUnlock);
  let savingLabel = "识别到的信息";
  try {
    if (!needsUnlock) {
      const status = await backgroundDesktopRpc("vault.status") as { unlocked?: unknown };
      if (status?.unlocked !== true) needsUnlock = true;
    }
    if (needsUnlock) {
      const unlockOutcome = await (activeRequestBrowserUnlock
        ? activeRequestBrowserUnlock()
        : runBrowserUnlock(async () => {}));
      if (unlockOutcome.status !== "unlocked") {
        if (options.notify !== false) {
          await browser.notifications.create({ type: "basic", iconUrl: browser.runtime.getURL("/icon.svg"), title: "VaultMesh 未保存", message: `${unlockOutcome.errorMessage} 待保存信息已从扩展内存清除。` }).catch(() => undefined);
        }
        return {
          status: "failed" as const,
          failedItem: savingLabel.slice(0, 64),
          errorCode: unlockOutcome.status === "cancelled" ? "unlock-cancelled" : "desktop-unavailable",
          errorMessage: unlockOutcome.errorMessage.slice(0, 256),
        };
      }
      const reconciled = await reconcileCaptureWithVault(capture, pending.fillOrigin, { allowDeferredUnlock: false });
      if (reconciled.status === "unchanged") {
        if (options.notify !== false) {
          await browser.notifications.create({ type: "basic", iconUrl: browser.runtime.getURL("/icon.svg"), title: "VaultMesh 无需重复保存", message: "保险库中已有相同信息。" }).catch(() => undefined);
        }
        return { status: "unchanged" as const };
      }
      if (reconciled.status !== "ready") {
        if (options.notify !== false) {
          await browser.notifications.create({ type: "basic", iconUrl: browser.runtime.getURL("/icon.svg"), title: "VaultMesh 保存失败", message: "无法核对保险库中的已有项目；待保存信息已从扩展内存清除。" }).catch(() => undefined);
        }
        return {
          status: "failed" as const,
          failedItem: savingLabel.slice(0, 64),
          errorCode: reconciled.status,
          errorMessage: "无法核对保险库中的已有项目，本次未写入。",
        };
      }
      capture = reconciled.capture;
    }
    const saved: string[] = [];
    if (capture.data.login) { savingLabel = "登录信息"; await saveLoginCapture(capture.data.login, capture.pageUrl); saved.push(capture.data.login.loginId ? "登录信息（已更新）" : "登录信息"); }
    if (capture.data.identity) {
      savingLabel = capture.data.identity.identityId ? "个人资料/地址（更新）" : "个人资料/地址（新增）";
      saved.push(await saveIdentityCapture(capture.data.identity) ? "个人资料（已更新）" : "个人资料/地址");
    }
    if (capture.data.card) { savingLabel = "支付卡"; saved.push(await saveCardCapture(capture.data.card) ? "支付卡（已更新）" : "支付卡"); }
    if (capture.data.secrets?.length) {
      for (const secret of capture.data.secrets) { savingLabel = secret.title; await saveSecretCapture(secret); }
      saved.push(`${capture.data.secrets.length} 条机密信息`);
    }
    if (capture.data.sshCredentials?.length) {
      for (const ssh of capture.data.sshCredentials) { savingLabel = ssh.title; await saveSshCapture(ssh); }
      saved.push(`${capture.data.sshCredentials.length} 条 SSH 凭据`);
    }
    if (options.notify !== false) {
      await browser.notifications.create({ type: "basic", iconUrl: browser.runtime.getURL("/icon.svg"), title: "VaultMesh 已保存", message: `${saved.join("、")}已保存，下次可自动填入。` }).catch(() => undefined);
    }
    return { status: "saved" as const };
  } catch (error) {
    if (options.notify !== false) {
      await browser.notifications.create({ type: "basic", iconUrl: browser.runtime.getURL("/icon.svg"), title: "VaultMesh 保存失败", message: "请解锁插件后重试；待保存信息已从扩展内存清除。" }).catch(() => undefined);
    }
    return {
      status: "failed" as const,
      failedItem: savingLabel.slice(0, 64),
      errorCode: error instanceof DesktopRpcError ? error.code.slice(0, 64) : "unexpected-error",
      errorMessage: error instanceof DesktopRpcError ? error.message.slice(0, 256) : undefined,
    };
  } finally {
    discardSaveCapture(captureId, { force: false });
  }
}

async function saveLoginCapture(login: CapturedLogin, pageUrl: string) {
  if (login.loginId) {
    const detail = await backgroundDesktopRpc("items.detail", { id: login.loginId }) as Record<string, unknown>;
    await backgroundDesktopRpc("items.update", {
      id: login.loginId, title: login.title ?? detail.title, username: login.username || detail.username || "", password: login.password,
      url: login.url ?? detail.url ?? pageUrl, notes: detail.notes ?? null, folder: detail.folder ?? null, favorite: detail.favorite ?? false,
      totpSecret: login.totpSecret ?? null, clearTotpSecret: false,
      additionalUrls: uniqueStrings([...(detail.additionalUrls as string[] ?? []), ...(login.additionalUrls ?? [])], 20),
      autofillOnPageLoad: detail.autofillOnPageLoad ?? true, masterPasswordReprompt: detail.masterPasswordReprompt ?? false,
      customFields: uniqueCustomFields([...(detail.customFields as Array<{ label: string; value: string }> ?? []), ...(login.customFields ?? [])]),
    });
    return;
  }
  const url = new URL(pageUrl);
  await backgroundDesktopRpc("items.add", {
    title: login.title ?? url.hostname, username: login.username, password: login.password, url: login.url ?? `${url.origin}${url.pathname}`,
    notes: null, folder: null, favorite: false, totpSecret: login.totpSecret ?? null, additionalUrls: login.additionalUrls ?? [], autofillOnPageLoad: true,
    masterPasswordReprompt: false, customFields: login.customFields ?? [],
  });
}

async function saveIdentityCapture(identity: CapturedIdentity): Promise<boolean> {
  const { identityId, ...captured } = identity;
  if (!identityId) {
    await backgroundDesktopRpc("identities.add", { ...captured, notes: null, folder: null, favorite: false });
    return false;
  }
  const existing = await backgroundDesktopRpc("identities.detail", { id: identityId }) as ExistingIdentity;
  await backgroundDesktopRpc("identities.update", buildIdentityUpdate(existing, identity));
  return true;
}

async function saveCardCapture(card: CapturedCard): Promise<boolean> {
  const { cardId, ...captured } = card;
  if (!cardId) {
    await backgroundDesktopRpc("cards.add", { ...captured, pin: captured.pin ?? null, issuer: captured.issuer ?? null, network: captured.network ?? null, notes: null, folder: null, favorite: false, masterPasswordReprompt: Boolean(captured.pin) });
    return false;
  }
  const detail = await backgroundDesktopRpc("cards.detail", { id: cardId }) as Record<string, unknown>;
  await backgroundDesktopRpc("cards.update", {
    ...detail, id: cardId, title: detail.title ?? captured.title, cardholderName: captured.cardholderName, cardNumber: captured.cardNumber,
    expirationMonth: captured.expirationMonth, expirationYear: captured.expirationYear, securityCode: captured.securityCode,
    clearSecurityCode: false, pin: captured.pin ?? null, clearPin: false,
    issuer: captured.issuer ?? detail.issuer ?? null, network: captured.network ?? detail.network ?? null,
    billingAddress: captured.billingAddress ?? detail.billingAddress ?? null,
    folder: detail.folder ?? null, favorite: detail.favorite ?? false, masterPasswordReprompt: detail.masterPasswordReprompt ?? false,
  });
  return true;
}

async function saveSecretCapture(secret: CapturedSecret): Promise<void> {
  await backgroundDesktopRpc("secrets.add", capturedSecretAddInput(secret));
}

async function saveSshCapture(ssh: CapturedSshCredential): Promise<void> {
  await backgroundDesktopRpc("ssh.add", {
    ...ssh,
    notes: null,
    folder: null,
    favorite: false,
    masterPasswordReprompt: true,
  });
}

function uniqueStrings(values: string[], maximum: number): string[] {
  return Array.from(new Set(values.filter(Boolean))).slice(0, maximum);
}

function uniqueCustomFields(values: Array<{ label: string; value: string }>): Array<{ label: string; value: string }> {
  const seen = new Set<string>();
  return values.filter((field) => {
    const key = `${field.label}\u0000${field.value}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }).slice(0, 50);
}

function discardSaveCapture(captureId: string, options: { force?: boolean } = {}) {
  const pending = pendingCredentialCaptures.get(captureId);
  if (pending) clearTimeout(pending.timer);
  pendingCredentialCaptures.delete(captureId);
  if (pending) {
    if (!Array.from(pendingCredentialCaptures.values()).some((entry) => entry.tabId === pending.tabId)) {
      void setSaveCaptureBadge(pending.tabId, false);
    }
    void browser.tabs.sendMessage(
      pending.tabId,
      { kind: "vaultmesh.save-capture-dismiss", captureId, force: options.force === true },
      { frameId: 0 },
    ).catch(() => undefined);
  }
  void browser.notifications.clear(`${CREDENTIAL_NOTIFICATION_PREFIX}${captureId}`).catch(() => undefined);
}

function discardAllSaveCaptures(options: { force?: boolean } = { force: true }) {
  for (const captureId of Array.from(preparingCredentialCaptures.keys())) {
    discardPreparingSaveCapture(captureId);
  }
  for (const captureId of Array.from(pendingCredentialCaptures.keys())) {
    discardSaveCapture(captureId, options);
  }
}

function discardPreparingSaveCapture(captureId: string) {
  const preparing = preparingCredentialCaptures.get(captureId);
  if (preparing) clearTimeout(preparing.timer);
  preparingCredentialCaptures.delete(captureId);
}

function clearUnlockedSessionState(): void {
  popupWorkspaceCache.clear();
  desktopUnlockedHint = false;
  pendingPluginFill = null;
  discardAllSaveCaptures({ force: true });
  stopEmailOtpPolling();
  void cancelDeviceAssists();
}

function isSuccessfulRpcResponse(response: unknown): boolean {
  if (!response || typeof response !== "object") return false;
  const value = response as { kind?: unknown; ok?: unknown };
  return value.kind === "vaultmesh.rpc-result" && value.ok === true;
}

function isBiometricUnlockResponse(response: unknown): boolean {
  const value = response as { ok?: boolean; result?: { phase?: string } } | null;
  return value?.ok === true && value.result?.phase === "unlocked";
}
