import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

type MessageListener = (message: unknown, sender: Browser.runtime.MessageSender) => Promise<unknown>;

function ensureBrowserStubs() {
  const b = browser as unknown as Record<string, unknown>;
  const noop = () => undefined;
  const spy = (obj: unknown, key: string, impl: () => unknown = noop) => {
    if (!obj || typeof obj !== "object") return;
    const target = obj as Record<string, unknown>;
    if (typeof target[key] === "function") vi.spyOn(target as Record<string, () => unknown>, key).mockImplementation(impl);
    else target[key] = vi.fn(impl);
  };
  spy(browser.runtime.onStartup, "addListener");
  spy(browser.runtime.onInstalled, "addListener");
  spy(browser.alarms, "create", async () => undefined);
  spy(browser.alarms.onAlarm, "addListener");
  spy(browser.idle, "setDetectionInterval");
  spy(browser.idle.onStateChanged, "addListener");
  spy(browser.tabs.onActivated, "addListener");
  spy(browser.tabs.onRemoved, "addListener");
  spy(browser.webNavigation.onCommitted, "addListener");
  spy(browser.webNavigation.onHistoryStateUpdated, "addListener");
  spy(browser.webNavigation.onCompleted, "addListener");
  spy(browser.windows.onRemoved, "addListener");
  spy(browser.notifications.onButtonClicked, "addListener");
  spy(browser.notifications.onClicked, "addListener");
  spy(browser.commands.onCommand, "addListener");
  spy(browser.contextMenus.onClicked, "addListener");
  b.action ??= { openPopup: vi.fn(async () => undefined) };
  spy(b.action, "openPopup", async () => undefined);
}

const origin = "https://example.test";
const pageUrl = `${origin}/login`;
const cardId = "11111111-1111-4111-8111-111111111111";
const loginId = "22222222-2222-4222-8222-222222222222";
const assistId = "a".repeat(32);

const workspaceSnapshot = {
  status: { unlocked: true, hasVault: true, itemCount: 1 },
  items: [{
    id: loginId,
    title: "Example",
    username: "ada@example.test",
    url: origin,
    notes: null,
    hasPassword: true,
    hasTotpSecret: false,
    hasRecoveryCodes: false,
    autofillOnPageLoad: true,
    masterPasswordReprompt: false,
  }],
  cards: [],
  identities: [],
  sshCredentials: [],
  secrets: [],
};

function rpcOk(requestId: string, result: unknown) {
  return { kind: "vaultmesh.rpc-result", version: 2, requestId, ok: true, result };
}

function rpcErr(requestId: string, code: string, message: string) {
  return { kind: "vaultmesh.rpc-result", version: 2, requestId, ok: false, error: { code, message } };
}

function makeRpcRuntimeMessage(operation: string, input: Record<string, unknown> = {}) {
  const requestId = crypto.randomUUID();
  const now = new Date();
  return {
    kind: "vaultmesh.desktop-rpc" as const,
    request: {
      kind: "vaultmesh.rpc" as const,
      version: 2 as const,
      requestId,
      issuedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + 60_000).toISOString(),
      operation,
      input: { ...input, userGestureId: crypto.randomUUID() },
    },
  };
}

async function flushMicrotasks() {
  for (let index = 0; index < 16; index += 1) await Promise.resolve();
}

describe("background AC-2 RPC session-cleanup transitions", () => {
  let listener: MessageListener;
  let extensionSender: Browser.runtime.MessageSender;
  let pageSender: Browser.runtime.MessageSender;
  let rpcCalls: Array<{ operation: string; requestId: string; input: Record<string, unknown> }>;
  let vaultUnlocked: boolean;
  let nextPinOrPasswordResponse: ((requestId: string) => unknown) | null;
  let backgroundDesktopRpc: typeof import("@/lib/desktop-rpc").backgroundDesktopRpc;
  let docId: string;

  beforeEach(async () => {
    vi.resetModules();
    vi.useFakeTimers();
    ensureBrowserStubs();

    rpcCalls = [];
    vaultUnlocked = false;
    nextPinOrPasswordResponse = null;
    docId = crypto.randomUUID();

    const { persistentNativeConnection } = await import("@/lib/native-connection");
    ({ backgroundDesktopRpc } = await import("@/lib/desktop-rpc"));

    vi.spyOn(persistentNativeConnection, "start").mockImplementation(() => undefined);
    vi.spyOn(persistentNativeConnection, "ensureConnected").mockImplementation(() => undefined);
    vi.spyOn(persistentNativeConnection, "request").mockImplementation(async (request) => {
      rpcCalls.push({ operation: request.operation, requestId: request.requestId, input: request.input });
      if (["vault.change-password", "pin.enable", "pin.disable"].includes(request.operation) && nextPinOrPasswordResponse) {
        return nextPinOrPasswordResponse(request.requestId);
      }
      if (request.operation === "vault.status") {
        return rpcOk(request.requestId, { unlocked: vaultUnlocked, hasVault: true, itemCount: 1, passkeyCancellation: true });
      }
      if (request.operation === "browser.unlock.request") {
        vaultUnlocked = true;
        return rpcOk(request.requestId, { unlocked: true, status: { unlocked: true, hasVault: true, itemCount: 1 } });
      }
      if (request.operation === "vault.workspace") {
        return rpcOk(request.requestId, workspaceSnapshot);
      }
      if (request.operation === "email.otp.poll") {
        return rpcOk(request.requestId, { polled: true, boosted: false });
      }
      if (request.operation === "device.assist.capabilities") {
        return rpcOk(request.requestId, { version: 1 });
      }
      if (request.operation === "device.assist.start") {
        return rpcOk(request.requestId, { id: assistId });
      }
      if (request.operation === "device.assist.poll") {
        return rpcOk(request.requestId, { busy: false, ready: false, failed: false, candidates: [] });
      }
      if (request.operation === "device.assist.cancel") {
        return rpcOk(request.requestId, { cancelled: true });
      }
      if (request.operation === "browser.autofill.execute") {
        return rpcErr(request.requestId, "re-prompt-required", "请输入主密码确认填充。");
      }
      if (request.operation === "passkeys.get") {
        return rpcOk(request.requestId, { responseJson: '{"id":"pk"}' });
      }
      throw new Error(`Unexpected RPC operation in background test: ${request.operation}`);
    });

    vi.spyOn(browser.tabs, "get").mockImplementation(async () => ({ id: 7, active: true, windowId: 1, url: pageUrl } as Browser.tabs.Tab));
    vi.spyOn(browser.webNavigation, "getAllFrames").mockImplementation(async () => [
      { frameId: 0, parentFrameId: -1, url: pageUrl, errorOccurred: false },
    ]);
    const fieldHandle = crypto.randomUUID();
    vi.spyOn(browser.tabs, "sendMessage").mockImplementation(async () => ({
      documentId: docId,
      frameOrigin: origin,
      fields: [{
        handle: fieldHandle,
        control: "input",
        inputType: "tel",
        isEmpty: true,
        autocomplete: ["tel"],
        label: "Phone",
        name: "phone",
        id: "phone",
        placeholder: "",
        context: "unknown",
      }],
    }));

    let capturedListener: MessageListener | undefined;
    vi.spyOn(browser.runtime.onMessage, "addListener").mockImplementation((cb) => {
      capturedListener = cb as MessageListener;
    });

    const bg = (await import("@/entrypoints/background")).default as unknown as { main(): void };
    bg.main();
    await flushMicrotasks();
    listener = capturedListener!;
    expect(listener).toBeTypeOf("function");

    extensionSender = {
      id: browser.runtime.id,
      url: browser.runtime.getURL("/popup.html"),
    } as Browser.runtime.MessageSender;
    pageSender = {
      id: browser.runtime.id,
      origin,
      url: pageUrl,
      frameId: 0,
      tab: { id: 7, active: true, windowId: 1, url: pageUrl } as Browser.tabs.Tab,
    } as Browser.runtime.MessageSender;
  });

  afterEach(() => {
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  async function seedUnlockedSession() {
    // 1. Unlock via browser.unlock.request -> sets desktopUnlockedHint = true, warms popupWorkspaceCache, starts email OTP polling.
    const unlockOutcome = await listener({ kind: "vaultmesh.browser-unlock.request", automatic: false }, extensionSender);
    expect(unlockOutcome).toEqual({ status: "unlocked" });
    await flushMicrotasks();

    // 2. Populate pendingPluginFill via re-prompt-required autofill selection.
    const fillOutcome = await listener({
      kind: "vaultmesh.autofill-select",
      selectedItem: { kind: "card", id: cardId, title: "Corp Card" },
    }, pageSender);
    expect(fillOutcome).toEqual({ status: "confirmation-required" });

    // 3. Start an active device assist session.
    const assistOutcome = await listener({
      kind: "vaultmesh.device-assist-start",
      assistKind: "phone",
      target: { targetId: crypto.randomUUID(), documentId: docId },
    }, pageSender);
    expect(assistOutcome).toEqual({ status: "ready", id: assistId });

    // Verify all 5 states are actively populated prior to credential mutation.
    expect(await listener({ kind: "vaultmesh.popup-workspace-cache.get" }, extensionSender)).toMatchObject({
      status: "ready",
      snapshot: workspaceSnapshot,
    });
    expect(await listener({ kind: "vaultmesh.fill-confirmation.get" }, extensionSender)).toMatchObject({
      fillConfirmationToken: expect.any(String),
      selectedItem: { kind: "card", id: cardId, title: "Corp Card" },
      requiresPassword: true,
    });
    expect(await listener({ kind: "vaultmesh.device-assist-action", action: "poll", id: assistId }, pageSender)).toMatchObject({
      status: "ready",
    });

    const pollsBefore = rpcCalls.filter((call) => call.operation === "email.otp.poll").length;
    await vi.advanceTimersByTimeAsync(3_000);
    expect(rpcCalls.filter((call) => call.operation === "email.otp.poll").length).toBeGreaterThan(pollsBefore);

    const statusCallsBefore = rpcCalls.filter((call) => call.operation === "vault.status").length;
    await backgroundDesktopRpc("passkeys.get", {});
    await flushMicrotasks();
    // desktopUnlockedHint is true, so possibleUnlockObserver skips vault.status warm-up check.
    expect(rpcCalls.filter((call) => call.operation === "vault.status")).toHaveLength(statusCallsBefore);
  }

  it.each(["vault.change-password", "pin.enable", "pin.disable"] as const)(
    "clears cache, hint, pendingPluginFill, OTP polling and device assists when %s returns ok: true",
    async (operation) => {
      await seedUnlockedSession();

      vaultUnlocked = false;
      nextPinOrPasswordResponse = (requestId) => rpcOk(requestId, { ok: true });
      const rpcMsg = makeRpcRuntimeMessage(operation, operation === "pin.enable" ? { pin: "123456", failureLimit: 5 } : {});
      const response = await listener(rpcMsg, extensionSender);
      expect(response).toMatchObject({ kind: "vaultmesh.rpc-result", ok: true });
      await flushMicrotasks();

      // 1. popupWorkspaceCache cleared.
      expect(await listener({ kind: "vaultmesh.popup-workspace-cache.get" }, extensionSender)).toEqual({ status: "empty" });
      // 2. pendingPluginFill cleared.
      expect(await listener({ kind: "vaultmesh.fill-confirmation.get" }, extensionSender)).toBeNull();
      // 3. cancelDeviceAssists invoked and active device assist invalidated.
      expect(rpcCalls.filter((call) => call.operation === "device.assist.cancel").map((call) => call.input)).toContainEqual(
        expect.objectContaining({ id: assistId }),
      );
      expect(await listener({ kind: "vaultmesh.device-assist-action", action: "poll", id: assistId }, pageSender)).toEqual({
        status: "request-expired",
      });
      // 4. email OTP polling stopped.
      const pollsAfter = rpcCalls.filter((call) => call.operation === "email.otp.poll").length;
      await vi.advanceTimersByTimeAsync(6_000);
      expect(rpcCalls.filter((call) => call.operation === "email.otp.poll")).toHaveLength(pollsAfter);
      // 5. desktopUnlockedHint reset to false -> possibleUnlockObserver queries vault.status again.
      const statusCallsBefore = rpcCalls.filter((call) => call.operation === "vault.status").length;
      await backgroundDesktopRpc("passkeys.get", {});
      await flushMicrotasks();
      expect(rpcCalls.filter((call) => call.operation === "vault.status").length).toBeGreaterThan(statusCallsBefore);
    },
  );

  it.each(["vault.change-password", "pin.enable", "pin.disable"] as const)(
    "keeps all unlocked session state intact when %s fails or returns non-ok host status/malformed response",
    async (operation) => {
      await seedUnlockedSession();

      for (const failureResponse of [
        (requestId: string) => rpcErr(requestId, "invalid-input", "PIN 更新失败"),
        (requestId: string) => ({ kind: "vaultmesh.host-status", status: "desktop-unavailable", requestId }),
        () => null,
      ]) {
        nextPinOrPasswordResponse = failureResponse;
        const rpcMsg = makeRpcRuntimeMessage(operation);
        await listener(rpcMsg, extensionSender);
        await flushMicrotasks();

        expect(await listener({ kind: "vaultmesh.popup-workspace-cache.get" }, extensionSender)).toMatchObject({
          status: "ready",
          snapshot: workspaceSnapshot,
        });
        expect(await listener({ kind: "vaultmesh.fill-confirmation.get" }, extensionSender)).toMatchObject({
          selectedItem: { kind: "card", id: cardId, title: "Corp Card" },
        });
        expect(rpcCalls.filter((call) => call.operation === "device.assist.cancel")).toHaveLength(0);
        expect(await listener({ kind: "vaultmesh.device-assist-action", action: "poll", id: assistId }, pageSender)).toMatchObject({
          status: "ready",
        });

        const pollsBefore = rpcCalls.filter((call) => call.operation === "email.otp.poll").length;
        await vi.advanceTimersByTimeAsync(3_000);
        expect(rpcCalls.filter((call) => call.operation === "email.otp.poll").length).toBeGreaterThan(pollsBefore);

        const statusCallsBefore = rpcCalls.filter((call) => call.operation === "vault.status").length;
        await backgroundDesktopRpc("passkeys.get", {});
        await flushMicrotasks();
        expect(rpcCalls.filter((call) => call.operation === "vault.status")).toHaveLength(statusCallsBefore);
      }
    },
  );
});

describe("background locked save capture unlock flow", () => {
  let listener: MessageListener;
  let pageSender: Browser.runtime.MessageSender;
  let rpcCalls: Array<{ operation: string; requestId: string; input: Record<string, unknown> }>;
  let vaultUnlocked: boolean;
  let unlockOutcome: "unlocked" | "cancelled";
  let desktopAvailable: boolean;
  let existingItems: Array<{ id: string; username: string; url?: string | null }>;
  let passwordChanged: boolean;
  let createdWindowIds: number[];
  let sendMessageCalls: Array<{ tabId: number; message: unknown; options: unknown }>;
  let sendMessageReply: (tabId: number, message: unknown, options: unknown) => unknown;
  let tabsUpdateCalls: Array<{ tabId: number; props: unknown }>;
  let windowsUpdateCalls: Array<{ windowId: number; props: unknown }>;
  let notificationPerm: "granted" | "denied";
  let notificationCreateCalls: Array<{ id: string; options: Record<string, unknown> }>;
  let navCommittedListener: ((details: { tabId: number; frameId: number; url?: string; transitionType?: string; transitionQualifiers?: string[] }) => void) | undefined;
  let notificationClickListener: ((notificationId: string) => void) | undefined;
  let disconnectListeners: Array<() => void>;
  let unlockGate: Promise<void> | null;
  let listGate: Promise<void> | null;

  beforeEach(async () => {
    vi.resetModules();
    vi.useFakeTimers();
    ensureBrowserStubs();

    rpcCalls = [];
    vaultUnlocked = false;
    unlockOutcome = "unlocked";
    desktopAvailable = true;
    existingItems = [];
    passwordChanged = true;
    createdWindowIds = [];
    sendMessageCalls = [];
    sendMessageReply = () => ({ status: "ignored" });
    tabsUpdateCalls = [];
    windowsUpdateCalls = [];
    notificationPerm = "denied";
    notificationCreateCalls = [];
    disconnectListeners = [];
    unlockGate = null;
    listGate = null;

    const { persistentNativeConnection } = await import("@/lib/native-connection");
    vi.spyOn(persistentNativeConnection, "start").mockImplementation(() => undefined);
    vi.spyOn(persistentNativeConnection, "ensureConnected").mockImplementation(() => undefined);
    vi.spyOn(persistentNativeConnection, "onDisconnected").mockImplementation((cb) => {
      disconnectListeners.push(cb);
      return () => undefined;
    });
    vi.spyOn(persistentNativeConnection, "request").mockImplementation(async (request) => {
      rpcCalls.push({ operation: request.operation, requestId: request.requestId, input: request.input });
      if (!desktopAvailable) {
        return { kind: "vaultmesh.host-status", status: "desktop-unavailable", requestId: request.requestId };
      }
      if (request.operation === "vault.status") {
        return rpcOk(request.requestId, { unlocked: vaultUnlocked, hasVault: true, itemCount: existingItems.length });
      }
      if (request.operation === "vault.lock") {
        vaultUnlocked = false;
        return rpcOk(request.requestId, { locked: true });
      }
      if (request.operation === "vault.workspace") {
        return rpcOk(request.requestId, { ...workspaceSnapshot, items: [] });
      }
      if (request.operation === "email.otp.poll") {
        return rpcOk(request.requestId, { polled: true, boosted: false });
      }
      if (request.operation === "browser.unlock.request") {
        if (unlockGate) await unlockGate;
        if (unlockOutcome === "unlocked") {
          vaultUnlocked = true;
          return rpcOk(request.requestId, { unlocked: true, status: { unlocked: true, hasVault: true, itemCount: existingItems.length } });
        }
        return rpcOk(request.requestId, { unlocked: false });
      }
      if (request.operation === "items.list") {
        if (listGate) await listGate;
        if (!vaultUnlocked) return rpcErr(request.requestId, "unlock-required", "请先解锁。");
        return rpcOk(request.requestId, existingItems);
      }
      if (request.operation === "browser.autofill.candidates") {
        if (!vaultUnlocked) return rpcErr(request.requestId, "unlock-required", "请先解锁。");
        return rpcOk(request.requestId, {
          status: "ready",
          candidates: existingItems.map((item) => ({ id: item.id, title: "Example", subtitle: item.username })),
        });
      }
      if (request.operation === "browser.login.password-changed") {
        if (!vaultUnlocked) return rpcErr(request.requestId, "unlock-required", "请先解锁。");
        return rpcOk(request.requestId, { changed: passwordChanged });
      }
      if (request.operation === "items.detail") {
        if (!vaultUnlocked) return rpcErr(request.requestId, "unlock-required", "请先解锁。");
        return rpcOk(request.requestId, { id: request.input.id, title: "Example", username: existingItems[0]?.username ?? "", url: origin });
      }
      if (request.operation === "items.add" || request.operation === "items.update") {
        if (!vaultUnlocked) return rpcErr(request.requestId, "unlock-required", "请先解锁。");
        return rpcOk(request.requestId, { id: loginId });
      }
      throw new Error(`Unexpected RPC operation in save-capture test: ${request.operation}`);
    });

    const mockMethod = (obj: unknown, key: string, impl: (...args: unknown[]) => unknown) => {
      const target = obj as Record<string, unknown>;
      if (typeof target[key] === "function") vi.spyOn(target as Record<string, () => unknown>, key).mockImplementation(impl);
      else target[key] = vi.fn(impl);
    };
    mockMethod(browser.tabs, "get", async () => ({ id: 7, active: true, windowId: 1, url: pageUrl } as Browser.tabs.Tab));
    mockMethod(browser.tabs, "query", async () => [{ id: 7, active: true, windowId: 1, url: pageUrl } as Browser.tabs.Tab]);
    mockMethod(browser.tabs, "update", async (tabId: unknown, props: unknown) => {
      tabsUpdateCalls.push({ tabId: tabId as number, props });
      return { id: tabId } as Browser.tabs.Tab;
    });
    mockMethod(browser.tabs, "sendMessage", async (tabId: unknown, message: unknown, options: unknown) => {
      sendMessageCalls.push({ tabId: tabId as number, message, options });
      return sendMessageReply(tabId as number, message, options);
    });
    mockMethod(browser.windows, "get", async () => ({ id: 1, left: 0, top: 0, width: 1200, height: 800 } as Browser.windows.Window));
    mockMethod(browser.windows, "update", async (windowId: unknown, props: unknown) => {
      windowsUpdateCalls.push({ windowId: windowId as number, props });
      return { id: windowId } as Browser.windows.Window;
    });
    mockMethod(browser.windows, "create", async () => {
      const id = 100 + createdWindowIds.length;
      createdWindowIds.push(id);
      return { id } as Browser.windows.Window;
    });
    mockMethod(browser.windows, "remove", async () => undefined);
    mockMethod(browser.notifications, "getPermissionLevel", async () => notificationPerm);
    mockMethod(browser.notifications, "create", async (id: unknown, options: unknown) => {
      notificationCreateCalls.push({ id: id as string, options: options as Record<string, unknown> });
      return "notif-1";
    });
    mockMethod(browser.notifications, "clear", async () => true);

    vi.spyOn(browser.webNavigation.onCommitted, "addListener").mockImplementation((cb) => {
      navCommittedListener = cb as typeof navCommittedListener;
    });
    vi.spyOn(browser.notifications.onClicked, "addListener").mockImplementation((cb) => {
      notificationClickListener = cb as typeof notificationClickListener;
    });

    let capturedListener: MessageListener | undefined;
    vi.spyOn(browser.runtime.onMessage, "addListener").mockImplementation((cb) => {
      capturedListener = cb as MessageListener;
    });

    const bg = (await import("@/entrypoints/background")).default as unknown as { main(): void };
    bg.main();
    await flushMicrotasks();
    listener = capturedListener!;
    pageSender = {
      id: browser.runtime.id,
      origin,
      url: pageUrl,
      frameId: 0,
      tab: { id: 7, active: true, windowId: 1, url: pageUrl } as Browser.tabs.Tab,
    } as Browser.runtime.MessageSender;
  });

  afterEach(() => {
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("queues a save prompt with requiresUnlock while locked, unlocks on save, and adds a new login", async () => {
    const captureId = crypto.randomUUID();
    const queued = await listener({
      kind: "vaultmesh.save-capture",
      captureId,
      pageUrl,
      pageContext: "login",
      data: { login: { username: "ada@example.test", password: "secret-password" } },
    }, pageSender);
    expect(queued).toMatchObject({
      status: "queued",
      captureId,
      requiresUnlock: true,
      labels: ["登录信息"],
    });
    expect(rpcCalls.some((call) => call.operation === "browser.unlock.request")).toBe(false);

    const decision = await listener({
      kind: "vaultmesh.save-capture-decision",
      captureId,
      decision: "save",
    }, pageSender);
    expect(decision).toEqual({ status: "saved" });
    expect(rpcCalls.map((call) => call.operation)).toContain("browser.unlock.request");
    expect(rpcCalls.map((call) => call.operation)).toContain("items.add");
  });

  it("reconciles after unlock and returns unchanged without duplicating an existing login", async () => {
    existingItems = [{ id: loginId, username: "ada@example.test", url: origin }];
    passwordChanged = false;
    const captureId = crypto.randomUUID();
    const queued = await listener({
      kind: "vaultmesh.save-capture",
      captureId,
      pageUrl,
      pageContext: "login",
      data: { login: { username: "ada@example.test", password: "existing-password" } },
    }, pageSender);
    expect(queued).toMatchObject({ status: "queued", captureId, requiresUnlock: true });

    const decision = await listener({
      kind: "vaultmesh.save-capture-decision",
      captureId,
      decision: "save",
    }, pageSender);
    expect(decision).toEqual({ status: "unchanged" });
    expect(rpcCalls.some((call) => call.operation === "items.add" || call.operation === "items.update")).toBe(false);
  });

  it("fails closed and clears capture when user cancels desktop unlock", async () => {
    unlockOutcome = "cancelled";
    const captureId = crypto.randomUUID();
    const queued = await listener({
      kind: "vaultmesh.save-capture",
      captureId,
      pageUrl,
      pageContext: "login",
      data: { login: { username: "ada@example.test", password: "secret-password" } },
    }, pageSender);
    expect(queued).toMatchObject({ status: "queued", captureId, requiresUnlock: true });

    const decision = await listener({
      kind: "vaultmesh.save-capture-decision",
      captureId,
      decision: "save",
    }, pageSender);
    expect(decision).toMatchObject({ status: "failed", errorCode: "unlock-cancelled" });
    expect(rpcCalls.some((call) => call.operation === "items.add")).toBe(false);
    // Capture was cleared on failure so a replay cannot resurrect it.
    expect(await listener({ kind: "vaultmesh.save-capture-decision", captureId, decision: "save" }, pageSender)).toEqual({ status: "expired" });
  });

  it("still fails closed during prepare when desktop is unavailable instead of unlock-required", async () => {
    desktopAvailable = false;
    const captureId = crypto.randomUUID();
    const queued = await listener({
      kind: "vaultmesh.save-capture",
      captureId,
      pageUrl,
      pageContext: "login",
      data: { login: { username: "ada@example.test", password: "secret-password" } },
    }, pageSender);
    expect(queued).toEqual({ status: "account-check-failed", captureId });
  });

  it("never calls windows.create and enforces two-phase 25s hard / 10s display timers", async () => {
    vi.setSystemTime(100_000);
    sendMessageReply = () => ({ status: "hidden", visible: false });
    const captureId = crypto.randomUUID();
    const queued = await listener({
      kind: "vaultmesh.save-capture",
      captureId,
      pageUrl,
      pageContext: "login",
      data: { login: { username: "ada@example.test", password: "secret-password" } },
    }, pageSender) as { expiresAt: number };

    expect(createdWindowIds).toEqual([]);
    expect(queued.expiresAt).toBe(125_000);

    // Still alive at +15s while undisplayed.
    await vi.advanceTimersByTimeAsync(15_000);
    const pending = await listener({ kind: "vaultmesh.save-capture-pending", visible: true }, pageSender) as { status: string; expiresAt: number };
    expect(pending.status).toBe("queued");
    // Armed 10s window is clamped to hardExpiresAt (125_000).
    expect(pending.expiresAt).toBe(125_000);

    // Second test with fresh capture shown at +2s -> gets 12_000 (10s display window < 25s hard cap).
    vi.setSystemTime(200_000);
    const secondId = crypto.randomUUID();
    await listener({
      kind: "vaultmesh.save-capture",
      captureId: secondId,
      pageUrl,
      pageContext: "login",
      data: { login: { username: "ada@example.test", password: "secret-password" } },
    }, pageSender);
    await vi.advanceTimersByTimeAsync(2_000);
    const shown = await listener({ kind: "vaultmesh.save-capture-pending", visible: true }, pageSender) as { expiresAt: number };
    expect(shown.expiresAt).toBe(212_000);

    // At +10s after display, background forces dismiss to frameId: 0.
    await vi.advanceTimersByTimeAsync(10_000);
    expect(sendMessageCalls).toContainEqual({
      tabId: 7,
      message: { kind: "vaultmesh.save-capture-dismiss", captureId: secondId, force: true },
      options: { frameId: 0 },
    });
    expect(createdWindowIds).toEqual([]);
  });

  it("rejects subframe save decisions while allowing cross-origin top-frame recovery on the same tab", async () => {
    const captureId = crypto.randomUUID();
    await listener({
      kind: "vaultmesh.save-capture",
      captureId,
      pageUrl,
      pageContext: "login",
      data: { login: { username: "ada@example.test", password: "secret-password" } },
    }, pageSender);

    const subframeSender = { ...pageSender, frameId: 2 };
    expect(await listener({ kind: "vaultmesh.save-capture-decision", captureId, decision: "save" }, subframeSender)).toEqual({ status: "unsupported-page" });

    const crossOriginTopSender = {
      ...pageSender,
      origin: "https://app.other.test",
      url: "https://app.other.test/dashboard",
      frameId: 0,
    };
    const resumed = await listener({ kind: "vaultmesh.save-capture-pending", visible: true }, crossOriginTopSender) as { status: string; captureId: string };
    expect(resumed).toMatchObject({ status: "queued", captureId });
    expect(await listener({ kind: "vaultmesh.save-capture-decision", captureId, decision: "save" }, crossOriginTopSender)).toEqual({ status: "saved" });
  });

  it("discards pending and preparing captures on typed/back navigation while protecting in-flight saves", async () => {
    // 1. In-flight preparing capture cancelled by forward_back never enqueues.
    vaultUnlocked = true;
    let releaseList!: () => void;
    listGate = new Promise<void>((resolve) => { releaseList = resolve; });
    const preparingId = crypto.randomUUID();
    const preparePromise = listener({
      kind: "vaultmesh.save-capture",
      captureId: preparingId,
      pageUrl,
      pageContext: "login",
      data: { login: { username: "ada@example.test", password: "secret-password" } },
    }, pageSender);
    await flushMicrotasks();
    navCommittedListener!({ tabId: 7, frameId: 0, url: "https://example.test/prev", transitionType: "link", transitionQualifiers: ["forward_back"] });
    releaseList();
    expect(await preparePromise).toEqual({ status: "discarded", captureId: preparingId });
    expect(await listener({ kind: "vaultmesh.save-capture-pending", visible: true }, pageSender)).toEqual({ status: "none" });

    // 2. Typed / address-bar navigation discards pending capture.
    listGate = null;
    const typedId = crypto.randomUUID();
    await listener({
      kind: "vaultmesh.save-capture",
      captureId: typedId,
      pageUrl,
      pageContext: "login",
      data: { login: { username: "ada@example.test", password: "secret-password" } },
    }, pageSender);
    navCommittedListener!({ tabId: 7, frameId: 0, url: "https://unrelated.test/", transitionType: "typed" });
    expect(await listener({ kind: "vaultmesh.save-capture-pending", visible: true }, pageSender)).toEqual({ status: "none" });

    // 3. In-flight saving capture (awaiting desktop unlock) survives typed navigation and concurrent ignore.
    vaultUnlocked = false;
    let releaseUnlock!: () => void;
    unlockGate = new Promise<void>((resolve) => { releaseUnlock = resolve; });
    const savingId = crypto.randomUUID();
    await listener({
      kind: "vaultmesh.save-capture",
      captureId: savingId,
      pageUrl,
      pageContext: "login",
      data: { login: { username: "ada@example.test", password: "secret-password" } },
    }, pageSender);
    const savingPromise = listener({ kind: "vaultmesh.save-capture-decision", captureId: savingId, decision: "save" }, pageSender);
    await flushMicrotasks();
    navCommittedListener!({ tabId: 7, frameId: 0, url: "https://unrelated.test/", transitionType: "typed" });
    expect(await listener({ kind: "vaultmesh.save-capture-decision", captureId: savingId, decision: "ignore" }, pageSender)).toEqual({ status: "failed" });
    releaseUnlock();
    expect(await savingPromise).toEqual({ status: "saved" });
  });

  it("force-discards all captures and pushes dismiss on lock and native host disconnect", async () => {
    const firstId = crypto.randomUUID();
    await listener({
      kind: "vaultmesh.save-capture",
      captureId: firstId,
      pageUrl,
      pageContext: "login",
      data: { login: { username: "ada@example.test", password: "secret-password" } },
    }, pageSender);

    const extSender = { id: browser.runtime.id, url: browser.runtime.getURL("/popup.html") } as Browser.runtime.MessageSender;
    await listener({ kind: "vaultmesh.desktop-rpc", request: { kind: "vaultmesh.rpc", version: 2, requestId: crypto.randomUUID(), issuedAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 60_000).toISOString(), operation: "vault.lock", input: {} } }, extSender);
    expect(sendMessageCalls).toContainEqual({
      tabId: 7,
      message: { kind: "vaultmesh.save-capture-dismiss", captureId: firstId, force: true },
      options: { frameId: 0 },
    });
    expect(await listener({ kind: "vaultmesh.save-capture-pending", visible: true }, pageSender)).toEqual({ status: "none" });

    const secondId = crypto.randomUUID();
    await listener({
      kind: "vaultmesh.save-capture",
      captureId: secondId,
      pageUrl,
      pageContext: "login",
      data: { login: { username: "ada@example.test", password: "secret-password" } },
    }, pageSender);
    for (const cb of disconnectListeners) cb();
    await flushMicrotasks();
    expect(sendMessageCalls).toContainEqual({
      tabId: 7,
      message: { kind: "vaultmesh.save-capture-dismiss", captureId: secondId, force: true },
      options: { frameId: 0 },
    });
    expect(await listener({ kind: "vaultmesh.save-capture-pending", visible: true }, pageSender)).toEqual({ status: "none" });
  });

  it("focuses submitting tab on notification click and omits buttons on Firefox", async () => {
    notificationPerm = "granted";
    const { PasskeyBrowserFactory } = await import("@/lib/passkey-browser-adapter");
    vi.spyOn(PasskeyBrowserFactory, "currentTarget").mockReturnValue("firefox");
    const captureId = crypto.randomUUID();
    await listener({
      kind: "vaultmesh.save-capture",
      captureId,
      pageUrl,
      pageContext: "login",
      data: { login: { username: "ada@example.test", password: "secret-password" } },
    }, pageSender);

    expect(notificationCreateCalls).toHaveLength(1);
    expect(notificationCreateCalls[0]!.options).not.toHaveProperty("buttons");

    notificationClickListener!(`vaultmesh-credential-${captureId}`);
    await flushMicrotasks();
    expect(windowsUpdateCalls).toContainEqual({ windowId: 1, props: { focused: true } });
    expect(tabsUpdateCalls).toContainEqual({ tabId: 7, props: { active: true } });
    expect(sendMessageCalls.some((call) => call.tabId === 7 && (call.message as { kind?: string }).kind === "vaultmesh.save-capture-ready")).toBe(true);
  });

  it("keeps cross-origin link within 2s of initial display and discards after 2s settled display", async () => {
    vi.setSystemTime(100_000);
    sendMessageReply = () => ({ status: "shown", visible: true });
    const firstId = crypto.randomUUID();
    await listener({
      kind: "vaultmesh.save-capture",
      captureId: firstId,
      pageUrl,
      pageContext: "login",
      data: { login: { username: "ada@example.test", password: "secret-password" } },
    }, pageSender);
    await flushMicrotasks();

    // 500ms after display: async fetch -> location.href cross-origin link must survive.
    await vi.advanceTimersByTimeAsync(500);
    navCommittedListener!({ tabId: 7, frameId: 0, url: "https://app.other.test/home", transitionType: "link" });
    expect(await listener({ kind: "vaultmesh.save-capture-pending", visible: true }, pageSender)).toMatchObject({ status: "queued", captureId: firstId });

    // After >= 2s settled display: outbound cross-origin link discards.
    await vi.advanceTimersByTimeAsync(2_100);
    navCommittedListener!({ tabId: 7, frameId: 0, url: "https://third-party.test/", transitionType: "link" });
    expect(await listener({ kind: "vaultmesh.save-capture-pending", visible: true }, pageSender)).toEqual({ status: "none" });
  });
});
