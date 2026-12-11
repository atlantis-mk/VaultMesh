import { registerOwnedUiHost, unregisterOwnedUiHost } from "./form-discovery";
import { SAVE_CAPTURE_DECISION_TIMEOUT_MS, saveCaptureCountdown } from "./save-capture-countdown";

export type SaveCapturePromptDetails = {
  captureId: string;
  hostname: string;
  labels: string[];
  update: boolean;
  requiresUnlock?: boolean;
  expiresAt?: number;
  actions?: { login?: "new" | "update"; identity?: "new" | "update"; card?: "new" | "update"; secret?: "new" | "update"; ssh?: "new" | "update" };
};

type Decision = "save" | "ignore";
type DecisionResult = { status: "saved" | "unchanged" | "discarded" | "expired" | "failed" | "unsupported-page" };
export type SaveCaptureQueueFailure = "account-check-failed" | "save-check-failed" | "background-outdated" | "background-unavailable" | "unsupported-page" | "invalid-response";

const HOST_VISIBLE_CSS = [
  "all:initial",
  "position:fixed",
  "inset:16px 16px auto auto",
  "width:min(320px,calc(100vw - 24px))",
  "height:auto",
  "max-width:calc(100vw - 24px)",
  "max-height:calc(100vh - 32px)",
  "margin:0",
  "padding:0",
  "border:0",
  "background:transparent",
  "overflow:visible",
  "z-index:2147483647",
  "display:block",
  "visibility:visible",
  "opacity:1",
  "transform:none",
  "filter:none",
  "clip-path:none",
  "pointer-events:auto",
].join(";");

const HOST_HIDDEN_CSS = "all:initial;display:none;pointer-events:none";
const SAVE_CLICK_DWELL_MS = 500;
const COUNTDOWN_TICK_MS = 100;

type PopoverElement = HTMLElement & {
  showPopover?: () => void;
  hidePopover?: () => void;
};

export class SaveCapturePrompt {
  readonly #host: HTMLDivElement;
  readonly #shadow: ShadowRoot;
  readonly #document: Document;
  readonly #panel: HTMLDivElement;
  readonly #title: HTMLSpanElement;
  readonly #subtitle: HTMLParagraphElement;
  readonly #status: HTMLParagraphElement;
  readonly #saveButton: HTMLButtonElement;
  readonly #ignoreButton: HTMLButtonElement;
  readonly #timeoutBar: HTMLDivElement;
  readonly #onDecision: (captureId: string, decision: Decision) => Promise<DecisionResult>;
  readonly #supportsPopover: boolean;
  #details: SaveCapturePromptDetails | null = null;
  #busy = false;
  #failed = false;
  #queueFailure: SaveCaptureQueueFailure | null = null;
  #usingPopover = false;
  #visibleSince = 0;
  #expiresAt = 0;
  #hideTimer: ReturnType<typeof setTimeout> | null = null;
  #tickTimer: ReturnType<typeof setInterval> | null = null;

  constructor(document: Document, onDecision: (captureId: string, decision: Decision) => Promise<DecisionResult>) {
    this.#document = document;
    this.#onDecision = onDecision;
    this.#host = document.createElement("div");
    registerOwnedUiHost(this.#host);
    this.#supportsPopover = typeof (this.#host as PopoverElement).showPopover === "function";
    this.#host.style.cssText = HOST_HIDDEN_CSS;
    this.#shadow = this.#host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = `
      :host { color-scheme:light; }
      * { box-sizing:border-box; }
      .panel { width:100%;padding:10px 10px 8px;border:1px solid rgba(92,75,210,.24);border-radius:11px;background:#fff;color:#17202a;box-shadow:0 12px 32px rgba(20,24,40,.2),0 2px 6px rgba(20,24,40,.1);font:13px/1.4 ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;pointer-events:auto;overflow:hidden;animation:enter .16s ease-out; }
      .brand { display:flex;align-items:center;gap:6px;color:#17202a;font-size:14px;font-weight:800; }
      .mark { display:grid;width:22px;height:22px;flex:none;place-items:center;border-radius:6px;background:#6d5dfc;color:#fff;font-size:12px;font-weight:900; }
      .subtitle { margin:3px 0 0 28px;color:#596579;font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap; }
      .subtitle:empty { display:none; }
      .status { min-height:0;margin:6px 0 0;color:#596579;font-size:11px; }
      .status:empty { display:none; }
      .status[data-state="error"] { color:#b42318; }
      .status[data-state="success"] { color:#087a55; }
      .actions { display:flex;justify-content:flex-end;gap:5px;margin-top:7px; }
      button { appearance:none;border:1px solid #d7dce5;background:#fff;color:#344054;font-family:ui-sans-serif,system-ui,sans-serif;font-weight:700;line-height:1;cursor:pointer; }
      button[data-size="xs"] { min-width:46px;height:26px;padding:0 9px;border-radius:7px;font-size:12px; }
      button.primary { border-color:#6d5dfc;background:#6d5dfc;color:#fff; }
      button:hover:not(:disabled) { filter:brightness(.97); }
      button:focus-visible { outline:3px solid rgba(109,93,252,.28);outline-offset:2px; }
      button:disabled { cursor:wait;opacity:.62; }
      .timeout { height:2px;margin:8px -10px -8px;background:#ece9ff;overflow:hidden; }
      .timeout-bar { width:100%;height:100%;background:#6d5dfc;transform-origin:left center;transition:transform 100ms linear; }
      @keyframes enter { from { opacity:0;transform:translateY(8px) scale(.98); } }
      @media (prefers-reduced-motion:reduce) { .panel { animation:none; } .timeout-bar { transition:none; } }
    `;
    this.#panel = document.createElement("div");
    this.#panel.className = "panel";
    this.#panel.setAttribute("role", "dialog");
    this.#panel.setAttribute("aria-modal", "false");
    this.#panel.setAttribute("aria-labelledby", "vaultmesh-save-title");
    const brand = document.createElement("div");
    brand.className = "brand";
    const mark = document.createElement("span");
    mark.className = "mark";
    mark.setAttribute("aria-hidden", "true");
    mark.textContent = "V";
    this.#title = document.createElement("span");
    this.#title.id = "vaultmesh-save-title";
    brand.append(mark, this.#title);
    this.#subtitle = document.createElement("p");
    this.#subtitle.className = "subtitle";
    this.#status = document.createElement("p");
    this.#status.className = "status";
    this.#status.setAttribute("aria-live", "polite");
    const actions = document.createElement("div");
    actions.className = "actions";
    this.#ignoreButton = document.createElement("button");
    this.#ignoreButton.type = "button";
    this.#ignoreButton.dataset.size = "xs";
    this.#ignoreButton.textContent = "忽略";
    this.#saveButton = document.createElement("button");
    this.#saveButton.type = "button";
    this.#saveButton.dataset.size = "xs";
    this.#saveButton.className = "primary";
    actions.append(this.#ignoreButton, this.#saveButton);
    const timeout = document.createElement("div");
    timeout.className = "timeout";
    timeout.setAttribute("aria-hidden", "true");
    this.#timeoutBar = document.createElement("div");
    this.#timeoutBar.className = "timeout-bar";
    timeout.append(this.#timeoutBar);
    this.#panel.append(brand, this.#subtitle, this.#status, actions, timeout);
    this.#shadow.append(style, this.#panel);
    this.#mountHost();
    this.#saveButton.addEventListener("click", (event) => this.#handleSaveClick(event));
    this.#ignoreButton.addEventListener("click", (event) => {
      if (!event.isTrusted) return;
      void this.choose("ignore");
    });
    this.#panel.addEventListener("keydown", this.#onKeyDown);
  }

  get visible() { return this.#host.style.display !== "none"; }
  get captureId() { return this.#details?.captureId ?? null; }
  get title() { return this.#title.textContent ?? ""; }
  get queueFailure() { return this.#queueFailure; }

  showPreparing(details: SaveCapturePromptDetails, visible = true) {
    if (this.#hideTimer) {
      clearTimeout(this.#hideTimer);
      this.#hideTimer = null;
    }
    this.#stopTick();
    this.#details = details;
    this.#busy = true;
    this.#failed = false;
    this.#queueFailure = null;
    this.#title.textContent = details.labels.includes("登录信息") ? "正在检查账号…" : "正在准备保存…";
    this.#subtitle.textContent = details.hostname ? `${details.hostname} · ${details.labels.join("、")}` : "";
    this.#status.textContent = "正在连接 VaultMesh…";
    this.#status.removeAttribute("data-state");
    this.#saveButton.textContent = saveCapturePromptActionLabel(details);
    this.#ignoreButton.textContent = "忽略";
    this.#saveButton.disabled = true;
    this.#ignoreButton.disabled = true;
    this.#timeoutBar.style.transform = "scaleX(1)";
    if (visible) {
      this.#visibleSince = Date.now();
      this.#openOverlay();
    } else {
      this.#closeOverlay();
    }
  }

  show(details: SaveCapturePromptDetails) {
    if (this.#hideTimer) {
      clearTimeout(this.#hideTimer);
      this.#hideTimer = null;
    }
    const sameVisibleCapture = this.visible && this.#details?.captureId === details.captureId;
    this.#details = details;
    this.#expiresAt = details.expiresAt ?? (Date.now() + SAVE_CAPTURE_DECISION_TIMEOUT_MS);
    if (sameVisibleCapture) {
      if (!this.#busy && !this.#failed) {
        this.#renderDetails(details);
        this.#syncCountdownBar();
        this.#startTick();
      }
      if (!this.#isHostVisualIntact()) {
        this.#visibleSince = Date.now();
        this.#openOverlay();
      }
      return;
    }
    this.#busy = false;
    this.#failed = false;
    this.#queueFailure = null;
    this.#renderDetails(details);
    this.#visibleSince = Date.now();
    this.#openOverlay();
    this.#syncCountdownBar();
    this.#startTick();
  }

  showQueueFailure(captureId: string, reason: SaveCaptureQueueFailure) {
    if (this.#details?.captureId !== captureId) return;
    this.#busy = false;
    this.#failed = true;
    this.#queueFailure = reason;
    this.#stopTick();
    this.#status.textContent = reason === "account-check-failed"
      ? "无法核对当前站点的已有账号，本次不会保存或覆盖。请解锁 VaultMesh 后重新提交。"
      : reason === "save-check-failed"
        ? "无法核对 VaultMesh 中已有的个人资料或支付卡，本次不会保存或覆盖。请解锁后重新提交。"
        : reason === "background-outdated"
          ? "VaultMesh 扩展后台版本未同步。请在扩展管理页点击“重新加载”；只刷新网页不会更新后台。"
          : reason === "unsupported-page"
            ? "VaultMesh 拒绝了当前页面来源。请使用 HTTP(S) 测试页，并确认扩展拥有此网站权限。"
            : reason === "background-unavailable"
              ? "VaultMesh 扩展后台没有响应。请在扩展管理页重新加载 VaultMesh。"
              : "VaultMesh 扩展后台返回了无法识别的结果。请重新加载整个扩展。";
    this.#status.dataset.state = "error";
    this.#saveButton.disabled = true;
    this.#ignoreButton.disabled = false;
    this.#ignoreButton.textContent = "关闭";
    this.#visibleSince = Date.now();
    this.#openOverlay();
  }

  dismiss(captureId?: string, force = false) {
    if (!this.#details && !this.visible) return;
    if (captureId && this.#details?.captureId !== captureId) return;
    if (!force && this.#busy) return;
    this.hide();
  }

  hide() {
    if (this.#hideTimer) {
      clearTimeout(this.#hideTimer);
      this.#hideTimer = null;
    }
    this.#stopTick();
    this.#details = null;
    this.#busy = false;
    this.#failed = false;
    this.#queueFailure = null;
    this.#visibleSince = 0;
    this.#expiresAt = 0;
    this.#closeOverlay();
  }

  async choose(decision: Decision) {
    if (!this.#details || this.#busy) return;
    if (decision === "ignore" && this.#failed) return this.hide();
    const { captureId } = this.#details;
    this.#stopTick();
    this.#busy = true;
    this.#saveButton.disabled = true;
    this.#ignoreButton.disabled = true;
    this.#status.textContent = decision === "save"
      ? (this.#details.requiresUnlock ? "正在等待解锁 VaultMesh…" : "正在保存…")
      : "正在忽略…";
    this.#status.removeAttribute("data-state");
    const result = await this.#onDecision(captureId, decision).catch(() => ({ status: "failed" as const }));
    if (this.#details?.captureId !== captureId) return;
    if (result.status === "saved" || result.status === "unchanged") {
      this.#status.textContent = result.status === "unchanged"
        ? "保险库中已有相同信息，无需重复保存。"
        : "已保存到 VaultMesh。";
      this.#status.dataset.state = "success";
      this.#hideTimer = setTimeout(() => this.hide(), 1_500);
      return;
    }
    if (result.status === "discarded") return this.hide();
    this.#busy = false;
    this.#failed = true;
    this.#status.textContent = result.status === "expired"
      ? "此保存请求已过期，请重新提交表单。"
      : "保存失败。请先解锁 VaultMesh，然后重新提交表单。";
    this.#status.dataset.state = "error";
    this.#saveButton.disabled = true;
    this.#ignoreButton.disabled = false;
    this.#ignoreButton.textContent = "关闭";
  }

  destroy() {
    this.hide();
    this.#panel.removeEventListener("keydown", this.#onKeyDown);
    unregisterOwnedUiHost(this.#host);
    this.#host.remove();
  }

  readonly #onKeyDown = (event: KeyboardEvent) => {
    if (event.key === "Escape" && !this.#busy) {
      event.preventDefault();
      void this.choose("ignore");
    }
  };

  #renderDetails(details: SaveCapturePromptDetails) {
    this.#title.textContent = saveCapturePromptTitle(details);
    this.#subtitle.textContent = details.hostname ? `${details.hostname} · ${details.labels.join("、")}` : "";
    this.#status.textContent = details.requiresUnlock ? "点击保存后将请求解锁 VaultMesh。" : "";
    this.#status.removeAttribute("data-state");
    this.#saveButton.textContent = saveCapturePromptActionLabel(details);
    this.#ignoreButton.textContent = "忽略";
    this.#saveButton.disabled = false;
    this.#ignoreButton.disabled = false;
  }

  #mountHost() {
    const parent = this.#document.documentElement ?? this.#document.body;
    if (parent && this.#host.parentNode !== parent) {
      parent.append(this.#host);
    }
  }

  #openOverlay() {
    this.#mountHost();
    this.#host.style.cssText = HOST_VISIBLE_CSS;
    if (this.#supportsPopover) {
      this.#host.setAttribute("popover", "manual");
      try {
        (this.#host as PopoverElement).showPopover?.();
        this.#usingPopover = true;
      } catch {
        this.#host.removeAttribute("popover");
        this.#usingPopover = false;
      }
    }
  }

  #closeOverlay() {
    if (this.#usingPopover) {
      try {
        (this.#host as PopoverElement).hidePopover?.();
      } catch {
        // Ignore already-closed or disconnected popover states.
      }
      this.#usingPopover = false;
    }
    this.#host.removeAttribute("popover");
    this.#host.style.cssText = HOST_HIDDEN_CSS;
  }

  #syncCountdownBar() {
    const countdown = saveCaptureCountdown(this.#expiresAt);
    this.#timeoutBar.style.transform = `scaleX(${countdown.progress})`;
    return countdown;
  }

  #startTick() {
    this.#stopTick();
    this.#tickTimer = setInterval(() => {
      if (!this.#details || this.#busy || this.#failed) return;
      if (!this.#isHostVisualIntact()) {
        this.#visibleSince = Date.now();
        this.#openOverlay();
      }
      const countdown = this.#syncCountdownBar();
      if (countdown.remainingMs <= 0) {
        this.hide();
      }
    }, COUNTDOWN_TICK_MS);
  }

  #stopTick() {
    if (this.#tickTimer) clearInterval(this.#tickTimer);
    this.#tickTimer = null;
  }

  #handleSaveClick(event: MouseEvent) {
    if (!event.isTrusted) return;
    if (Date.now() - this.#visibleSince < SAVE_CLICK_DWELL_MS) return;
    if (!this.#isIntegrityIntact(event)) return;
    void this.choose("save");
  }

  #isHostVisualIntact(): boolean {
    if (!this.#host.isConnected) return false;
    if (this.#host.style.display !== "block" || this.#host.style.position !== "fixed") return false;
    if (this.#usingPopover) {
      try {
        if (!this.#host.matches(":popover-open")) return false;
      } catch {
        return false;
      }
    }
    if (!this.#checkSurfaceStyles(this.#host, true)) return false;
    if (this.#document.documentElement && !this.#checkSurfaceStyles(this.#document.documentElement, false)) return false;
    return true;
  }

  #isIntegrityIntact(event: MouseEvent): boolean {
    if (!this.#isHostVisualIntact()) return false;
    if (typeof this.#document.elementFromPoint !== "function") return true;
    if (event.detail === 0) {
      if (this.#shadow.activeElement !== this.#saveButton) return false;
      const rect = this.#saveButton.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return false;
      return this.#document.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2) === this.#host;
    }
    return this.#document.elementFromPoint(event.clientX, event.clientY) === this.#host;
  }

  #checkSurfaceStyles(element: Element, checkGeometry: boolean): boolean {
    const view = this.#document.defaultView;
    if (!view || typeof view.getComputedStyle !== "function") return true;
    const style = view.getComputedStyle(element);
    if (style.opacity !== "" && style.opacity !== "1") return false;
    if (style.visibility !== "" && style.visibility !== "visible") return false;
    if (style.display === "none") return false;
    if (checkGeometry) {
      if (style.transform !== "" && style.transform !== "none") return false;
      if (style.filter !== "" && style.filter !== "none") return false;
      if (style.clipPath !== "" && style.clipPath !== "none") return false;
    }
    return true;
  }
}

export function saveCapturePromptTitle(details: SaveCapturePromptDetails): string {
  if (details.labels.length === 1 && details.labels[0] === "登录信息") return promptAction(details, "登录信息") === "update" ? "更新密码？" : "保存新账号？";
  if (details.labels.length === 1 && details.labels[0] === "个人资料/地址") return promptAction(details, "个人资料/地址") === "update" ? "更新个人资料？" : "保存个人资料？";
  if (details.labels.length === 1 && details.labels[0] === "支付卡") return promptAction(details, "支付卡") === "update" ? "更新支付卡？" : "保存支付卡？";
  const actions = promptActions(details);
  if (actions.length > 0 && actions.every((action) => action === "update")) return "更新这些信息？";
  if (actions.some((action) => action === "update")) return "保存并更新这些信息？";
  return "保存这些信息？";
}

export function saveCapturePromptActionLabel(details: SaveCapturePromptDetails): "保存" | "更新" | "确认" {
  const actions = promptActions(details);
  return actions.length > 0 && actions.every((action) => action === "update")
    ? "更新"
    : actions.some((action) => action === "update") ? "确认" : "保存";
}

function promptActions(details: SaveCapturePromptDetails): Array<"new" | "update"> {
  return details.labels.map((label) => promptAction(details, label));
}

function promptAction(details: SaveCapturePromptDetails, label: string): "new" | "update" {
  const action = label === "登录信息" ? details.actions?.login
    : label === "个人资料/地址" ? details.actions?.identity
      : label === "支付卡" ? details.actions?.card
        : label === "密钥" ? details.actions?.secret
          : label === "SSH 凭据" ? details.actions?.ssh
            : undefined;
  return action ?? (details.update ? "update" : "new");
}
