import { act, cleanup, render } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { UnlockCard } from './UnlockCard';
import type { PlatformAuthBridgeAdapter } from '../lib/platform-auth-bridge';
import { UnlockSurfaceUiFactory } from '../lib/unlock-surface-adapter';

function createMockBridge(): PlatformAuthBridgeAdapter {
  return {
    kind: 'standalone-window',
    authenticationStatus: vi.fn(async () => ({ supported: false, label: 'unsupported' })),
    beginAuthentication: vi.fn(async () => {}),
    layoutAuthentication: vi.fn(async () => {}),
    cancelAuthentication: vi.fn(async () => {}),
    onAuthentication: vi.fn(async () => () => {}),
    setCompactWindowMode: vi.fn(async () => {}),
  };
}

describe('UnlockCard input default focus', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.stubGlobal('requestAnimationFrame', (cb: FrameRequestCallback) => {
      cb(0);
      return 1;
    });
    vi.stubGlobal('cancelAnimationFrame', () => {});
    vi.stubGlobal('ResizeObserver', class {
      observe() {}
      unobserve() {}
      disconnect() {}
    });
  });

  afterEach(() => {
    cleanup();
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('focuses the active PIN or master password input on mount, focusTrigger, mode switch, and window focus', async () => {
    const surface = UnlockSurfaceUiFactory.fromWindowRequest({
      kind: 'browser-session',
      unlockRef: 'req-1',
      source: 'popup',
      origin: 'https://example.test',
      itemTitle: '',
      itemKind: '',
      masterPasswordReprompt: false,
      createdAt: Date.now(),
      expiresAt: Date.now() + 30_000,
    });
    const bridge = createMockBridge();

    const { rerender, getByRole } = render(
      <UnlockCard
        surface={surface}
        bridge={bridge}
        hasVault
        unlockRef="req-1"
        focusTrigger={0}
        pin={{ enabled: true, locked: false, remainingAttempts: 5 }}
        biometric={{ available: false, enabled: false, kind: null }}
        busy={false}
        error={null}
        onSubmitPassword={async () => {}}
        onSubmitPin={async () => {}}
        onBiometricUnlocked={async () => {}}
      />,
    );

    const pinInput = document.getElementById(surface.pinInputId) as HTMLInputElement;
    expect(pinInput).toBeInstanceOf(HTMLInputElement);
    expect(document.activeElement).toBe(pinInput);

    // Simulate OS window losing focus and regaining focus on re-show.
    act(() => {
      pinInput.blur();
    });
    expect(document.activeElement).not.toBe(pinInput);

    act(() => {
      window.dispatchEvent(new Event('focus'));
    });
    expect(document.activeElement).toBe(pinInput);

    // Merged request increments focusTrigger while unlockRef remains unchanged.
    act(() => {
      pinInput.blur();
    });
    rerender(
      <UnlockCard
        surface={surface}
        bridge={bridge}
        hasVault
        unlockRef="req-1"
        focusTrigger={1}
        pin={{ enabled: true, locked: false, remainingAttempts: 5 }}
        biometric={{ available: false, enabled: false, kind: null }}
        busy={false}
        error={null}
        onSubmitPassword={async () => {}}
        onSubmitPin={async () => {}}
        onBiometricUnlocked={async () => {}}
      />,
    );
    expect(document.activeElement).toBe(pinInput);

    // Switching to Master Password focuses the password input.
    act(() => {
      getByRole('button', { name: surface.pinSwitchLabel(true, false) }).click();
    });
    const passwordInput = document.getElementById(surface.passwordInputId) as HTMLInputElement;
    expect(passwordInput).toBeInstanceOf(HTMLInputElement);
    expect(document.activeElement).toBe(passwordInput);
  });
});
