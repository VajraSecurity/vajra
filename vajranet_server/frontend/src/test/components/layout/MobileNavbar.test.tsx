import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, cleanup } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import MobileNavbar from '@/components/layout/MobileNavbar';

const showToastMock = vi.fn();

vi.mock('@/context/useToast', () => ({
  useToast: () => ({ showToast: showToastMock }),
}));

vi.mock('@/context/useConfirm', () => ({
  useConfirm: () => vi.fn().mockResolvedValue(false),
}));

vi.mock('@/context/useAlertsPolling', () => ({
  useAlertsPolling: () => ({ sidebarNewCount: 0 }),
}));

vi.mock('@/services/auth', () => ({
  getStoredUser: () => ({ role: 'Viewer' }),
  clearAuthData: vi.fn(),
  markManualLogout: vi.fn(),
}));

const originalUserAgent = window.navigator.userAgent;

function setUserAgent(value: string) {
  Object.defineProperty(window.navigator, 'userAgent', {
    value,
    configurable: true,
  });
}

async function clickDownloadAgent() {
  const user = userEvent.setup();
  render(
    <MemoryRouter>
      <MobileNavbar />
    </MemoryRouter>,
  );
  await user.click(screen.getByRole('button', { name: 'More' }));
  await user.click(screen.getByRole('button', { name: 'Download Agent' }));
}

describe('MobileNavbar handleDownloadAgent', () => {
  beforeEach(() => {
    showToastMock.mockReset();
    vi.stubEnv('VITE_WINDOWS_AGENT_INSTALLER_URL', '');
    vi.stubEnv('VITE_LINUX_AGENT_INSTALLER_URL', '');
  });

  afterEach(() => {
    cleanup();
    setUserAgent(originalUserAgent);
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it('shows a Windows configuration error when on Windows and URL is missing', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    setUserAgent('Mozilla/5.0 (Windows NT 10.0; Win64; x64)');

    await clickDownloadAgent();

    expect(errorSpy).toHaveBeenCalledWith('VITE_WINDOWS_AGENT_INSTALLER_URL not configured');
    expect(showToastMock).toHaveBeenCalledWith(
      'Windows agent download is not available right now. Please contact your administrator.',
      'error',
    );
  });

  it('shows a Linux configuration error when on Linux desktop and URL is missing', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    setUserAgent('Mozilla/5.0 (X11; Linux x86_64)');

    await clickDownloadAgent();

    expect(errorSpy).toHaveBeenCalledWith('VITE_LINUX_AGENT_INSTALLER_URL not configured');
    expect(showToastMock).toHaveBeenCalledWith(
      'Linux agent download is not available right now. Please contact your administrator.',
      'error',
    );
  });

  it('shows an unsupported device error on Android', async () => {
    setUserAgent('Mozilla/5.0 (Linux; Android 14; Pixel 8)');

    await clickDownloadAgent();

    expect(showToastMock).toHaveBeenCalledWith(
      'Agent download is not available for this device. Please use a Windows or Linux desktop.',
      'error',
    );
  });

  it('shows an unsupported device error on macOS', async () => {
    setUserAgent('Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)');

    await clickDownloadAgent();

    expect(showToastMock).toHaveBeenCalledWith(
      'Agent download is not available for this device. Please use a Windows or Linux desktop.',
      'error',
    );
  });

  it('triggers a download link when the Windows installer URL is configured', async () => {
    setUserAgent('Mozilla/5.0 (Windows NT 10.0; Win64; x64)');
    vi.stubEnv('VITE_WINDOWS_AGENT_INSTALLER_URL', '/downloads/windows_agent.zip');
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    await clickDownloadAgent();

    expect(showToastMock).not.toHaveBeenCalled();
    expect(clickSpy).toHaveBeenCalledTimes(1);
  });
});
