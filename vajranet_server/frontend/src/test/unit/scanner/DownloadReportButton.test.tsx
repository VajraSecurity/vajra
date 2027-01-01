import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, cleanup, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ReactElement } from 'react';
import type { DocumentProps } from '@react-pdf/renderer';
import { DownloadReportButton } from '@/features/VulnerabilityScanner/scannerUI';

const toBlobMock = vi.fn();
const pdfMock = vi.fn<(doc: unknown) => { toBlob: typeof toBlobMock }>(() => ({ toBlob: toBlobMock }));

vi.mock('@react-pdf/renderer', () => ({
  pdf: (doc: unknown) => pdfMock(doc),
}));

const dummyDoc = { type: 'Document', props: {} } as unknown as ReactElement<DocumentProps>;

describe('DownloadReportButton', () => {
  beforeEach(() => {
    toBlobMock.mockReset();
    pdfMock.mockClear();
    toBlobMock.mockResolvedValue(new Blob(['pdf-bytes'], { type: 'application/pdf' }));
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('does not load the PDF template or renderer until clicked', async () => {
    const loadDocument = vi.fn().mockResolvedValue(dummyDoc);
    render(<DownloadReportButton loadDocument={loadDocument} fileName="report.pdf" />);

    expect(loadDocument).not.toHaveBeenCalled();
    expect(pdfMock).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'Download Report' })).toBeEnabled();
  });

  it('lazily loads the document and downloads a PDF blob on click', async () => {
    const user = userEvent.setup();
    const loadDocument = vi.fn().mockResolvedValue(dummyDoc);
    const createObjectUrl = vi.fn(() => 'blob:mock-pdf');
    const revokeObjectUrl = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', { value: createObjectUrl, configurable: true });
    Object.defineProperty(URL, 'revokeObjectURL', { value: revokeObjectUrl, configurable: true });
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    render(<DownloadReportButton loadDocument={loadDocument} fileName="scan_report.pdf" />);
    await user.click(screen.getByRole('button', { name: 'Download Report' }));

    await waitFor(() => {
      expect(clickSpy).toHaveBeenCalledTimes(1);
    });
    expect(loadDocument).toHaveBeenCalledTimes(1);
    expect(pdfMock).toHaveBeenCalledWith(dummyDoc);
    expect(createObjectUrl).toHaveBeenCalledTimes(1);
    expect(revokeObjectUrl).toHaveBeenCalledWith('blob:mock-pdf');
    expect(screen.getByRole('button', { name: 'Download Report' })).toBeEnabled();
  });

  it('shows loadingLabel and disables the button while generating', async () => {
    const user = userEvent.setup();
    let resolveDoc!: (doc: ReactElement<DocumentProps>) => void;
    const loadDocument = vi.fn(
      () => new Promise<ReactElement<DocumentProps>>((resolve) => { resolveDoc = resolve; }),
    );
    Object.defineProperty(URL, 'createObjectURL', { value: vi.fn(() => 'blob:mock-pdf'), configurable: true });
    Object.defineProperty(URL, 'revokeObjectURL', { value: vi.fn(), configurable: true });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    render(<DownloadReportButton loadDocument={loadDocument} fileName="report.pdf" loadingLabel="Generating…" />);
    const button = screen.getByRole('button', { name: 'Download Report' });
    await user.click(button);

    expect(screen.getByRole('button', { name: 'Generating…' })).toBeDisabled();

    resolveDoc(dummyDoc);
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Download Report' })).toBeEnabled();
    });
  });

  it('logs an error and re-enables the button if PDF generation fails', async () => {
    const user = userEvent.setup();
    const error = new Error('boom');
    const loadDocument = vi.fn().mockRejectedValue(error);
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    render(<DownloadReportButton loadDocument={loadDocument} fileName="report.pdf" />);
    await user.click(screen.getByRole('button', { name: 'Download Report' }));

    await waitFor(() => {
      expect(errorSpy).toHaveBeenCalledWith('Failed to generate PDF report:', error);
    });
    expect(screen.getByRole('button', { name: 'Download Report' })).toBeEnabled();
  });

  it('still supports the eager document prop for backward compatibility', async () => {
    const user = userEvent.setup();
    Object.defineProperty(URL, 'createObjectURL', { value: vi.fn(() => 'blob:mock-pdf'), configurable: true });
    Object.defineProperty(URL, 'revokeObjectURL', { value: vi.fn(), configurable: true });
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    render(<DownloadReportButton document={dummyDoc} fileName="compat.pdf" />);
    await user.click(screen.getByRole('button', { name: 'Download Report' }));

    await waitFor(() => {
      expect(clickSpy).toHaveBeenCalledTimes(1);
    });
    expect(pdfMock).toHaveBeenCalledWith(dummyDoc);
  });
});
