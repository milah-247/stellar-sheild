import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { Finding, ScanReport } from '@stellar-shield/shared';
import { FindingCard } from '../components/FindingCard';
import { ReportView } from '../components/ReportView';
import { Reports } from '../pages/Reports';
import { TransactionScanner } from '../pages/TransactionScanner';
import { WalletScanner } from '../pages/WalletScanner';
import { mockFetch, renderWithProviders } from './render';

const finding: Finding = {
  ruleId: 'TX_ACCOUNT_MERGE',
  title: 'Deletes an account and sends its entire XLM balance away',
  severity: 'high',
  confidence: 'high',
  kind: 'potential',
  category: 'fund_movement',
  description: 'Operation #0 merges A into B.',
  evidence: [{ label: 'Operation #0', value: 'Merge account A into B', source: 'Transaction XDR' }],
  recommendation: 'Use a `__constructor` instead.',
};

const baseReport: ScanReport = {
  id: null,
  scanType: 'wallet',
  subject: 'GABC',
  network: 'testnet',
  createdAt: new Date().toISOString(),
  scannerVersion: 's',
  risk: {
    status: 'scored',
    score: 75,
    classification: 'moderate_observed_risk',
    scoringVersion: 'scoring-v1',
    contributions: [],
    explanation: 'One finding.',
    caps: [],
  },
  findings: [finding],
  recommendations: [],
  dataSources: [{ name: 'Horizon (account)', ok: false, fetchedAt: '', note: 'timed out' }],
  limitations: ['Only recent history.'],
  details: { exists: false } as never,
};

describe('FindingCard', () => {
  it('shows severity and kind, and reveals evidence when expanded', async () => {
    renderWithProviders(<FindingCard finding={finding} />);
    expect(screen.getByText('High')).toBeInTheDocument();
    expect(screen.getByText('Potential')).toBeInTheDocument();
    expect(screen.queryByText('Merge account A into B')).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { expanded: false }));
    expect(screen.getByText('Merge account A into B')).toBeInTheDocument();
    // Backtick spans render as code, without literal backticks
    expect(screen.getByText('__constructor').tagName).toBe('CODE');
  });
});

describe('ReportView', () => {
  it('renders a score with the "not a guarantee" caveat', () => {
    renderWithProviders(<ReportView report={baseReport} />);
    expect(screen.getByRole('img', { name: /Score 75 out of 100/ })).toBeInTheDocument();
    expect(screen.getAllByText(/not a safety guarantee/i).length).toBeGreaterThan(0);
  });

  it('renders inconclusive results without any number', () => {
    renderWithProviders(
      <ReportView
        report={{
          ...baseReport,
          findings: [],
          risk: {
            status: 'inconclusive',
            scoringVersion: 'scoring-v1',
            reason: 'Horizon timed out.',
          },
        }}
      />,
    );
    expect(screen.getByLabelText('Inconclusive result')).toBeInTheDocument();
    expect(screen.getByText('Horizon timed out.')).toBeInTheDocument();
    expect(screen.queryByRole('img', { name: /Score/ })).not.toBeInTheDocument();
  });

  it('shows failed data sources', () => {
    renderWithProviders(<ReportView report={baseReport} />);
    const sources = screen.getByText('Data sources').closest('section')!;
    expect(within(sources).getByLabelText('failed')).toBeInTheDocument();
    expect(within(sources).getByText('timed out')).toBeInTheDocument();
  });

  it('says "no indicators" is not "safe" when there are no findings', () => {
    renderWithProviders(<ReportView report={{ ...baseReport, findings: [] }} />);
    expect(screen.getByText(/does not mean the wallet is safe/)).toBeInTheDocument();
  });
});

describe('TransactionScanner', () => {
  it('validates hash input client-side', async () => {
    const fetch = mockFetch(() => ({ body: {} }));
    renderWithProviders(<TransactionScanner />);
    await userEvent.click(screen.getByRole('tab', { name: /transaction hash/ }));
    await userEvent.type(screen.getByLabelText('Transaction hash'), 'abc');
    await userEvent.click(screen.getByRole('button', { name: 'Scan transaction' }));
    expect(screen.getByText(/64 hexadecimal characters/)).toBeInTheDocument();
    expect(fetch.mock.calls.filter(([u]) => String(u).includes('/transactions'))).toHaveLength(0);
  });

  it('shows the API error and that no result was produced', async () => {
    mockFetch((url) =>
      url.includes('/transactions/scan')
        ? {
            status: 422,
            body: { error: { code: 'MALFORMED_XDR', message: 'The input is not valid base64.' } },
          }
        : { body: {} },
    );
    renderWithProviders(<TransactionScanner />);
    await userEvent.type(screen.getByLabelText(/Transaction envelope XDR/), 'garbage');
    await userEvent.click(screen.getByRole('button', { name: 'Scan transaction' }));
    expect(await screen.findByText('The input is not valid base64.')).toBeInTheDocument();
    expect(screen.getByText('No analysis result was produced.')).toBeInTheDocument();
  });
});

describe('WalletScanner', () => {
  it('warns when a secret key is entered and never sends it', async () => {
    const fetch = mockFetch(() => ({ body: {} }));
    renderWithProviders(<WalletScanner />);
    await userEvent.type(screen.getByLabelText('Public account address'), 'SB' + 'A'.repeat(54));
    await userEvent.click(screen.getByRole('button', { name: 'Scan wallet' }));
    expect(screen.getByText(/SECRET key/)).toBeInTheDocument();
    expect(fetch.mock.calls.filter(([u]) => String(u).includes('/wallets'))).toHaveLength(0);
  });
});

describe('Reports page', () => {
  it('shows an empty state instead of fake data', async () => {
    mockFetch(() => ({ body: { items: [], page: 1, pageSize: 20, total: 0 } }));
    renderWithProviders(<Reports />);
    expect(await screen.findByText('No reports yet')).toBeInTheDocument();
  });
});
