import { lazy, Suspense } from 'react';
import { Route, Routes } from 'react-router';
import { EmptyState, Spinner } from './components/ui';
import { AppLayout } from './layouts/AppLayout';

const ContractAnalyzer = lazy(() =>
  import('./pages/ContractAnalyzer').then((m) => ({ default: m.ContractAnalyzer })),
);
const Dashboard = lazy(() => import('./pages/Dashboard').then((m) => ({ default: m.Dashboard })));
const ReportDetail = lazy(() =>
  import('./pages/ReportDetail').then((m) => ({ default: m.ReportDetail })),
);
const Reports = lazy(() => import('./pages/Reports').then((m) => ({ default: m.Reports })));
const Settings = lazy(() => import('./pages/Settings').then((m) => ({ default: m.Settings })));
const ThreatIntelligence = lazy(() =>
  import('./pages/ThreatIntelligence').then((m) => ({ default: m.ThreatIntelligence })),
);
const TokenVerification = lazy(() =>
  import('./pages/TokenVerification').then((m) => ({ default: m.TokenVerification })),
);
const TransactionScanner = lazy(() =>
  import('./pages/TransactionScanner').then((m) => ({ default: m.TransactionScanner })),
);
const WalletScanner = lazy(() =>
  import('./pages/WalletScanner').then((m) => ({ default: m.WalletScanner })),
);

export function App() {
  return (
    <Suspense fallback={<Spinner />}>
      <Routes>
        <Route element={<AppLayout />}>
          <Route index element={<Dashboard />} />
          <Route path="transactions" element={<TransactionScanner />} />
          <Route path="wallets" element={<WalletScanner />} />
          <Route path="tokens" element={<TokenVerification />} />
          <Route path="contracts" element={<ContractAnalyzer />} />
          <Route path="threats" element={<ThreatIntelligence />} />
          <Route path="reports" element={<Reports />} />
          <Route path="reports/:id" element={<ReportDetail />} />
          <Route path="settings" element={<Settings />} />
          <Route path="*" element={<EmptyState title="Page not found" />} />
        </Route>
      </Routes>
    </Suspense>
  );
}
