import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { DashboardPage } from "./pages/DashboardPage";
import { EthicsPage } from "./pages/EthicsPage";
import { FindingDetailPage } from "./pages/FindingDetailPage";
import { ReportExportPage } from "./pages/ReportExportPage";
import { ScanProgressPage } from "./pages/ScanProgressPage";
import { UploadPage } from "./pages/UploadPage";

export function App() {
  return (
    <BrowserRouter>
      <Layout>
        <Routes>
          <Route path="/" element={<UploadPage />} />
          <Route path="/scans/:scanId/progress" element={<ScanProgressPage />} />
          <Route path="/scans/:scanId/findings" element={<DashboardPage />} />
          <Route path="/scans/:scanId/findings/:findingId" element={<FindingDetailPage />} />
          <Route path="/scans/:scanId/reports" element={<ReportExportPage />} />
          <Route path="/ethics" element={<EthicsPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Layout>
    </BrowserRouter>
  );
}

export default App;
