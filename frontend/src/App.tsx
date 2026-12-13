import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "./components/layout/AppShell";
import { AnalysisProvider } from "./context/AnalysisContext";
import { AnalysisResultsPage } from "./pages/AnalysisResultsPage";
import { FindingsPage } from "./pages/FindingsPage";
import { NewAnalysisPage } from "./pages/NewAnalysisPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ReportPage } from "./pages/ReportPage";
import { TrafficPage } from "./pages/TrafficPage";

export function App() {
  return (
    <AnalysisProvider>
      <BrowserRouter>
        <Routes>
        <Route
          path="/"
          element={
            <AppShell>
              <OverviewPage />
            </AppShell>
          }
        />
        <Route
          path="/analyses/new"
          element={
            <AppShell>
              <NewAnalysisPage />
            </AppShell>
          }
        />
        <Route
          path="/analyses/:analysisId"
          element={
            <AppShell>
              <AnalysisResultsPage />
            </AppShell>
          }
        />
        <Route
          path="/analyses/:analysisId/findings"
          element={
            <AppShell>
              <FindingsPage />
            </AppShell>
          }
        />
        <Route
          path="/analyses/:analysisId/traffic"
          element={
            <AppShell>
              <TrafficPage />
            </AppShell>
          }
        />
        <Route
          path="/analyses/:analysisId/report"
          element={
            <AppShell>
              <ReportPage />
            </AppShell>
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
    </AnalysisProvider>
  );
}

export default App;
