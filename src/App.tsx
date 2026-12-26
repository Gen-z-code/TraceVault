import { listen } from "@tauri-apps/api/event";
import { lazy, Suspense, useCallback, useEffect, useState } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { Loading } from "./components/ui";
import { AppShell } from "./layouts/AppShell";
import { api, errorMessage, inTauri } from "./services/api";
import { useApp } from "./stores/app";
import type { JobProgress } from "./types";
import { Splash } from "./pages/Splash";
import { Welcome } from "./pages/Welcome";
import { LockScreen } from "./pages/LockScreen";
import { Onboarding } from "./pages/Onboarding";

const Dashboard = lazy(() => import("./pages/Dashboard"));
const Cases = lazy(() => import("./pages/Cases"));
const CaseDetail = lazy(() => import("./pages/CaseDetail"));
const SearchPage = lazy(() => import("./pages/Search"));
const EvidencePage = lazy(() => import("./pages/Evidence"));
const Custody = lazy(() => import("./pages/Custody"));
const HashPage = lazy(() => import("./pages/Hash"));
const MetadataPage = lazy(() => import("./pages/Metadata"));
const Osint = lazy(() => import("./pages/Osint"));
const TimelinePage = lazy(() => import("./pages/Timeline"));
const GraphPage = lazy(() => import("./pages/Graph"));
const IocPage = lazy(() => import("./pages/Ioc"));
const Logs = lazy(() => import("./pages/Logs"));
const NetworkPage = lazy(() => import("./pages/Network"));
const EmailPage = lazy(() => import("./pages/Email"));
const Documents = lazy(() => import("./pages/Documents"));
const Android = lazy(() => import("./pages/Android"));
const Notes = lazy(() => import("./pages/Notes"));
const Reports = lazy(() => import("./pages/Reports"));
const Backup = lazy(() => import("./pages/Backup"));
const SettingsPage = lazy(() => import("./pages/Settings"));
const DiagnosticsPage = lazy(() => import("./pages/Diagnostics"));

export default function App() {
  const status = useApp((s) => s.status);
  const setStatus = useApp((s) => s.setStatus);
  const updateJob = useApp((s) => s.updateJob);
  const [bootError, setBootError] = useState<string | null>(null);
  const [splashDone, setSplashDone] = useState(false);
  const [themeOverride, setThemeOverride] = useState<string | null>(localStorage.getItem("tv.theme"));

  const refresh = useCallback(async () => {
    try {
      setStatus(await api.workspaceStatus());
    } catch (e) {
      setBootError(errorMessage(e));
    }
  }, [setStatus]);

  useEffect(() => {
    void refresh();
    const t = setTimeout(() => setSplashDone(true), 900);
    return () => clearTimeout(t);
  }, [refresh]);

  // Background job progress events from the backend.
  useEffect(() => {
    if (!inTauri()) return;
    const un = listen<JobProgress>("job-progress", (e) => updateJob(e.payload));
    return () => {
      void un.then((f) => f());
    };
  }, [updateJob]);

  // The backend enforces the lock; re-check status periodically so the UI follows.
  useEffect(() => {
    if (!status?.open || !status.lock_enabled) return;
    const t = setInterval(() => void refresh(), 30_000);
    return () => clearInterval(t);
  }, [status?.open, status?.lock_enabled, refresh]);

  const theme = themeOverride ?? status?.theme ?? "dark";
  useEffect(() => {
    document.documentElement.dataset.theme = theme === "light" ? "light" : "dark";
    document.documentElement.dataset.reducedMotion = String(!!status?.reduced_motion);
  }, [theme, status?.reduced_motion]);

  const toggleTheme = () => {
    const next = theme === "dark" ? "light" : "dark";
    localStorage.setItem("tv.theme", next);
    setThemeOverride(next);
  };

  if (!splashDone || (!status && !bootError)) return <Splash error={bootError} />;
  if (bootError && !status) return <Splash error={bootError} />;
  if (!status?.open) return <Welcome onDone={refresh} />;
  if (status.locked) return <LockScreen onUnlocked={refresh} />;
  if (!status.onboarding_complete) return <Onboarding onDone={refresh} />;

  return (
    <Suspense fallback={<Loading />}>
      <Routes>
        <Route element={<AppShell theme={theme} onThemeToggle={toggleTheme} />}>
          <Route path="/" element={<Navigate to="/dashboard" replace />} />
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/cases" element={<Cases />} />
          <Route path="/cases/:id" element={<CaseDetail />} />
          <Route path="/search" element={<SearchPage />} />
          <Route path="/evidence" element={<EvidencePage />} />
          <Route path="/custody" element={<Custody />} />
          <Route path="/hash" element={<HashPage />} />
          <Route path="/metadata" element={<MetadataPage />} />
          <Route path="/osint" element={<Osint />} />
          <Route path="/timeline" element={<TimelinePage />} />
          <Route path="/graph" element={<GraphPage />} />
          <Route path="/ioc" element={<IocPage />} />
          <Route path="/logs" element={<Logs />} />
          <Route path="/network" element={<NetworkPage />} />
          <Route path="/email" element={<EmailPage />} />
          <Route path="/documents" element={<Documents />} />
          <Route path="/android" element={<Android />} />
          <Route path="/notes" element={<Notes />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/backup" element={<Backup />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="/diagnostics" element={<DiagnosticsPage />} />
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Route>
      </Routes>
    </Suspense>
  );
}
