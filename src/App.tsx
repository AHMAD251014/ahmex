import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { AuthProvider } from './context/AuthContext.tsx';
import { ToastProvider } from './context/ToastContext.tsx';
import LandingPage from './pages/LandingPage.tsx';
import { LoginPage, RegisterPage, ResetPasswordPage, VerifyEmailPage } from './pages/AuthPages.tsx';
import DashboardPage from './pages/DashboardPage.tsx';
import ThreatMapPage from './pages/ThreatMapPage.tsx';
import RegionalMonitorPage from './pages/RegionalMonitorPage.tsx';
import ThreatsPage from './pages/ThreatsPage.tsx';
import ThreatDetailPage from './pages/ThreatDetailPage.tsx';
import FootprintPage from './pages/FootprintPage.tsx';
import AcademyDashboardPage from './pages/AcademyDashboardPage.tsx';
import AcademyLearnPage from './pages/AcademyLearnPage.tsx';
import PhishingLabPage from './pages/PhishingLabPage.tsx';
import AcademyQuizPage from './pages/AcademyQuizPage.tsx';
import ReportsPage from './pages/ReportsPage.tsx';
import ProfilePage from './pages/ProfilePage.tsx';
import SettingsPage from './pages/SettingsPage.tsx';
import NotFoundPage from './pages/NotFoundPage.tsx';

export default function App() {
  return (
    <ToastProvider>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/" element={<LandingPage />} />
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
            <Route path="/verify-email" element={<VerifyEmailPage />} />
            <Route path="/reset-password" element={<ResetPasswordPage />} />
            <Route path="/dashboard" element={<DashboardPage />} />
            <Route path="/threatmap" element={<ThreatMapPage />} />
            <Route path="/regional" element={<RegionalMonitorPage />} />
            <Route path="/threats" element={<ThreatsPage />} />
            <Route path="/threats/:id" element={<ThreatDetailPage />} />
            <Route path="/footprint" element={<FootprintPage />} />
            <Route path="/academy" element={<AcademyDashboardPage />} />
            <Route path="/academy/learn" element={<AcademyLearnPage />} />
            <Route path="/academy/phishing-lab" element={<PhishingLabPage />} />
            <Route path="/academy/quiz" element={<AcademyQuizPage />} />
            <Route path="/reports" element={<ReportsPage />} />
            <Route path="/profile" element={<ProfilePage />} />
            <Route path="/settings" element={<SettingsPage />} />
            <Route path="*" element={<NotFoundPage />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </ToastProvider>
  );
}
