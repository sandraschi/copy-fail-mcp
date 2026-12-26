import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { ErrorBoundary } from "@/common/error-boundary";
import { AppLayout } from "@/components/layout/app-layout";
import { About } from "@/pages/about";
import { TestRunner } from "@/pages/dashboard";
import { Help } from "@/pages/help";
import { History } from "@/pages/history";
import { Targets } from "@/pages/targets";

export default function App() {
  return (
    <ErrorBoundary>
      <BrowserRouter>
        <AppLayout>
          <Routes>
            <Route path="/" element={<Targets />} />
            <Route path="/test-runner" element={<TestRunner />} />
            <Route path="/history" element={<History />} />
            <Route path="/help" element={<Help />} />
            <Route path="/about" element={<About />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </AppLayout>
      </BrowserRouter>
    </ErrorBoundary>
  );
}
