import { Routes, Route, Navigate } from "react-router-dom";
import { Layout } from "./components/Layout";
import { Repositories }   from "./pages/Repositories";
import { Issues }         from "./pages/Issues";
import { Progress }       from "./pages/Progress";
import { Campaigns }      from "./pages/Campaigns";
import { CampaignDetail } from "./pages/CampaignDetail";
import { Settings }       from "./pages/Settings";

export default function App() {
  return (
    <Layout>
      <Routes>
        <Route path="/"                element={<Navigate to="/repositories" replace />} />
        <Route path="/repositories"    element={<Repositories />} />
        <Route path="/issues"          element={<Issues />} />
        <Route path="/progress"        element={<Progress />} />
        <Route path="/campaigns/:id"   element={<CampaignDetail />} />
        {/* Legacy routes kept so old links don't 404 */}
        <Route path="/campaigns"       element={<Campaigns />} />
        <Route path="/vulnerabilities" element={<Navigate to="/issues" replace />} />
        <Route path="/scan"            element={<Navigate to="/repositories" replace />} />
        <Route path="/settings"        element={<Settings />} />
        <Route path="*"                element={<Navigate to="/repositories" replace />} />
      </Routes>
    </Layout>
  );
}
