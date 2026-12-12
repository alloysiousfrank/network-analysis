import { Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import Overview from "./pages/Overview";
import Datasets from "./pages/Datasets";
import Detection from "./pages/Detection";
import Anomalies from "./pages/Anomalies";
import Alerts from "./pages/Alerts";
import Explainability from "./pages/Explainability";
import NetworkGraph from "./pages/NetworkGraph";
import History from "./pages/History";
import Performance from "./pages/Performance";
import LiveMonitoring from "./pages/LiveMonitoring";
import Reports from "./pages/Reports";
import About from "./pages/About";
import NotFound from "./pages/NotFound";

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Overview />} />
        <Route path="datasets" element={<Datasets />} />
        <Route path="detection" element={<Detection />} />
        <Route path="live" element={<LiveMonitoring />} />
        <Route path="anomalies" element={<Anomalies />} />
        <Route path="alerts" element={<Alerts />} />
        <Route path="explain" element={<Explainability />} />
        <Route path="graph" element={<NetworkGraph />} />
        <Route path="reports" element={<Reports />} />
        <Route path="about" element={<About />} />
        <Route path="history" element={<History />} />
        <Route path="performance" element={<Performance />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}
