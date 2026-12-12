import { useMemo } from "react";
import { Link } from "react-router-dom";
import ReactFlow, {
  Background,
  Controls,
  MiniMap,
  type Edge,
  type Node,
} from "reactflow";
import "reactflow/dist/style.css";
import { GitBranch, Radio, Share2 } from "lucide-react";
import { useAnalysis } from "../context/AnalysisContext";
import {
  Badge,
  EmptyState,
  num,
  PageHeader,
  Panel,
  Spinner,
  StatCard,
} from "../components/ui";

export default function NetworkGraph() {
  const { report, loading } = useAnalysis();

  const { nodes, edges } = useMemo(() => {
    const graph = report?.graph;
    if (!graph || graph.nodes.length === 0) return { nodes: [] as Node[], edges: [] as Edge[] };
    const centerX = 560;
    const centerY = 380;
    const radius = Math.min(360, 160 + graph.nodes.length * 3.2);
    const flowNodes: Node[] = graph.nodes.map((node, index) => {
      const angle = (index / graph.nodes.length) * Math.PI * 2;
      const size = 20 + Math.min(24, Math.sqrt(node.degree) * 4);
      return {
        id: node.id,
        position: {
          x: centerX + radius * Math.cos(angle),
          y: centerY + radius * Math.sin(angle),
        },
        data: { label: node.label, suspicious: node.suspicious },
        style: {
          width: size,
          height: size,
          borderRadius: "9999px",
          background: node.suspicious ? "#f43f5e" : "#0e7490",
          border: `2px solid ${node.suspicious ? "#fda4af" : "#67e8f9"}`,
          color: "#e6f1ff",
          fontSize: 8,
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          boxShadow: node.suspicious ? "0 0 14px rgba(244,63,94,0.55)" : "0 0 8px rgba(34,211,238,0.3)",
        },
      };
    });
    const flowEdges: Edge[] = graph.edges.map((edge, index) => ({
      id: `e-${index}-${edge.source}-${edge.target}`,
      source: edge.source,
      target: edge.target,
      animated: edge.suspicious,
      style: {
        stroke: edge.suspicious ? "#fb7185" : "#2b4a63",
        strokeWidth: Math.min(3, Math.max(0.8, Math.sqrt(edge.connections) / 2)),
        opacity: 0.75,
      },
    }));
    return { nodes: flowNodes, edges: flowEdges };
  }, [report]);

  if (loading && !report) return <Spinner />;
  if (!report)
    return (
      <EmptyState
        title="No analysis selected"
        message="Run an analysis to build the network communication graph."
        action={
          <Link className="btn-primary" to="/detection">
            Run analysis
          </Link>
        }
      />
    );

  const summary = report.graph.summary;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Network Communication Graph"
        subtitle="Nodes are IP addresses; edges are communication relationships weighted by connection count. Red nodes are linked to suspicious traffic."
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Devices / IPs" value={num(summary.nodes)} icon={<Share2 className="h-5 w-5" />} />
        <StatCard label="Communication edges" value={num(summary.edges)} icon={<GitBranch className="h-5 w-5" />} />
        <StatCard
          label="Suspicious nodes"
          value={num(summary.suspicious_nodes)}
          tone="danger"
          icon={<Radio className="h-5 w-5" />}
        />
        <StatCard
          label="Graph density"
          value={summary.density.toFixed(4)}
          hint={`average weighted degree ${summary.average_degree}`}
        />
      </div>

      <div className="grid gap-4 xl:grid-cols-[1fr_340px]">
        <Panel title="Communication topology" subtitle="Drag nodes to explore · scroll to zoom">
          <div className="h-[560px] overflow-hidden rounded-xl border border-line/60 bg-[#08101b]">
            {nodes.length ? (
              <ReactFlow nodes={nodes} edges={edges} fitView minZoom={0.2} maxZoom={2.2} nodesDraggable>
                <Background color="#1e3047" gap={22} />
                <MiniMap
                  pannable
                  zoomable
                  style={{ background: "#0c1523", border: "1px solid #1e3047" }}
                  maskColor="rgba(6,11,19,0.7)"
                  nodeColor={(node) => (node.data?.suspicious ? "#f43f5e" : "#0e7490")}
                />
                <Controls />
              </ReactFlow>
            ) : (
              <p className="grid h-full place-items-center text-sm text-muted">
                No IP communication data in this dataset.
              </p>
            )}
          </div>
        </Panel>

        <div className="space-y-4">
          <Panel title="Most connected devices" subtitle="Weighted degree">
            <div className="space-y-2">
              {summary.top_connected.map((item) => (
                <div
                  key={item.ip}
                  className="flex items-center justify-between rounded-lg border border-line/60 bg-panel2/40 px-3 py-2"
                >
                  <div className="flex items-center gap-2">
                    <span className={`h-2 w-2 rounded-full ${item.suspicious ? "bg-rose-400" : "bg-cyan-400"}`} />
                    <span className="font-mono text-xs">{item.ip}</span>
                  </div>
                  <Badge tone={item.suspicious ? "red" : "slate"}>{item.suspicious ? "suspicious" : "normal"}</Badge>
                  <span className="text-xs text-muted">{item.degree}</span>
                </div>
              ))}
            </div>
          </Panel>

          <Panel title="How to read the graph" subtitle="Behavioural investigation">
            <ul className="space-y-2 text-xs text-muted">
              <li>• A large node has many or heavy connections.</li>
              <li>• A red node touched at least one suspicious flow.</li>
              <li>• Repeated src→dst pairs point to persistent channels.</li>
              <li>• An animated edge marks suspicious communication.</li>
              <li>• Graph signals support an alert; they do not prove an attack.</li>
            </ul>
          </Panel>
        </div>
      </div>
    </div>
  );
}
