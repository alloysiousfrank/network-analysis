export interface Dataset {
  id: number;
  name: string;
  source: string;
  description: string;
  rows: number;
  columns: number;
  is_demo: boolean;
  created_at: string;
}

export interface ConfusionMatrix {
  labels: number[];
  matrix: number[][];
}

export interface BinaryMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  roc_auc: number;
  pr_auc: number;
  false_positive_rate: number;
  confusion_matrix: ConfusionMatrix;
  support: { normal: number; attack: number };
}

export interface ModelMetrics extends BinaryMetrics {
  key: string;
  name: string;
  train_seconds: number;
}

export interface Alert {
  id: number;
  analysis_id: number;
  priority: "critical" | "high" | "medium" | "low" | string;
  status: string;
  reason: string;
  src_ip: string;
  dst_ip: string;
  attack_cat: string;
  score: number;
  anomaly_score: number;
  record_index: number;
  note: string;
  mitre_technique?: string;
  mitre_tactic?: string;
  feedback?: string;
  narrative?: string;
  evidence?: { feature: string; label: string; value: number; baseline_mean: number; z_score: number; direction: string }[] | null;
  created_at: string;
}

export interface Incident {
  src_ip: string;
  alerts: number;
  open_alerts: number;
  categories: { name: string; count: number }[];
  priorities: Record<string, number>;
  max_score: number;
  risk_score: number;
  severity: string;
  first_seen: string;
  last_seen: string;
  analyses: number[];
  mitre: { technique: string; tactic: string }[];
  feedback: Record<string, number>;
}

export interface FeedbackSummary {
  confirmed: number;
  false_positive: number;
  unknown: number;
  reviewed: number;
  precision_on_reviewed: number | null;
  false_positives_by_category: { attack_cat: string; false_positives: number }[];
}

export interface DriftReport {
  status: string;
  window: number;
  features: { feature: string; label: string; psi: number; status: string }[];
  overall_psi?: number;
  verdict: string;
  level?: string;
}

export interface ShapContribution {
  feature: string;
  value: number;
  contribution: number;
  direction: string;
}

export interface ShapRecord {
  record_index: number;
  predicted_probability: number;
  expected_value: number;
  contributions: ShapContribution[];
}

export interface GraphNode {
  id: string;
  label: string;
  degree: number;
  suspicious: boolean;
  type: string;
}

export interface GraphEdge {
  source: string;
  target: string;
  connections: number;
  suspicious: boolean;
  weight: number;
}

export interface GraphReport {
  nodes: GraphNode[];
  edges: GraphEdge[];
  summary: {
    nodes: number;
    edges: number;
    suspicious_nodes: number;
    top_connected: { ip: string; degree: number; suspicious: boolean }[];
    density: number;
    average_degree: number;
  };
}

export interface Report {
  dataset: {
    rows: number;
    features: number;
    numeric_features: string[];
    categorical_features: string[];
    train_rows: number;
    test_rows: number;
    test_size: number;
    missing_values: Record<string, number>;
    duplicates_removed: number;
  };
  active_model: string;
  active_model_label: string;
  comparison: ModelMetrics[];
  category_model: {
    labels: string[];
    confusion_matrix: number[][];
    accuracy: number | null;
    macro_f1: number | null;
  };
  anomaly: { threshold: number; flagged: number; metrics: BinaryMetrics };
  hybrid: { threshold: number; flagged: number; metrics: BinaryMetrics; agreement: number };
  unseen_attack: {
    held_out_category?: string;
    records?: number;
    anomaly_detection_rate?: number;
    supervised_detection_rate?: number;
  };
  eda: {
    rows: number;
    label_distribution: Record<string, number>;
    attack_cat_distribution: Record<string, number>;
    protocol_distribution: Record<string, number>;
    numeric_summary: Record<string, Record<string, number>>;
    correlation: { features: string[]; matrix: number[][] };
    outliers: Record<string, number>;
    missing_values: Record<string, number>;
  };
  explanation: {
    method: string;
    global_importance: { feature: string; importance: number }[];
    model_feature_importance?: { feature: string; importance: number }[];
    records: ShapRecord[];
  };
  graph: GraphReport;
  alerts: {
    priority: string;
    reason: string;
    src_ip: string;
    dst_ip: string;
    attack_cat: string;
    score: number;
    anomaly_score: number;
    record_index: number;
  }[];
  timings: {
    total_seconds: number;
    model_train_seconds: number;
    shap_seconds: number;
    throughput_rows_per_second: number;
  };
  score_distribution: { bin: string; normal: number; attack: number }[];
  reproducibility: { random_state: number; split: string; test_size: number };
  type?: string;
  train_dataset?: { id: number; name: string };
  test_dataset?: { id: number; name: string };
  supervised?: BinaryMetrics & { train_seconds: number; model: string };
  unseen_detection?: { supervised_recall: number; anomaly_recall: number };
  error?: string;
}

export interface Analysis {
  id: number;
  dataset_id: number;
  model_name: string;
  status: string;
  duration_seconds: number;
  created_at: string;
  report: Report;
}

export interface AnalysisSummary {
  id: number;
  dataset_id: number;
  model_name: string;
  status: string;
  duration_seconds: number;
  created_at: string;
  dataset_name: string | null;
  rows: number | null;
  flagged: number | null;
}

export interface LiveEvent {
  id: number;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  protocol: string;
  service: string;
  src_bytes: number;
  dst_bytes: number;
  duration: number;
  score: number;
  anomaly_score: number;
  attack_cat: string;
  priority: string;
  suspicious: boolean;
  reason: string;
  mitre_technique?: string;
  mitre_tactic?: string;
  narrative?: string;
  source: string;
}

export interface LiveStatus {
  running: boolean;
  mode: "simulate" | "zeek" | null;
  path: string | null;
  analysis_id: number | null;
  threshold: number;
  started_at: string | null;
  processed: number;
  suspicious: number;
  stored_events?: number;
  stored_suspicious?: number;
  last_event: LiveEvent | null;
  error: string | null;
}

export interface Overview {
  datasets: number;
  analyses: number;
  alerts: { total: number; open: number; critical_open: number; by_priority: Record<string, number> };
  latest_analysis: {
    id: number;
    dataset: string | null;
    model: string | null;
    created_at: string;
    hybrid: Report["hybrid"];
    anomaly: Report["anomaly"];
    label_distribution: Record<string, number>;
    attack_cat_distribution: Record<string, number>;
    timings: Report["timings"];
  } | null;
  recent_alerts: Alert[];
  timeline: { id: number; label: string; flagged: number; recall: number; precision: number }[];
  model_comparison: ModelMetrics[];
}
