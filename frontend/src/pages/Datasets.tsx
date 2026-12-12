import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { CloudUpload, Database, Eye, FlaskConical, Play, RefreshCcw } from "lucide-react";
import { api, errorMessage, type PreviewResponse } from "../api";
import {
  Badge,
  EmptyState,
  ErrorBox,
  num,
  PageHeader,
  Panel,
  Spinner,
} from "../components/ui";
import { formatDate } from "../lib/format";
import type { Dataset } from "../types";

export default function Datasets() {
  const [datasets, setDatasets] = useState<Dataset[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [preview, setPreview] = useState<PreviewResponse | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const navigate = useNavigate();

  const load = () => {
    setLoading(true);
    api
      .datasets()
      .then(setDatasets)
      .catch((err) => setError(errorMessage(err)))
      .finally(() => setLoading(false));
  };

  useEffect(load, []);

  const createDemo = async (kind: "unsw" | "cicids") => {
    setBusy(kind);
    setError(null);
    try {
      await api.createDemoDataset(kind);
      load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const upload = async (file: File | undefined) => {
    if (!file) return;
    setBusy("upload");
    setError(null);
    try {
      await api.uploadDataset(file);
      load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
      if (fileRef.current) fileRef.current.value = "";
    }
  };

  const showPreview = async (dataset: Dataset) => {
    setBusy(`preview-${dataset.id}`);
    setError(null);
    try {
      setPreview(await api.previewDataset(dataset.id, 25));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Dataset Collection"
        subtitle="Upload UNSW-NB15 or CICIDS2017 CSV files, or generate a synthetic demo with the same canonical schema. Uploaded files are mapped to 19 shared features."
        actions={
          <>
            <button className="btn-ghost" onClick={load} disabled={loading}>
              <RefreshCcw className="h-4 w-4" /> Refresh
            </button>
            <button
              className="btn-ghost"
              onClick={() => createDemo("unsw")}
              disabled={busy !== null}
            >
              <FlaskConical className="h-4 w-4" /> UNSW demo
            </button>
            <button
              className="btn-ghost"
              onClick={() => createDemo("cicids")}
              disabled={busy !== null}
            >
              <FlaskConical className="h-4 w-4" /> CICIDS demo
            </button>
            <button
              className="btn-primary"
              onClick={() => fileRef.current?.click()}
              disabled={busy !== null}
            >
              <CloudUpload className="h-4 w-4" /> {busy === "upload" ? "Uploading…" : "Upload CSV"}
            </button>
            <input
              ref={fileRef}
              type="file"
              accept=".csv"
              className="hidden"
              onChange={(event) => upload(event.target.files?.[0])}
            />
          </>
        }
      />

      {error && <ErrorBox message={error} />}

      {loading ? (
        <Spinner label="Loading datasets…" />
      ) : datasets.length === 0 ? (
        <EmptyState
          title="No datasets"
          message="Upload a network traffic CSV or create a demo dataset to begin."
        />
      ) : (
        <Panel title="Available datasets" subtitle={`${datasets.length} datasets ready for analysis`}>
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="border-b border-line/70">
                  <th className="th">Dataset</th>
                  <th className="th">Source</th>
                  <th className="th">Rows</th>
                  <th className="th">Columns</th>
                  <th className="th">Created</th>
                  <th className="th text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {datasets.map((dataset) => (
                  <tr key={dataset.id} className="border-b border-line/40 last:border-0">
                    <td className="td">
                      <div className="flex items-center gap-2">
                        <span className="grid h-8 w-8 place-items-center rounded-lg border border-line bg-panel2 text-accent">
                          <Database className="h-4 w-4" />
                        </span>
                        <div>
                          <p className="font-medium">{dataset.name}</p>
                          <p className="max-w-md truncate text-xs text-muted">{dataset.description}</p>
                        </div>
                      </div>
                    </td>
                    <td className="td">
                      {dataset.is_demo ? <Badge tone="violet">Demo</Badge> : <Badge tone="cyan">Upload</Badge>}
                    </td>
                    <td className="td">{num(dataset.rows)}</td>
                    <td className="td">{dataset.columns}</td>
                    <td className="td text-xs text-muted">{formatDate(dataset.created_at)}</td>
                    <td className="td">
                      <div className="flex justify-end gap-2">
                        <button
                          className="btn-ghost px-2.5 py-1.5 text-xs"
                          onClick={() => showPreview(dataset)}
                          disabled={busy !== null}
                        >
                          <Eye className="h-3.5 w-3.5" /> Preview
                        </button>
                        <button
                          className="btn-primary px-2.5 py-1.5 text-xs"
                          onClick={() => navigate(`/detection?dataset=${dataset.id}`)}
                        >
                          <Play className="h-3.5 w-3.5" /> Analyse
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {preview && (
        <Panel
          title={`Preview · ${preview.dataset.name}`}
          subtitle={`First ${preview.rows.length} rows · ${preview.columns.length} columns`}
          right={
            <button className="text-xs text-muted hover:text-ink" onClick={() => setPreview(null)}>
              Close
            </button>
          }
        >
          <div className="max-h-[420px] overflow-auto rounded-xl border border-line/60">
            <table className="min-w-full text-xs">
              <thead className="sticky top-0 bg-panel2">
                <tr>
                  {preview.columns.map((column) => (
                    <th key={column} className="th">
                      {column}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {preview.rows.map((row, index) => (
                  <tr key={index} className="border-t border-line/40">
                    {preview.columns.map((column) => (
                      <td key={column} className="whitespace-nowrap px-3 py-2 font-mono text-ink/80">
                        {String(row[column] ?? "")}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </div>
  );
}
