import React, { useState, useEffect } from 'react';
import { fetchModelsInfo } from '../services/api';
import { Cpu, Terminal, Award } from 'lucide-react';

export default function ModelsPage() {
  const [modelInfo, setModelInfo] = useState(null);

  const [error, setError] = useState(false);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    fetchModelsInfo()
      .then(setModelInfo)
      .catch(() => setError(true));
  }, [attempt]);

  if (error) return <p role="alert">Model information is unavailable. <button className="underline" onClick={() => { setError(false); setAttempt(n => n + 1); }}>Retry</button></p>;

  if (!modelInfo) {
    return (
      <div className="p-8 text-center">
        <div className="w-8 h-8 border-2 border-indigo-500 border-t-transparent rounded-full animate-spin mx-auto mb-3"></div>
        <p>Loading Machine Learning Model Performance Metrics...</p>
      </div>
    );
  }

  const { status, active_model, models } = modelInfo;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold tracking-wide">Machine Learning Models Management</h1>
        <p className="text-xs mt-1">Classifier performance on held-out test flows</p>
      </div>

      {/* Active Model Status Card */}
      <div className="panel flex flex-col gap-4 rounded-xl border border-neutral-200 p-4 sm:p-6 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex min-w-0 items-center gap-4">
          <div className="p-3 bg-white border border-neutral-300 rounded-xl">
            <Cpu className="w-7 h-7" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-3">
              <h3 className="font-bold text-lg">{active_model}</h3>
              <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-500/15 border border-emerald-500/30">
                {status}
              </span>
            </div>
            <p className="text-xs mt-1">{models.find(m => m.id === 1)?.labels?.join(' · ') || 'Header-based fallback detection'}</p>
          </div>
        </div>

        <div className="wrap-anywhere lg:text-right">
          <span className="text-xs block">Saved Model Location</span>
          <span className="font-mono text-xs">backend/models/nids_model.joblib</span>
        </div>
      </div>

      {modelInfo.capture_warning && <p role="status" className="text-sm">{modelInfo.capture_warning}</p>}

      {/* Models List */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {models && models.length > 0 ? (
          models.map((m, idx) => (
            <div key={idx} className="panel min-w-0 wrap-anywhere p-5 rounded-xl border border-neutral-200 space-y-4">
              <div className="flex items-center justify-between border-b border-neutral-200 pb-3">
                <div>
                  <h4 className="font-bold text-sm">{m.model_name}</h4>
                  <p className="text-xs">{m.purpose}</p>
                  <span className="text-[11px] font-mono">Dataset: {m.dataset_name}</span>
                </div>
                <Award className="w-5 h-5" />
              </div>

              <div className="grid grid-cols-2 gap-3 text-xs">
                <div className="p-2.5 bg-white rounded border border-neutral-200">
                  <span className="block">Accuracy</span>
                  <span className="font-extrabold text-base">{Number.isFinite(m.accuracy) ? (m.accuracy * 100).toFixed(2) + '%' : 'Unavailable'}</span>
                </div>
                <div className="p-2.5 bg-white rounded border border-neutral-200">
                  <span className="block">{m.test_rows ? `Macro F1 · ${m.test_rows} test flows` : (Number.isFinite(m.macro_f1) ? 'Macro F1' : 'Weighted F1')}</span>
                  <span className="font-extrabold text-base">{Number.isFinite(m.macro_f1 ?? m.f1_score) ? ((m.macro_f1 ?? m.f1_score) * 100).toFixed(2) + '%' : 'Unavailable'}</span>
                </div>
                <div className="p-2.5 bg-white rounded border border-neutral-200">
                  <span className="block">Precision</span>
                  <span className="font-bold">{Number.isFinite(m.precision) ? (m.precision * 100).toFixed(2) + '%' : 'Unavailable'}</span>
                </div>
                <div className="p-2.5 bg-white rounded border border-neutral-200">
                  <span className="block">Recall</span>
                  <span className="font-bold">{Number.isFinite(m.recall) ? (m.recall * 100).toFixed(2) + '%' : 'Unavailable'}</span>
                </div>
              </div>
              {m.capture_quality?.passed && m.short_flow_web && (
                <section className="space-y-2 text-xs">
                  <h5 className="font-semibold">Web Attack · held-out flows</h5>
                  <table className="w-full text-right">
                    <thead><tr>
                      <th className="text-left">Duration</th><th>Attacks</th><th>Precision</th><th>Recall</th>
                    </tr></thead>
                    <tbody>{[['All', m.per_class['Web Attack']], [`≤ ${m.short_flow_web.max_seconds} s`, m.short_flow_web]].map(([label, score]) => (
                      <tr key={label}>
                        <td className="py-1 text-left">{label}</td><td>{score.support}</td>
                        <td>{(score.precision * 100).toFixed(1)}%</td><td>{(score.recall * 100).toFixed(1)}%</td>
                      </tr>
                    ))}</tbody>
                  </table>
                </section>
              )}
              {m.class_quality?.failed?.length > 0 && <p className="text-sm">
                Below the recall threshold: {m.class_quality.failed.join(', ')}
              </p>}
              {m.class_quality?.under_supported?.length > 0 && <p className="text-sm">
                Fewer than {m.class_quality.min_support} test flows: {m.class_quality.under_supported.join(', ')}
              </p>}
              {m.confusion_matrix?.length === m.matrix_labels?.length && m.matrix_labels?.length > 0 && <details>
                <summary className="cursor-pointer text-sm">Results by class</summary>
                <table className="mt-2 w-full text-left text-xs"><thead><tr>
                  <th>Actual class</th><th>Correct / tested</th><th>Missed as</th>
                </tr></thead><tbody>{m.confusion_matrix.map((row, i) => <tr key={m.matrix_labels[i]}>
                  <td className="py-1">{m.matrix_labels[i]}</td><td>{row[i]} / {row.reduce((a,b) => a+b, 0)}</td>
                  <td>{row.flatMap((n,j) => j !== i && n ? [m.matrix_labels[j] + ' (' + n + ')'] : []).join(', ') || '—'}</td>
                </tr>)}</tbody></table>
              </details>}
            </div>
          ))
        ) : (
          <div className="col-span-full p-8 panel text-center">
            Model not trained yet.
          </div>
        )}
      </div>

      {/* Retraining Instructions Terminal Box */}
      <div className="panel p-5 rounded-xl border border-neutral-200 space-y-3">
        <h3 className="font-bold text-sm flex items-center gap-2">
          <Terminal className="w-4 h-4" />
          Model Retraining Command
        </h3>
        <p className="text-xs">
          For live capture, prepare the labeled CIC flows with --capture-v2 and --split-by time. Training checks the held-out scores before activating the model.
        </p>
        <div className="wrap-anywhere p-3 bg-white rounded-lg border border-neutral-200 font-mono text-xs">
          python -m ml.training.train --dataset backend/datasets/cicids2017-capture.csv
        </div>
      </div>
    </div>
  );
}
