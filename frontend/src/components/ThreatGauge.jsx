import React from 'react';

export default function ThreatGauge({ score, severity, label = "Threat Score" }) {
  // Score 0 to 100
  const normalizedScore = Math.max(0, Math.min(100, score || 0));

  const colors = {
    Normal: '#059669', Low: '#2563eb', Medium: '#ca8a04', High: '#ea580c', Critical: '#e11d48',
  };
  const strokeDashoffset = 283 - (283 * normalizedScore) / 100;

  return (
    <div className="p-4 rounded-xl panel flex items-center gap-4">
      {/* Circle Radial Progress */}
      <div className="relative w-20 h-20 flex items-center justify-center">
        <svg className="w-full h-full transform -rotate-90" viewBox="0 0 100 100">
          <circle
            cx="50"
            cy="50"
            r="45"
            className="stroke-neutral-200"
            strokeWidth="8"
            fill="transparent"
          />
          <circle
            cx="50"
            cy="50"
            r="45"
            stroke={colors[severity] || '#737373'}
            strokeWidth="8"
            strokeDasharray="283"
            strokeDashoffset={strokeDashoffset}
            strokeLinecap="round"
            fill="transparent"
            className="transition-all duration-700 ease-out"
          />
        </svg>
        <span className="absolute font-extrabold text-xl">
          {Math.round(normalizedScore)}
        </span>
      </div>

      <div>
        <p className="text-xs font-medium uppercase tracking-wider">{label}</p>
        <p className="text-lg font-bold mt-0.5">{severity || 'Normal'}</p>
        <p className="text-[11px] mt-0.5">Project-Defined Threat Score (0–100)</p>
      </div>
    </div>
  );
}
