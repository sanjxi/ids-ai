export default function FlowEvidence({ item }) {
  const { mitre, shap } = item;
  if (!mitre && !shap) return null;
  return <div className="my-3 space-y-2 text-sm">
    {mitre && <p>Possible MITRE ATT&amp;CK technique · <a href={mitre.url} target="_blank" rel="noreferrer" className="underline">
      {mitre.id} · {mitre.name}</a></p>}
    {shap && <details>
      <summary className="cursor-pointer font-semibold">Flow explanation · TreeSHAP</summary>
      <p className="my-2 text-xs">Signed contributions to the predicted class before calibration.
        Base {shap.base.toFixed(3)} · Raw margin {shap.margin.toFixed(3)}</p>
      <table className="text-left text-xs">
        <thead><tr><th>Feature</th><th>Contribution</th></tr></thead>
        <tbody>{Object.entries(shap.contributions).sort((a,b) => Math.abs(b[1]) - Math.abs(a[1]))
          .map(([key, value]) => <tr key={key}><td className="pr-5">{key.replaceAll('_', ' ')}</td>
            <td className="text-right tabular-nums">{value > 0 ? '+' : ''}{value.toFixed(4)}</td></tr>)}</tbody>
      </table>
    </details>}
  </div>;
}
