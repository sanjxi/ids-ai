import { useEffect, useRef, useState } from 'react';
import { assessScreen, assessUrl } from '../services/contentAssessment';
import { formatTime } from './investigation';

async function captureFrame() {
  if (!navigator.mediaDevices?.getDisplayMedia) throw Error('This browser cannot share a window. Upload a screenshot instead.');
  const stream = await navigator.mediaDevices.getDisplayMedia({video: true, audio: false});
  const video = document.createElement('video');
  let timeout;
  try {
    const track = stream.getVideoTracks()[0];
    if (track.getSettings().displaySurface === 'monitor') throw Error('Select one application window or browser tab.');
    video.srcObject = stream;
    video.muted = true;
    await Promise.race([video.play(), new Promise((_, reject) => {
      timeout = setTimeout(() => reject(Error('The selected window provided no frame.')), 8000);
    })]);
    const canvas = document.createElement('canvas');
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;
    canvas.getContext('2d').drawImage(video, 0, 0);
    return {image: canvas, source: track.label || 'Selected window', timestamp: new Date().toISOString()};
  } finally {
    clearTimeout(timeout);
    stream.getTracks().forEach(track => track.stop());
    video.srcObject = null;
  }
}

export default function ContentDetection({mode}) {
  const [url, setUrl] = useState('');
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const mounted = useRef(false);
  const workerRef = useRef(null);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; workerRef.current?.terminate(); workerRef.current = null; };
  }, []);

  async function readScreen(file) {
    setBusy(true); setResult(null); setError('');
    let worker;
    try {
      if (file && (!['image/png','image/jpeg','image/webp'].includes(file.type) || file.size > 10 * 1024 * 1024))
        throw Error('Choose a PNG, JPEG or WebP screenshot under 10 MB.');
      const frame = file ? {image:file, source:file.name, timestamp:new Date().toISOString()} : await captureFrame();
      if (!mounted.current) return;
      const {createWorker} = await import('tesseract.js');
      const base = new URL(import.meta.env.BASE_URL + 'ocr/', location.origin).href;
      worker = await createWorker('eng', 1, {workerPath:base+'worker.min.js', corePath:base+'tesseract-core-lstm.wasm.js', langPath:base});
      if (!mounted.current) return;
      workerRef.current = worker;
      const {data} = await worker.recognize(frame.image);
      if (mounted.current) setResult({...assessScreen(data.text, data.confidence), source:frame.source, timestamp:frame.timestamp});
    } catch (err) {
      if (mounted.current) setError(err.name === 'NotAllowedError' ? 'Screen selection was canceled or blocked. You can upload a screenshot.' : err.message);
    } finally {
      if (worker && (workerRef.current === worker || !mounted.current)) await worker.terminate();
      workerRef.current = null;
      if (mounted.current) setBusy(false);
    }
  }
  function checkUrl(e) {
    e.preventDefault(); setError(''); setResult(null);
    try { setResult({...assessUrl(url), timestamp:new Date().toISOString()}); }
    catch { setError('Enter a valid HTTP or HTTPS website address.'); }
  }
  const action = 'rounded-lg bg-indigo-600 px-4 py-2 font-semibold disabled:opacity-50';
  return <section className="glass-panel max-w-3xl space-y-4 rounded-xl p-5">
    {mode === 'url' ? <form onSubmit={checkUrl} className="space-y-3">
      <label className="block">Website or YouTube URL<input required value={url} onChange={e => {setUrl(e.target.value); setResult(null); setError('');}}
        className="mt-2 block w-full rounded bg-slate-900 p-3" placeholder="https://www.youtube.com/watch?v=…" /></label>
      <p className="text-sm text-slate-400">Checks the address locally. Page content and redirects are outside this check.</p>
      <button className={action}>Check URL</button></form> :
      <div className="space-y-3"><p>Select one application window or browser tab. One frame is checked locally for English warning text.</p>
      <button disabled={busy} className={action} onClick={() => readScreen(null)}>Select window or tab</button>
      <label className="block text-sm">Or upload a screenshot<input type="file" accept="image/png,image/jpeg,image/webp" disabled={busy}
        className="mt-1 block" onChange={e => {const file=e.target.files[0]; e.target.value=''; if(file) readScreen(file);}}/></label></div>}
    {busy && <p role="status">Reading selected screen…</p>}
    {error && <p role="alert" className="text-rose-300">{error}</p>}
    {result && <article aria-live="polite" className="space-y-2 border-t border-slate-700 pt-4">
      <h2 className="text-xl font-semibold">{result.classification}</h2>
      <p className="break-all text-sm">Source · {result.source} {result.detail && '· ' + result.detail}</p>
      <p className="text-sm">Time · {formatTime(result.timestamp)}</p>
      {result.evidence.map(line => <p key={line} className="text-sm text-slate-300">{line}</p>)}</article>}
  </section>;
}
