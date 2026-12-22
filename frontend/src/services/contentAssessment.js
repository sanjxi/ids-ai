export function assessUrl(input) {
  const raw = input.trim();
  if (!raw || /[\s\\]/.test(raw)) throw Error('Enter a web address without spaces or backslashes.');
  const explicitScheme = /^[a-z][\w+.-]*:/i.test(raw) && !/^[\w.-]+:\d+(?:[/?#]|$)/.test(raw);
  const url = new URL(explicitScheme ? raw : 'https://' + raw);
  if (!['https:', 'http:'].includes(url.protocol) || !url.hostname) throw Error('Enter an HTTP or HTTPS website address.');
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  if (!host || host.length > 253 || host.split('.').some(label => !label || label.length > 63)) {
    throw Error('Enter a valid website hostname.');
  }
  const youtube = ['youtube.com', 'youtu.be', 'youtube-nocookie.com'].some(domain => host === domain || host.endsWith('.' + domain));
  const evidence = [];
  if (url.username || url.password) evidence.push('The URL embeds account information before the destination hostname.');
  if (!youtube && /(^|[.-])youtube([.-]|$)/.test(host)) evidence.push('The hostname contains the YouTube name outside the recognized YouTube domains.');
  let classification = evidence.length ? 'Possible deceptive URL' : 'No URL warning indicators';
  if (url.protocol === 'http:') {
    if (!evidence.length) classification = 'Unencrypted HTTP link';
    evidence.push('This address specifies unencrypted HTTP.');
  }
  if (!evidence.length) evidence.push('The address passed the hostname, scheme and embedded-credential checks.');
  return {source: host, classification, evidence, detail: youtube ? 'YouTube link' : 'Website link'};
}

export function assessScreen(text, confidence) {
  const normalized = text.toLowerCase().replace(/\s+/g, ' ').trim();
  if (normalized.length < 15 || !Number.isFinite(confidence) || confidence < 55)
    return {classification: 'Insufficient readable text', evidence: ['Text recognition could not reliably read this frame.']};
  if (/files (have been |are |were )?encrypted/.test(normalized) && /\b(ransom|bitcoin|pay(ment)?)\b/.test(normalized))
    return {classification: 'Possible ransom demand', evidence: ['The visible text mentions encrypted files together with a payment demand.']};
  if (/\baccount\b.{0,30}\b(suspend|lock)|\bverify your (account|identity)\b/.test(normalized) && /password|verification code|one.time code/.test(normalized))
    return {classification: 'Possible credential phishing', evidence: ['The visible text combines an account warning or verification request with a password or code prompt.']};
  return {classification: 'No matching screen indicator', evidence: ['No configured ransom-demand or credential-phishing text pattern matched this frame.']};
}
