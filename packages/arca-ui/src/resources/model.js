const decimal = new Intl.NumberFormat('pt-BR', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const money = value => Number.isFinite(value) ? '$' + decimal.format(value) : '—';
const clock = date => new Date(date).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });

function approvalHref(card) {
  if (typeof card?.id !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/.test(card.id) ||
      card.status !== 'pending' || card.stepUpRequired !== true ||
      !Array.isArray(card.changes) || card.changes.length === 0) return null;
  const path = '/ap/' + card.id;
  if (card.approvalUrl !== path || location.protocol !== 'https:') return null;
  return trustedHttpsHref(location.origin + path, location.origin);
}

function federationError({ issuer, role, region }) {
  if (/AKIA|ASIA[A-Z0-9]{12,}|PRIVATE.KEY|private_key|client_secret|access_key|[{}]/i.test(issuer + ' ' + role + ' ' + region)) {
    return 'Chaves estáticas são proibidas. Use o emissor OIDC e a função federada WIF, sem segredos.';
  }
  if (!/^[a-z0-9-]+$/i.test(region)) return 'Informe a região sem espaços ou credenciais.';
  if (!/^https:\/\/[\w.-]+(?:\/[\w./-]*)?$/.test(issuer) || !URL.canParse(issuer) ||
      !/^[\w.:/@-]+$/.test(role)) return 'Informe um emissor HTTPS e uma função válida, sem credenciais.';
}

function planWarnings(plan) {
  const warnings = [];
  if (plan.billing !== 'Allocated') warnings.push('Apenas comparação');
  if (plan.quote !== 'Fresh') warnings.push('Preço expirado');
  if (plan.energy !== 'Measured' || !Number.isFinite(plan.energyErrorPct) ||
      Math.abs(plan.energyErrorPct) > 2) warnings.push('Energia não medida');
  return warnings;
}

const safetyChecks = [
  ['zeroLoss', 'Sem perda de dados'],
  ['sharedExcluded', 'Bancos compartilhados preservados'],
  ['rollback', 'Reversão automática verificada'],
  ['signatureVerified', 'Assinatura do plano verificada'],
];

async function resourceRequest(path, body, key) {
  const response = await fetch('/v1/resources/' + path, {
    method: body ? 'POST' : 'GET',
    credentials: 'same-origin', mode: 'same-origin', cache: 'no-store',
    redirect: 'error', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(15000),
    headers: body ? { 'Content-Type': 'application/json', 'Idempotency-Key': key } : {},
    body: body && JSON.stringify(body),
  });
  if (!response.ok) throw new Error('Falha ao consultar os recursos.');
  return response.json();
}
