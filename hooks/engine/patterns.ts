// Well-known credential formats, recognised by their shape alone.
//
// Each entry is [kind, source]. If the regex has a named group `s` (or
// `secret`) only that group is masked, otherwise the whole match is.

export const TOKEN_PATTERNS: readonly (readonly [string, string])[] = [
  ['aws-access-key-id', String.raw`\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b`],
  ['github-token', String.raw`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b`],
  ['github-fine-grained-pat', String.raw`\bgithub_pat_[A-Za-z0-9_]{22,255}\b`],
  ['gitlab-token', String.raw`\bgl(?:pat|dt|ptt|rt|soat|ft|imt|agent)-[A-Za-z0-9_\-]{20,}`],
  ['slack-token', String.raw`\bxox[abposre]-[A-Za-z0-9\-]{10,}`],
  ['slack-webhook', String.raw`https://hooks\.slack\.com/(?:services|workflows|triggers)/(?<s>[A-Za-z0-9_/\-]{20,})`],
  ['discord-webhook', String.raw`https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/(?<s>[A-Za-z0-9_\-]{20,})`],
  ['google-api-key', String.raw`\bAIza[0-9A-Za-z_\-]{35}\b`],
  ['google-oauth-client-secret', String.raw`\bGOCSPX-[A-Za-z0-9_\-]{20,}`],
  ['google-oauth-token', String.raw`\bya29\.[0-9A-Za-z_\-]{20,}`],
  ['stripe-secret-key', String.raw`\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b`],
  ['stripe-webhook-secret', String.raw`\bwhsec_[0-9A-Za-z]{24,}\b`],
  ['anthropic-api-key', String.raw`\bsk-ant-[A-Za-z0-9_\-]{20,}`],
  ['openai-api-key', String.raw`\bsk-(?:proj-|svcacct-|admin-|None-)?[A-Za-z0-9_\-]{20,}`],
  ['huggingface-token', String.raw`\bhf_[A-Za-z0-9]{30,}\b`],
  ['npm-token', String.raw`\bnpm_[A-Za-z0-9]{36}\b`],
  ['pypi-token', String.raw`\bpypi-AgE[A-Za-z0-9_\-]{50,}`],
  ['sendgrid-api-key', String.raw`\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}`],
  ['twilio-api-key', String.raw`\bSK[0-9a-f]{32}\b`],
  ['mailgun-api-key', String.raw`\bkey-[0-9a-f]{32}\b`],
  ['digitalocean-token', String.raw`\bdo[opr]_v1_[a-f0-9]{64}\b`],
  ['shopify-token', String.raw`\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b`],
  ['square-token', String.raw`\bsq0(?:atp|csp)-[A-Za-z0-9_\-]{22,}`],
  ['databricks-token', String.raw`\bdapi[a-f0-9]{32}(?:-\d)?\b`],
  ['age-secret-key', String.raw`\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b`],
  ['telegram-bot-token', String.raw`\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b`],
  ['doppler-token', String.raw`\bdp\.(?:pt|st|sa|ct|scim|audit)\.[A-Za-z0-9]{40,}`],
  ['vault-token', String.raw`\bhv[sb]\.[A-Za-z0-9_\-]{24,}`],
  ['atlassian-api-token', String.raw`\bATATT3[A-Za-z0-9_\-=]{50,}`],
  ['jwt', String.raw`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`],
]

/** A shape-only pattern, compiled with the global and indices flags. */
export type TokenPattern = { readonly kind: string; readonly regex: RegExp }

export const COMPILED_TOKEN_PATTERNS: readonly TokenPattern[] = TOKEN_PATTERNS.map(([kind, src]) => ({
  kind,
  regex: new RegExp(src, 'gd'),
}))
