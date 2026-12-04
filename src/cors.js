import { createHash } from 'node:crypto';
import { assertJson } from './json.js';

const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const exact = (value, names) => record(value) && Object.keys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
const dense = value => Array.isArray(value) && Array.from({ length: value.length }, (_, i) => Object.hasOwn(value, i)).every(Boolean);
const line = (value, max) => typeof value === 'string' && value.length > 0 && value.length <= max && value.isWellFormed() && value.trim() === value && !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value);
const token = value => typeof value === 'string' && /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}$(?![\s\S])/.test(value);
const id = (value, max) => typeof value === 'string' && value.length <= max && /^[a-z][a-z0-9_-]*$(?![\s\S])/.test(value) && !['unknown', 'constructor', 'prototype', '__proto__'].includes(value);
const canonical = value => Array.isArray(value) ? value.map(canonical) : record(value) ? Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])])) : value;
const hash = value => createHash('sha256').update(JSON.stringify(canonical(value))).digest('hex');
const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
export const LIMITS = Object.freeze({ profiles: 3, requestHeaders: 32, responseHeaders: 32, headerValueBytes: 1024, listMembers: 256, inputBytes: 65536 });
export const POLICY = Object.freeze({ name: 'retained-cors-preflight-v1', bounds: LIMITS,
  request: 'retained serialized HTTP(S) or null origin, exact method, credentials mode, use-CORS-preflight flag, and complete already-derived CORS-unsafe request-header names',
  lists: 'ASCII HTTP token lists; case-insensitive field names; duplicate fields append values; bounded empty comma members are ignored; missing and empty remain distinct',
  origin: 'exact response value comparison; wildcard only without include; no response-origin URL normalization',
  credentials: 'include requires the exact combined value true',
  method: 'exact case-sensitive match, GET/HEAD/POST safelist, or non-include wildcard; absent method list with use-CORS-preflight set supplies the request method',
  headers: 'case-insensitive match; wildcard only without include; Authorization always needs an explicit match',
  excluded: 'network, browser execution, unsafe-header derivation from values, redirect handling, caches and max-age, actual-response checks, exposed headers, authentication, authorization, server changes and deployment' });
export const POLICY_HASH = hash(POLICY);

export const promptFor = input => `${input.title}\n${input.context}\nWhich documented preflight response profile is deployed for ${input.auditId}?\n${input.profiles.map(p => `${p.label}: ${p.reference}`).join('\n')}\nUnknown if unverified. Request and headers stay local. Snapshot ${hash(input).slice(0, 12)}.`;
function origin(value) {
  if (value === 'null') return true;
  if (typeof value !== 'string' || value.length > 512 || !/^[\x21-\x7e]+$(?![\s\S])/.test(value)) return false;
  try { const url = new URL(value); return ['http:', 'https:'].includes(url.protocol) && url.origin === value; } catch { return false; }
}
export function validateInput(raw) {
  assertJson(raw);
  if (!exact(raw, ['auditId', 'title', 'context', 'request', 'profiles']) || !id(raw.auditId, 40) || !line(raw.title, 40) || !line(raw.context, 80)
    || !exact(raw.request, ['reference', 'origin', 'method', 'credentials', 'useCorsPreflight', 'unsafeHeaderNames']) || !line(raw.request.reference, 120)
    || !origin(raw.request.origin) || !token(raw.request.method) || raw.request.method.length > 64
    || !['omit', 'same-origin', 'include'].includes(raw.request.credentials) || typeof raw.request.useCorsPreflight !== 'boolean'
    || !dense(raw.request.unsafeHeaderNames) || raw.request.unsafeHeaderNames.length > LIMITS.requestHeaders || !raw.request.unsafeHeaderNames.every(token)
    || !dense(raw.profiles) || raw.profiles.length < 1 || raw.profiles.length > LIMITS.profiles) throw new Error('Supply referenced browser request evidence, a canonical serialized origin, exact method, credentials, preflight flag, unsafe header names and one to 3 profiles.');
  const ids = new Set(), labels = new Set();
  const profiles = raw.profiles.map(profile => {
    if (!exact(profile, ['id', 'label', 'reference', 'status', 'headers']) || !id(profile.id, 12) || ids.has(profile.id)
      || !line(profile.label, 24) || profile.label.toLowerCase() === 'unknown' || labels.has(profile.label.toLowerCase()) || !line(profile.reference, 40)
      || !Number.isSafeInteger(profile.status) || profile.status < 100 || profile.status > 599
      || !dense(profile.headers) || profile.headers.length > LIMITS.responseHeaders) throw new Error('Profiles need distinct IDs/labels, a reference, a 100..599 status and at most 32 response header fields.');
    ids.add(profile.id); labels.add(profile.label.toLowerCase());
    const headers = profile.headers.map(header => {
      if (!exact(header, ['name', 'value']) || !token(header.name) || typeof header.value !== 'string' || header.value.length > LIMITS.headerValueBytes
        || !/^[\x20-\x7e\t]*$(?![\s\S])/.test(header.value) || /^[ \t]|[ \t]$(?![\s\S])/.test(header.value)) throw new Error('Response fields need ASCII token names and normalized ASCII values without leading/trailing whitespace; retain duplicate fields separately.');
      return { name: header.name.toLowerCase(), value: header.value };
    });
    return { id: profile.id, label: profile.label, reference: profile.reference, status: profile.status, headers };
  }).sort((a, b) => compare(a.id, b.id));
  const input = { auditId: raw.auditId, title: raw.title, context: raw.context,
    request: { ...raw.request, unsafeHeaderNames: [...new Set(raw.request.unsafeHeaderNames.map(name => name.toLowerCase()))].sort(compare) }, profiles };
  if (Buffer.byteLength(JSON.stringify(input)) > LIMITS.inputBytes) throw new Error('CORS input exceeds 64 KiB.');
  if (promptFor(input).length > 500) throw new Error('CORS Question exceeds 500 UTF-16 units; shorten metadata or profile references.');
  return input;
}
function get(headers, name) {
  const fields = headers.filter(header => header.name === name);
  return fields.length ? fields.map(header => header.value).join(', ') : null;
}
function list(headers, name) {
  const raw = get(headers, name);
  if (raw === null) return { presence: 'missing', valid: true, values: [], reason: null };
  const members = raw.split(',');
  if (members.length > LIMITS.listMembers) return { presence: 'present', valid: false, values: [], reason: 'list_member_bound' };
  const values = members.map(value => value.replace(/^[ \t]+|[ \t]+$/g, '')).filter(Boolean);
  if (!values.every(token)) return { presence: 'present', valid: false, values: [], reason: 'malformed_token_list' };
  return { presence: 'present', valid: true, values, reason: null };
}
export function auditCors(rawInput, profileId) {
  const input = validateInput(rawInput), profile = input.profiles.find(p => p.id === profileId);
  if (!profile) throw new Error('Choose a documented profile before preflight analysis.');
  const request = input.request, include = request.credentials === 'include';
  const allowedOrigin = get(profile.headers, 'access-control-allow-origin');
  const allowedCredentials = get(profile.headers, 'access-control-allow-credentials');
  const methods = list(profile.headers, 'access-control-allow-methods'), headers = list(profile.headers, 'access-control-allow-headers');
  const methodFallback = methods.presence === 'missing' && request.useCorsPreflight;
  const effectiveMethods = methodFallback ? [request.method] : methods.values;
  const normalizedHeaders = headers.values.map(name => name.toLowerCase());
  const checks = [];
  const add = (rule, pass, reason, evidence = {}) => checks.push({ rule, status: pass ? 'pass' : 'refusal', reason, ...evidence });
  add('status', profile.status >= 200 && profile.status <= 299, 'response_must_be_2xx', { actual: profile.status });
  const originPass = allowedOrigin !== null && (allowedOrigin === request.origin || allowedOrigin === '*' && !include);
  add('origin', originPass, allowedOrigin === null ? 'missing_allow_origin' : originPass ? 'origin_matches' : 'origin_mismatch_or_credential_wildcard', { actual: allowedOrigin, expected: request.origin });
  add('credentials', !include || allowedCredentials === 'true', include ? 'include_requires_exact_true' : 'not_required_without_include', { actual: allowedCredentials });
  add('methods_syntax', methods.valid, methods.reason ?? (methods.presence === 'missing' ? 'missing_list' : 'valid_token_list'));
  add('headers_syntax', headers.valid, headers.reason ?? (headers.presence === 'missing' ? 'missing_list' : 'valid_token_list'));
  const methodPass = methods.valid && (effectiveMethods.includes(request.method) || ['GET', 'HEAD', 'POST'].includes(request.method) || !include && effectiveMethods.includes('*'));
  add('method', methodPass, !methods.valid ? 'malformed_allow_methods' : methodFallback ? 'missing_list_preflight_flag_fallback' : 'exact_or_safelisted_or_noncredential_wildcard', { actual: request.method });
  for (const name of request.unsafeHeaderNames) {
    const explicit = normalizedHeaders.includes(name), wildcard = !include && normalizedHeaders.includes('*') && name !== 'authorization';
    add(`header:${name}`, headers.valid && (explicit || wildcard), !headers.valid ? 'malformed_allow_headers' : name === 'authorization' ? 'authorization_requires_explicit_match' : 'explicit_or_noncredential_wildcard', { name });
  }
  const passed = checks.every(check => check.status === 'pass');
  return { status: passed ? 'matched' : 'failed', profile, request, checks,
    parsed: { methods, headers, methodFallback, effectiveMethods }, diagnostics: checks.filter(check => check.status === 'refusal'),
    supportedPreflightChecksPassed: passed, sourceHash: hash(input), requestHash: hash(request), policyHash: POLICY_HASH,
    scope: 'retained_preflight_acceptance_subset', browserAccessVerified: false, authenticationVerified: false, serverChanged: false };
}
export function corsPlan(rawInput, choice) {
  const input = validateInput(rawInput);
  if (choice !== null && choice !== 'unknown' && !input.profiles.some(profile => profile.id === choice)) throw new Error('Supply a documented profile, Unknown or a missing choice.');
  if (choice === null || choice === 'unknown') return { status: choice === null ? 'incomplete' : 'unknown', analysis: null };
  const analysis = auditCors(input, choice);
  return { status: analysis.status === 'failed' ? 'failed' : 'complete', analysis };
}
