// Static reference catalogs used by the simulated data generator and the UI.
// Everything here is descriptive metadata — no engine is actually running.

export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
export const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
export const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export const OWASP = {
  '2021': [
    { id: 'A01', name: 'Broken Access Control' },
    { id: 'A02', name: 'Cryptographic Failures' },
    { id: 'A03', name: 'Injection' },
    { id: 'A04', name: 'Insecure Design' },
    { id: 'A05', name: 'Security Misconfiguration' },
    { id: 'A06', name: 'Vulnerable and Outdated Components' },
    { id: 'A07', name: 'Identification and Authentication Failures' },
    { id: 'A08', name: 'Software and Data Integrity Failures' },
    { id: 'A09', name: 'Security Logging and Monitoring Failures' },
    { id: 'A10', name: 'Server-Side Request Forgery' },
  ],
  '2025': [
    { id: 'A01', name: 'Broken Access Control' },
    { id: 'A02', name: 'Security Misconfiguration' },
    { id: 'A03', name: 'Software Supply Chain Failures' },
    { id: 'A04', name: 'Cryptographic Failures' },
    { id: 'A05', name: 'Injection' },
    { id: 'A06', name: 'Insecure Design' },
    { id: 'A07', name: 'Authentication Failures' },
    { id: 'A08', name: 'Software or Data Integrity Failures' },
    { id: 'A09', name: 'Logging and Alerting Failures' },
    { id: 'A10', name: 'Mishandling of Exceptional Conditions' },
  ],
};

// Threat categories: id, label, colour slot, OWASP mapping per edition, rule id prefix.
export const CATEGORIES = [
  { id: 'SQLI', label: 'SQL Injection', short: 'SQLi', o2021: 'A03', o2025: 'A05', prefix: 942 },
  { id: 'XSS', label: 'Cross-Site Scripting', short: 'XSS', o2021: 'A03', o2025: 'A05', prefix: 941 },
  { id: 'RCE', label: 'Remote Code Execution', short: 'RCE', o2021: 'A03', o2025: 'A05', prefix: 932 },
  { id: 'LFI', label: 'Path Traversal / LFI', short: 'LFI', o2021: 'A01', o2025: 'A01', prefix: 930 },
  { id: 'SSRF', label: 'Server-Side Request Forgery', short: 'SSRF', o2021: 'A10', o2025: 'A01', prefix: 934 },
  { id: 'PROTO', label: 'Protocol Enforcement', short: 'Protocol', o2021: 'A05', o2025: 'A02', prefix: 920 },
  { id: 'SCANNER', label: 'Scanner & Recon', short: 'Recon', o2021: 'A05', o2025: 'A02', prefix: 913 },
  { id: 'SESSION', label: 'Session Fixation', short: 'Session', o2021: 'A07', o2025: 'A07', prefix: 943 },
  { id: 'AUTH', label: 'Credential Abuse', short: 'Cred abuse', o2021: 'A07', o2025: 'A07', prefix: 'CW-AUTH' },
  { id: 'BOT', label: 'Bot Management', short: 'Bots', o2021: 'A04', o2025: 'A06', prefix: 'CW-BOT' },
  { id: 'RATE', label: 'Rate Limiting', short: 'Rate limit', o2021: 'A04', o2025: 'A06', prefix: 'CW-RL' },
  { id: 'API', label: 'API Schema Enforcement', short: 'API schema', o2021: 'A04', o2025: 'A06', prefix: 'CW-API' },
  { id: 'DESER', label: 'Insecure Deserialization', short: 'Deserial.', o2021: 'A08', o2025: 'A08', prefix: 944 },
  { id: 'VPATCH', label: 'Virtual Patching (CVE)', short: 'Virtual patch', o2021: 'A06', o2025: 'A03', prefix: 'CW-VP' },
  { id: 'LEAK', label: 'Response Data Leakage', short: 'Data leak', o2021: 'A05', o2025: 'A10', prefix: 950 },
  { id: 'TLS', label: 'TLS & Crypto Enforcement', short: 'TLS', o2021: 'A02', o2025: 'A04', prefix: 'CW-TLS' },
];
export const CAT = Object.fromEntries(CATEGORIES.map((c) => [c.id, c]));

// Platform controls that cover OWASP items not addressable by request rules.
export const PLATFORM_CONTROLS = {
  '2021': { A09: 'Centralised audit log, SIEM export and alerting (Cairnwall platform)' },
  '2025': { A09: 'Centralised audit log, SIEM export and alerting (Cairnwall platform)' },
};

export const COUNTRIES = {
  US: { name: 'United States', lat: 38, lon: -97 },
  CN: { name: 'China', lat: 34, lon: 108 },
  RU: { name: 'Russia', lat: 56, lon: 40 },
  DE: { name: 'Germany', lat: 51, lon: 10 },
  NL: { name: 'Netherlands', lat: 52.3, lon: 5 },
  BR: { name: 'Brazil', lat: -12, lon: -50 },
  IN: { name: 'India', lat: 21, lon: 78 },
  VN: { name: 'Vietnam', lat: 15, lon: 107 },
  UA: { name: 'Ukraine', lat: 49, lon: 32 },
  FR: { name: 'France', lat: 46.5, lon: 2.5 },
  GB: { name: 'United Kingdom', lat: 53, lon: -1.5 },
  SG: { name: 'Singapore', lat: 1.35, lon: 103.8 },
  KR: { name: 'South Korea', lat: 36.5, lon: 128 },
  JP: { name: 'Japan', lat: 36, lon: 139 },
  ID: { name: 'Indonesia', lat: -3, lon: 115 },
  TR: { name: 'Türkiye', lat: 39, lon: 34 },
  IR: { name: 'Iran', lat: 32, lon: 53 },
  NG: { name: 'Nigeria', lat: 9, lon: 8 },
  PK: { name: 'Pakistan', lat: 30, lon: 70 },
  CA: { name: 'Canada', lat: 52, lon: -100 },
  AU: { name: 'Australia', lat: -26, lon: 134 },
  RO: { name: 'Romania', lat: 45.8, lon: 25 },
  HK: { name: 'Hong Kong', lat: 22.3, lon: 114.2 },
  ZA: { name: 'South Africa', lat: -29, lon: 24 },
  MX: { name: 'Mexico', lat: 23, lon: -102 },
  AE: { name: 'United Arab Emirates', lat: 24, lon: 54 },
};

// Where the protected applications are hosted (simulated tenant).
export const HOME = { name: 'Frankfurt edge (primary)', lat: 50.1, lon: 8.7 };

export const MODES = {
  blocking: { label: 'Blocking', tone: 'good', desc: 'Requests exceeding the anomaly threshold are denied.' },
  detection: { label: 'Detection only', tone: 'warning', desc: 'Matches are logged but never blocked.' },
  learning: { label: 'Learning', tone: 'info', desc: 'Baselining normal traffic to recommend a tuned profile.' },
};

export const ROLES = {
  admin: { label: 'Administrator', desc: 'Full access, approves policy changes, manages users and integrations.' },
  analyst: { label: 'Security Analyst', desc: 'Triage, investigate and propose changes. Cannot approve.' },
  auditor: { label: 'Auditor (read-only)', desc: 'Read-only access to all modules and report exports.' },
};

export const PERMISSIONS = [
  { id: 'view', label: 'View dashboards & events', admin: true, analyst: true, auditor: true },
  { id: 'export', label: 'Export reports & data', admin: true, analyst: true, auditor: true },
  { id: 'triage', label: 'Triage events & alerts', admin: true, analyst: true, auditor: false },
  { id: 'respond', label: 'Response actions (isolate, quarantine, block IP)', admin: true, analyst: true, auditor: false },
  { id: 'propose', label: 'Propose policy / rule changes', admin: true, analyst: true, auditor: false },
  { id: 'approve', label: 'Approve & apply policy changes', admin: true, analyst: false, auditor: false },
  { id: 'manage_integrations', label: 'Manage integrations', admin: true, analyst: false, auditor: false },
  { id: 'manage_users', label: 'Manage users & roles', admin: true, analyst: false, auditor: false },
];

export const MITRE = {
  T1190: { name: 'Exploit Public-Facing Application', tactic: 'Initial Access' },
  'T1059.004': { name: 'Command and Scripting Interpreter: Unix Shell', tactic: 'Execution' },
  'T1059.001': { name: 'Command and Scripting Interpreter: PowerShell', tactic: 'Execution' },
  T1105: { name: 'Ingress Tool Transfer', tactic: 'Command and Control' },
  'T1071.001': { name: 'Application Layer Protocol: Web Protocols', tactic: 'Command and Control' },
  'T1110.004': { name: 'Brute Force: Credential Stuffing', tactic: 'Credential Access' },
  'T1566.001': { name: 'Phishing: Spearphishing Attachment', tactic: 'Initial Access' },
  T1486: { name: 'Data Encrypted for Impact', tactic: 'Impact' },
  T1046: { name: 'Network Service Discovery', tactic: 'Discovery' },
  'T1003.001': { name: 'OS Credential Dumping: LSASS Memory', tactic: 'Credential Access' },
  'T1505.003': { name: 'Server Software Component: Web Shell', tactic: 'Persistence' },
  'T1218.011': { name: 'System Binary Proxy Execution: Rundll32', tactic: 'Defense Evasion' },
  'T1027': { name: 'Obfuscated Files or Information', tactic: 'Defense Evasion' },
};
