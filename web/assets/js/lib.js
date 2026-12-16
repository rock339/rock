// Pure helpers shared by the rock console and its node tests.
// No DOM or Vue dependency so `node --test` can run this file.

export function formatNumber(n) {
  if (n === null || n === undefined || Number.isNaN(Number(n))) return '0';
  return String(Math.trunc(Number(n))).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

export function formatBytes(n) {
  const v = Number(n);
  if (!Number.isFinite(v) || v < 0) return '0 B';
  if (v < 1024) return `${Math.trunc(v)} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let value = v / 1024;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i += 1;
  }
  return `${value.toFixed(value >= 100 ? 0 : 1)} ${units[i]}`;
}

export function formatUptime(totalSeconds) {
  const s = Math.max(0, Math.trunc(Number(totalSeconds) || 0));
  const days = Math.floor(s / 86400);
  const hours = Math.floor((s % 86400) / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m ${secs}s`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

function pad2(n) {
  return String(n).padStart(2, '0');
}

export function formatTime(unixSeconds) {
  const v = Number(unixSeconds);
  if (!Number.isFinite(v) || v <= 0) return '-';
  const d = new Date(v * 1000);
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ` +
    `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

export function shortHash(hash) {
  const s = String(hash || '');
  return s.length > 12 ? s.slice(0, 12) : s || '-';
}

export function truncate(text, max) {
  const s = String(text ?? '');
  const n = Math.max(1, Number(max) || 32);
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

const POLICIES = ['select', 'fixed', 'min', 'min_avg10', 'min_moving_avg', 'random'];
const NAME_RE = /^[a-zA-Z0-9_.-]{1,64}$/;
const UPSTREAM_SCHEMES = ['udp', 'tcp', 'tcp+udp', 'udp+tcp', 'tls', 'https'];

export function validateAuthSettings(auth) {
  const errors = [];
  const v = auth || {};
  if (!Number.isInteger(v.login_max_failures) || v.login_max_failures < 1 || v.login_max_failures > 100) {
    errors.push('登录失败阈值需为 1-100 的整数');
  }
  if (!Number.isInteger(v.lockout_seconds) || v.lockout_seconds < 0 || v.lockout_seconds > 86400) {
    errors.push('锁定时长需为 0-86400 秒');
  }
  if (!Number.isInteger(v.session_ttl_hours) || v.session_ttl_hours < 1 || v.session_ttl_hours > 720) {
    errors.push('会话有效期需为 1-720 小时');
  }
  return errors;
}

export function validateGroups(groups) {
  const errors = [];
  const seen = new Set();
  (groups || []).forEach((g, i) => {
    const label = `第 ${i + 1} 组`;
    if (!NAME_RE.test(g.name || '')) errors.push(`${label}：名称需匹配 [a-zA-Z0-9_.-]{1,64}`);
    if (seen.has(g.name)) errors.push(`${label}：组名 ${g.name} 重复`);
    seen.add(g.name);
    if (!POLICIES.includes(g.policy)) errors.push(`${label}：策略必须是 ${POLICIES.join('/')}`);
    const members = (g.members || []).map((m) => String(m).trim()).filter(Boolean);
    if (members.length === 0) errors.push(`${label}：至少需要一个成员`);
  });
  return errors;
}

export function validateUpstreams(upstreams) {
  const errors = [];
  const entries = Object.entries(upstreams || {});
  if (entries.length === 0) errors.push('至少需要一个 DNS 上游');
  entries.forEach(([name, url]) => {
    if (!NAME_RE.test(name)) errors.push(`上游名 ${name} 不合法`);
    const scheme = String(url || '').split('://')[0];
    if (!UPSTREAM_SCHEMES.includes(scheme)) {
      errors.push(`上游 ${name} 的协议必须是 ${UPSTREAM_SCHEMES.join('/')}`);
    }
    if (!String(url || '').includes('://')) {
      errors.push(`上游 ${name} 缺少 URL`);
    }
  });
  return errors;
}

export function levelClass(level) {
  switch (String(level || '').toLowerCase()) {
    case 'error':
    case 'fatal':
      return 'level-error';
    case 'warn':
    case 'warning':
      return 'level-warn';
    case 'debug':
      return 'level-debug';
    default:
      return 'level-info';
  }
}

export function qtypeName(t) {
  const map = { 1: 'A', 28: 'AAAA', 5: 'CNAME', 65: 'HTTPS', 16: 'TXT', 15: 'MX', 2: 'NS', 6: 'SOA', 12: 'PTR', 33: 'SRV', 255: 'ANY' };
  return map[Number(t)] || String(t ?? '');
}

export function apiErrorText(err) {
  if (!err) return '未知错误';
  if (err.code || err.message) {
    const code = err.code ? `[${err.code}] ` : '';
    return `${code}${err.message || ''}`.trim();
  }
  return String(err);
}

export function humanDuration(seconds) {
  const s = Math.max(0, Math.trunc(Number(seconds) || 0));
  if (s < 60) return `${s} 秒`;
  if (s < 3600) return `${Math.floor(s / 60)} 分`;
  if (s < 86400) return `${Math.floor(s / 3600)} 小时`;
  return `${Math.floor(s / 86400)} 天`;
}

export const SETTINGS_POLICIES = POLICIES;
