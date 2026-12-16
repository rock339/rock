import test from 'node:test';
import assert from 'node:assert/strict';
import {
  formatNumber,
  formatBytes,
  formatUptime,
  formatTime,
  shortHash,
  truncate,
  validateAuthSettings,
  validateGroups,
  validateUpstreams,
  levelClass,
  qtypeName,
  apiErrorText,
  humanDuration,
} from '../assets/js/lib.js';

test('formatNumber adds thousands separators', () => {
  assert.equal(formatNumber(0), '0');
  assert.equal(formatNumber(1234567), '1,234,567');
  assert.equal(formatNumber('42'), '42');
  assert.equal(formatNumber(null), '0');
  assert.equal(formatNumber(Number.NaN), '0');
});

test('formatBytes uses binary units', () => {
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(1023), '1023 B');
  assert.equal(formatBytes(1024), '1.0 KiB');
  assert.equal(formatBytes(1536), '1.5 KiB');
  assert.equal(formatBytes(5 * 1024 * 1024), '5.0 MiB');
  assert.equal(formatBytes(-1), '0 B');
});

test('formatUptime renders d/h/m/s', () => {
  assert.equal(formatUptime(0), '0s');
  assert.equal(formatUptime(65), '1m 5s');
  assert.equal(formatUptime(3661), '1h 1m 1s');
  assert.equal(formatUptime(90061), '1d 1h 1m');
});

test('formatTime handles empty values', () => {
  assert.equal(formatTime(0), '-');
  assert.equal(formatTime(null), '-');
  assert.match(formatTime(1700000000), /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
});

test('shortHash and truncate', () => {
  assert.equal(shortHash('0123456789abcdef'), '0123456789ab');
  assert.equal(shortHash(''), '-');
  assert.equal(truncate('abcdefghij', 5), 'abcd…');
  assert.equal(truncate('abc', 5), 'abc');
});

test('validateAuthSettings enforces documented bounds', () => {
  assert.deepEqual(validateAuthSettings({ login_max_failures: 5, lockout_seconds: 300, session_ttl_hours: 12 }), []);
  assert.equal(validateAuthSettings({ login_max_failures: 0, lockout_seconds: 300, session_ttl_hours: 12 }).length, 1);
  assert.equal(validateAuthSettings({ login_max_failures: 5, lockout_seconds: -1, session_ttl_hours: 12 }).length, 1);
  assert.equal(validateAuthSettings({ login_max_failures: 5, lockout_seconds: 300, session_ttl_hours: 721 }).length, 1);
  assert.equal(validateAuthSettings({ login_max_failures: 1.5, lockout_seconds: 300, session_ttl_hours: 12 }).length, 1);
});

test('validateGroups rejects duplicates, bad policies and empty members', () => {
  assert.deepEqual(validateGroups([{ name: 'proxy', policy: 'min', members: ['a'] }]), []);
  assert.deepEqual(validateGroups([{ name: 'proxy', policy: 'min_avg10', members: ['a'] }]), []);
  assert.equal(validateGroups([{ name: 'proxy', policy: 'min', members: ['a'] }, { name: 'proxy', policy: 'fixed', members: ['b'] }]).length, 1);
  assert.equal(validateGroups([{ name: 'proxy', policy: 'nope', members: ['a'] }]).length, 1);
  assert.equal(validateGroups([{ name: 'proxy', policy: 'min', members: [] }]).length, 1);
  assert.equal(validateGroups([{ name: 'bad name', policy: 'min', members: ['a'] }]).length, 1);
});

test('validateUpstreams checks schemes and names', () => {
  assert.deepEqual(validateUpstreams({ up: 'udp://1.1.1.1:53' }), []);
  assert.deepEqual(validateUpstreams({ up: 'tls://dns.google:853' }), []);
  assert.equal(validateUpstreams({}).length, 1);
  assert.equal(validateUpstreams({ up: 'gopher://x' }).length, 1);
  assert.equal(validateUpstreams({ 'bad name': 'udp://1.1.1.1' }).length, 1);
});

test('levelClass maps severities', () => {
  assert.equal(levelClass('error'), 'level-error');
  assert.equal(levelClass('warn'), 'level-warn');
  assert.equal(levelClass('debug'), 'level-debug');
  assert.equal(levelClass('info'), 'level-info');
  assert.equal(levelClass(''), 'level-info');
});

test('qtypeName maps record numbers', () => {
  assert.equal(qtypeName(1), 'A');
  assert.equal(qtypeName(28), 'AAAA');
  assert.equal(qtypeName(65), 'HTTPS');
  assert.equal(qtypeName(999), '999');
});

test('apiErrorText renders code and message', () => {
  assert.equal(apiErrorText({ code: 'validation_failed', message: 'bad' }), '[validation_failed] bad');
  assert.equal(apiErrorText({ message: 'bad' }), 'bad');
  assert.equal(apiErrorText(null), '未知错误');
});

test('humanDuration', () => {
  assert.equal(humanDuration(30), '30 秒');
  assert.equal(humanDuration(120), '2 分');
  assert.equal(humanDuration(7200), '2 小时');
  assert.equal(humanDuration(172800), '2 天');
});
