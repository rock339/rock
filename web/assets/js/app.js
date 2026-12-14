import { api, setCSRF, onUnauthorized, ApiError } from './api.js';
import {
  formatBytes, formatNumber, formatTime, formatUptime, shortHash, truncate,
  validateAuthSettings, validateGroups, validateUpstreams, levelClass,
  qtypeName, apiErrorText, SETTINGS_POLICIES,
} from './lib.js';

const { createApp, reactive, ref, computed, onMounted, onUnmounted, watch } = Vue;

const state = reactive({
  boot: 'loading',
  discovery: null,
  me: null,
  caps: {},
  route: 'overview',
  toast: null,
});

const NAV = [
  { id: 'overview', label: '概览' },
  { id: 'connections', label: '连接' },
  { id: 'dns', label: 'DNS' },
  { id: 'rules', label: '规则' },
  { id: 'logs', label: '日志' },
  { id: 'audit', label: '审计' },
  { id: 'settings', label: '设置' },
  { id: 'account', label: '账户' },
];

let toastTimer = null;
function toast(text, kind = 'info') {
  state.toast = { text, kind };
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { state.toast = null; }, 4500);
}
function fail(err) {
  toast(apiErrorText(err), 'error');
}

async function loadCaps() {
  try {
    state.caps = await api.get('/api/v1/capabilities');
  } catch (err) {
    state.caps = {};
  }
}

async function boot() {
  try {
    state.discovery = await api.get('/api');
    if (state.discovery.auth && state.discovery.auth.setup_required) {
      state.boot = 'setup';
      return;
    }
    state.me = await api.get('/api/v1/auth/me');
    setCSRF(state.me.csrf || '');
    await loadCaps();
    state.boot = 'ready';
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      state.boot = 'login';
      return;
    }
    toast(apiErrorText(err), 'error');
    state.boot = 'login';
  }
}

async function completeLogin(payload) {
  setCSRF(payload.csrf || '');
  state.me = await api.get('/api/v1/auth/me');
  await loadCaps();
  state.boot = 'ready';
  if (!location.hash || location.hash === '#/' || location.hash === '#') {
    location.hash = '#/overview';
  }
}

async function logout() {
  try {
    await api.post('/api/v1/auth/logout');
  } catch (err) {
    if (!(err instanceof ApiError) || err.status !== 401) fail(err);
  }
  setCSRF('');
  state.me = null;
  state.boot = 'login';
}

onUnauthorized(() => {
  if (state.boot === 'ready') {
    state.boot = 'login';
    state.me = null;
  }
});

const LoginScreen = {
  template: `
  <div class="auth-shell">
    <form class="auth-card" @submit.prevent="submit">
      <div class="brand"><strong>rock</strong><span>透明分流控制台</span></div>
      <h1>登录</h1>
      <p class="sub">使用管理员账户登录。首次部署请先在服务器本机完成初始化。</p>
      <label>用户名
        <input class="input" v-model.trim="username" autocomplete="username" required>
      </label>
      <label>密码
        <input class="input" type="password" v-model="password" autocomplete="current-password" required>
      </label>
      <p v-if="error" class="error-text">{{ error }}</p>
      <div class="btn-row">
        <button class="btn primary" type="submit" :disabled="busy">登录</button>
        <button class="btn ghost" type="button" @click="recovering = !recovering">
          {{ recovering ? '返回登录' : '使用恢复码重置' }}
        </button>
      </div>
      <div v-if="recovering" class="card">
        <h3>找回密码</h3>
        <label>用户名
          <input class="input" v-model.trim="recoverUser" autocomplete="username">
        </label>
        <label>恢复码
          <input class="input" v-model.trim="recoverCode" autocomplete="one-time-code" placeholder="XXXX-XXXX-XXXX-XXXX">
        </label>
        <label>新密码
          <input class="input" type="password" v-model="recoverPassword" autocomplete="new-password">
        </label>
        <button class="btn" type="button" :disabled="busy" @click="recover">重置密码</button>
        <div v-if="recovered" class="card">
          <p class="small">新的恢复码（仅显示一次）：</p>
          <div class="code-box">{{ recovered }}</div>
        </div>
      </div>
    </form>
  </div>`,
  setup() {
    const username = ref('');
    const password = ref('');
    const busy = ref(false);
    const error = ref('');
    const recovering = ref(false);
    const recoverUser = ref('');
    const recoverCode = ref('');
    const recoverPassword = ref('');
    const recovered = ref('');

    async function submit() {
      busy.value = true;
      error.value = '';
      try {
        const payload = await api.post('/api/v1/auth/login', { username: username.value, password: password.value });
        await completeLogin(payload);
      } catch (err) {
        error.value = apiErrorText(err);
      } finally {
        busy.value = false;
      }
    }
    async function recover() {
      busy.value = true;
      error.value = '';
      try {
        const payload = await api.post('/api/v1/auth/recover', {
          username: recoverUser.value,
          recovery_code: recoverCode.value,
          new_password: recoverPassword.value,
        });
        recovered.value = payload.recovery_code;
        toast('密码已重置，请使用新密码登录', 'ok');
      } catch (err) {
        error.value = apiErrorText(err);
      } finally {
        busy.value = false;
      }
    }
    return { username, password, busy, error, recovering, recoverUser, recoverCode, recoverPassword, recovered, submit, recover };
  },
};

const SetupScreen = {
  template: `
  <div class="auth-shell">
    <form class="auth-card" @submit.prevent="submit" v-if="!result">
      <div class="brand"><strong>rock</strong><span>首次启动初始化</span></div>
      <h1>创建管理员</h1>
      <p class="sub">初始化只能在服务器本机或内网地址完成。密码至少 8 个字符。</p>
      <label>用户名
        <input class="input" v-model.trim="username" autocomplete="username" required>
      </label>
      <label>密码
        <input class="input" type="password" v-model="password" autocomplete="new-password" required>
      </label>
      <label>确认密码
        <input class="input" type="password" v-model="confirm" autocomplete="new-password" required>
      </label>
      <p v-if="error" class="error-text">{{ error }}</p>
      <button class="btn primary" type="submit" :disabled="busy">初始化并登录</button>
    </form>
    <div class="auth-card" v-else>
      <h2>保存恢复码</h2>
      <p class="sub">恢复码只显示这一次，用于忘记密码时重置。请存放在安全位置。</p>
      <div class="code-box">{{ result.recovery_code }}</div>
      <div class="btn-row">
        <button class="btn primary" type="button" @click="finish">我已保存，进入控制台</button>
      </div>
    </div>
  </div>`,
  setup() {
    const username = ref('admin');
    const password = ref('');
    const confirm = ref('');
    const busy = ref(false);
    const error = ref('');
    const result = ref(null);

    async function submit() {
      error.value = '';
      if (password.value !== confirm.value) {
        error.value = '两次输入的密码不一致';
        return;
      }
      busy.value = true;
      try {
        result.value = await api.post('/api/v1/auth/setup', { username: username.value, password: password.value });
      } catch (err) {
        error.value = apiErrorText(err);
      } finally {
        busy.value = false;
      }
    }
    async function finish() {
      const payload = result.value;
      await completeLogin({ csrf: payload.csrf });
      state.discovery = await api.get('/api');
    }
    return { username, password, confirm, busy, error, result, submit, finish };
  },
};

const Overview = {
  template: `
  <div class="content">
    <div class="page-head">
      <div><h1>概览</h1><p class="sub">运行状态与最近事件</p></div>
      <button class="btn" @click="load" :disabled="loading">刷新</button>
    </div>
    <div v-if="error" class="card"><p class="error-text">{{ error }}</p></div>
    <div class="grid">
      <div class="card stat"><span class="label">状态</span>
        <span class="value small-value"><span class="badge ok">{{ health.status || '-' }}</span></span>
        <span class="muted small">{{ health.datapath || '-' }}</span>
      </div>
      <div class="card stat"><span class="label">运行时长</span>
        <span class="value num">{{ uptime }}</span>
        <span class="muted small">版本 {{ runtime.version || health.version || '-' }}</span>
      </div>
      <div class="card stat"><span class="label">配置版本</span>
        <span class="value small-value mono">{{ shortHash(health.revision) }}</span>
        <span class="muted small">generation {{ runtime.generation || 0 }}</span>
      </div>
      <div class="card stat"><span class="label">DNS 缓存</span>
        <span class="value num">{{ formatNumber(runtime.dns_cache_entries || 0) }}</span>
        <span class="muted small">{{ upstreamCount }} 个上游</span>
      </div>
      <div class="card stat"><span class="label">Goroutines</span>
        <span class="value num">{{ formatNumber(memory.goroutines || 0) }}</span>
        <span class="muted small">heap {{ formatBytes(memory.heap_alloc_bytes) }}</span>
      </div>
      <div class="card stat"><span class="label">进程内存</span>
        <span class="value num">{{ formatBytes(memory.alloc_bytes) }}</span>
        <span class="muted small">sys {{ formatBytes(memory.sys_bytes) }}</span>
      </div>
    </div>
    <div class="grid-2">
      <div class="card">
        <div class="card-head"><h2>出站与组</h2><span class="badge">{{ outbounds.length }}</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>名称</th><th>类型</th><th>策略</th><th>成员</th></tr></thead>
            <tbody>
              <tr v-for="o in outbounds" :key="o.kind + o.name">
                <td class="mono">{{ o.name }}</td>
                <td>{{ o.kind }}</td>
                <td>{{ o.policy || '-' }}</td>
                <td class="wrap">{{ (o.members || []).join(', ') || '-' }}</td>
              </tr>
              <tr v-if="outbounds.length === 0"><td colspan="4" class="empty">没有出站信息</td></tr>
            </tbody>
          </table>
        </div>
      </div>
      <div class="card">
        <div class="card-head"><h2>最近审计</h2><a href="#/audit" class="btn ghost">全部</a></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>时间</th><th>操作</th><th>对象</th></tr></thead>
            <tbody>
              <tr v-for="a in audit" :key="a.id">
                <td class="num">{{ time(a.ts) }}</td>
                <td class="mono">{{ a.action }}</td>
                <td class="wrap">{{ a.target || '-' }}</td>
              </tr>
              <tr v-if="audit.length === 0"><td colspan="3" class="empty">没有审计记录</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  </div>`,
  setup() {
    const health = ref({});
    const runtime = ref({});
    const memory = ref({});
    const outbounds = ref([]);
    const audit = ref([]);
    const loading = ref(false);
    const error = ref('');
    const uptime = computed(() => formatUptime(health.value.uptime_seconds));
    const upstreamCount = computed(() => (runtime.value.dns_upstreams || []).length);

    async function load() {
      loading.value = true;
      error.value = '';
      try {
        const [h, r, m, o, a] = await Promise.all([
          api.get('/api/v1/health'),
          api.get('/api/v1/runtime'),
          api.get('/api/v1/runtime/memory'),
          api.get('/api/v1/runtime/outbounds'),
          api.get('/api/v1/audit?limit=6'),
        ]);
        health.value = h;
        runtime.value = r;
        memory.value = m;
        outbounds.value = o.items || [];
        audit.value = a.items || [];
      } catch (err) {
        error.value = apiErrorText(err);
      } finally {
        loading.value = false;
      }
    }
    onMounted(load);
    return { health, runtime, memory, outbounds, audit, loading, error, uptime, upstreamCount, load, time: formatTime, shortHash, formatNumber, formatBytes, formatUptime };
  },
};

const Connections = {
  template: `
  <div class="content">
    <div class="page-head">
      <div><h1>连接</h1><p class="sub">当前转发连接（datapath 提供时可用）</p></div>
      <button class="btn" @click="load" :disabled="loading">刷新</button>
    </div>
    <div v-if="unsupported" class="card"><p class="muted">当前版本没有连接跟踪接口，这里会在 datapath 提供连接表后显示数据。</p></div>
    <div v-else class="card">
      <div class="table-wrap">
        <table>
          <thead><tr><th>ID</th><th>协议</th><th>来源</th><th>目的</th><th>出站</th><th>状态</th><th>字节</th><th></th></tr></thead>
          <tbody>
            <tr v-for="c in items" :key="c.id">
              <td class="mono">{{ truncate(c.id, 16) }}</td>
              <td>{{ c.proto || '-' }}</td>
              <td class="mono">{{ c.src || '-' }}</td>
              <td class="mono">{{ c.dst || '-' }}</td>
              <td>{{ c.outbound || '-' }}</td>
              <td>{{ c.state || '-' }}</td>
              <td class="num">{{ formatNumber(c.bytes || 0) }}</td>
              <td><button class="btn danger" @click="closeConn(c)" :disabled="!c.id">关闭</button></td>
            </tr>
            <tr v-if="items.length === 0"><td colspan="8" class="empty">没有活动连接</td></tr>
          </tbody>
        </table>
      </div>
      <div class="btn-row">
        <button class="btn" v-if="next" @click="more">加载更多</button>
      </div>
    </div>
  </div>`,
  setup() {
    const items = ref([]);
    const next = ref('');
    const unsupported = ref(false);
    const loading = ref(false);
    async function fetchPage(cursor) {
      loading.value = true;
      try {
        const q = cursor ? '?cursor=' + encodeURIComponent(cursor) : '';
        const page = await api.get('/api/v1/connections' + q);
        items.value = cursor ? items.value.concat(page.items || []) : (page.items || []);
        next.value = page.next_cursor || '';
      } catch (err) {
        if (err instanceof ApiError && err.code === 'capability_not_supported') {
          unsupported.value = true;
        } else {
          fail(err);
        }
      } finally {
        loading.value = false;
      }
    }
    function load() { fetchPage(''); }
    function more() { fetchPage(next.value); }
    async function closeConn(c) {
      try {
        await api.del('/api/v1/connections/' + encodeURIComponent(c.id));
        toast('连接已关闭', 'ok');
        load();
      } catch (err) {
        fail(err);
      }
    }
    onMounted(load);
    return { items, next, unsupported, loading, load, more, closeConn, truncate, formatNumber };
  },
};

const DNSView = {
  template: `
  <div class="content">
    <div class="page-head">
      <div><h1>DNS</h1><p class="sub">上游、缓存与查询测试</p></div>
      <div class="btn-row">
        <button class="btn" @click="load" :disabled="loading">刷新</button>
        <button class="btn danger" @click="flush" :disabled="loading">清空缓存</button>
      </div>
    </div>
    <div v-if="error" class="card"><p class="error-text">{{ error }}</p></div>
    <div class="grid-2">
      <div class="card">
        <div class="card-head"><h2>上游</h2><span class="badge">{{ upstreams.length }}</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>名称</th><th>协议</th><th>地址</th><th>健康</th></tr></thead>
            <tbody>
              <tr v-for="u in upstreams" :key="u.name">
                <td class="mono">{{ u.name }}</td>
                <td>{{ u.scheme }}</td>
                <td class="mono wrap">{{ u.url }}</td>
                <td><span class="badge warn">{{ u.health }}</span></td>
              </tr>
              <tr v-if="upstreams.length === 0"><td colspan="4" class="empty">没有上游</td></tr>
            </tbody>
          </table>
        </div>
      </div>
      <div class="card">
        <h2>查询测试</h2>
        <form class="form-grid" @submit.prevent="query">
          <label>域名<input class="input" v-model.trim="qname" placeholder="example.com" required></label>
          <label>类型
            <select class="select" v-model="qtype">
              <option>A</option><option>AAAA</option><option>CNAME</option><option>HTTPS</option><option>TXT</option>
            </select>
          </label>
          <label>上游（可选）
            <select class="select" v-model="qupstream">
              <option value="">按路由</option>
              <option v-for="u in upstreams" :key="u.name" :value="u.name">{{ u.name }}</option>
            </select>
          </label>
          <div class="btn-row"><button class="btn primary" type="submit" :disabled="querying">查询</button></div>
        </form>
        <div v-if="result" class="card">
          <p class="small muted">rcode {{ result.rcode }} · 上游 {{ result.upstream }}</p>
          <ul class="small mono">
            <li v-for="(a, i) in result.answers" :key="i">{{ a }}</li>
            <li v-if="result.answers.length === 0">无应答记录</li>
          </ul>
        </div>
      </div>
    </div>
    <div class="card">
      <div class="card-head"><h2>缓存</h2><span class="badge">{{ cacheCount }}</span></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>域名</th><th>类型</th><th>IP</th><th>剩余 TTL</th><th>过期时间</th></tr></thead>
          <tbody>
            <tr v-for="c in cache" :key="c.name + c.qtype">
              <td class="mono wrap">{{ c.name }}</td>
              <td>{{ c.type }}</td>
              <td class="mono wrap">{{ (c.ips || []).join(', ') || '-' }}</td>
              <td class="num">{{ c.ttl_left }}s</td>
              <td class="num">{{ time(c.expires_at) }}</td>
            </tr>
            <tr v-if="cache.length === 0"><td colspan="5" class="empty">缓存为空</td></tr>
          </tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <div class="card-head"><h2>最近查询</h2><button class="btn ghost" @click="loadLog">刷新</button></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>时间</th><th>域名</th><th>类型</th><th>上游</th><th>缓存</th><th>耗时</th><th>错误</th></tr></thead>
          <tbody>
            <tr v-for="(e, i) in logs" :key="i">
              <td class="num">{{ time(e.time) }}</td>
              <td class="mono wrap">{{ e.name }}</td>
              <td>{{ qtypeName(e.qtype) }}</td>
              <td>{{ e.upstream || '-' }}</td>
              <td>{{ e.cached ? '命中' : (e.stale ? 'stale' : '回源') }}</td>
              <td class="num">{{ Math.round((e.duration_ns || 0) / 1000) }}µs</td>
              <td class="wrap">{{ e.error || '-' }}</td>
            </tr>
            <tr v-if="logs.length === 0"><td colspan="7" class="empty">没有查询记录</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>`,
  setup() {
    const upstreams = ref([]);
    const cache = ref([]);
    const cacheCount = ref(0);
    const logs = ref([]);
    const qname = ref('');
    const qtype = ref('A');
    const qupstream = ref('');
    const result = ref(null);
    const loading = ref(false);
    const querying = ref(false);
    const error = ref('');

    async function load() {
      loading.value = true;
      error.value = '';
      try {
        const [u, c] = await Promise.all([
          api.get('/api/v1/dns/upstreams'),
          api.get('/api/v1/dns/cache?limit=200'),
        ]);
        upstreams.value = u.items || [];
        cache.value = c.items || [];
        cacheCount.value = c.count || 0;
        await loadLog();
      } catch (err) {
        error.value = apiErrorText(err);
      } finally {
        loading.value = false;
      }
    }
    async function loadLog() {
      try {
        const r = await api.get('/api/v1/dns/log?limit=100');
        logs.value = (r.items || []).slice().reverse();
      } catch (err) {
        if (!(err instanceof ApiError) || err.code !== 'capability_not_supported') fail(err);
      }
    }
    async function query() {
      querying.value = true;
      try {
        const body = { name: qname.value, type: qtype.value };
        if (qupstream.value) body.upstream = qupstream.value;
        result.value = await api.post('/api/v1/dns/query', body);
        await loadLog();
      } catch (err) {
        fail(err);
      } finally {
        querying.value = false;
      }
    }
    async function flush() {
      try {
        const r = await api.del('/api/v1/dns/cache');
        toast('已清空 ' + r.flushed + ' 条缓存', 'ok');
        await load();
      } catch (err) {
        fail(err);
      }
    }
    onMounted(load);
    return { upstreams, cache, cacheCount, logs, qname, qtype, qupstream, result, loading, querying, error, load, loadLog, query, flush, time: formatTime, qtypeName };
  },
};

const RulesView = {
  template: `
  <div class="content">
    <div class="page-head">
      <div><h1>规则</h1><p class="sub">编译后的匹配集、LPM 与域名位图</p></div>
      <button class="btn" @click="load" :disabled="loading">刷新</button>
    </div>
    <div v-if="error" class="card"><p class="error-text">{{ error }}</p></div>
    <div class="grid">
      <div class="card stat"><span class="label">匹配集</span><span class="value num">{{ data.rule_count || 0 }}</span></div>
      <div class="card stat"><span class="label">LPM 前缀</span><span class="value num">{{ data.prefix_count || 0 }}</span></div>
      <div class="card stat"><span class="label">域名位图</span><span class="value num">{{ (data.domains || []).length }}</span></div>
      <div class="card stat"><span class="label">配置版本</span><span class="value small-value mono">{{ shortHash(data.revision) }}</span></div>
    </div>
    <div v-if="(data.warnings || []).length" class="card">
      <h2>警告</h2>
      <p v-for="(w, i) in data.warnings" :key="i" class="small">{{ w }}</p>
    </div>
    <div class="card">
      <div class="card-head"><h2>匹配集</h2></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>#</th><th>类型</th><th>目标</th><th>端口</th><th>前缀/域名</th></tr></thead>
          <tbody>
            <tr v-for="r in data.rules" :key="r.index">
              <td class="num">{{ r.index }}</td>
              <td class="mono">{{ (r.negate ? '!' : '') + r.type }}</td>
              <td>{{ r.outbound }}</td>
              <td class="mono">{{ r.ports || r.mask || '-' }}</td>
              <td class="mono wrap">{{ detail(r) }}</td>
            </tr>
            <tr v-if="(data.rules || []).length === 0"><td colspan="5" class="empty">没有匹配集</td></tr>
          </tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <h2>路由模拟</h2>
      <p class="small muted">只做策略计算，不发起连接。</p>
      <form class="form-grid" @submit.prevent="trace">
        <label>源 IP<input class="input" v-model.trim="form.sip" placeholder="192.168.1.10" required></label>
        <label>目的 IP<input class="input" v-model.trim="form.dip" placeholder="1.1.1.1" required></label>
        <label>源端口<input class="input num" type="number" min="0" max="65535" v-model.number="form.sport"></label>
        <label>目的端口<input class="input num" type="number" min="0" max="65535" v-model.number="form.dport"></label>
        <label>协议
          <select class="select" v-model="form.proto"><option value="tcp">tcp</option><option value="udp">udp</option></select>
        </label>
        <div class="btn-row"><button class="btn primary" type="submit">计算</button></div>
      </form>
      <div v-if="result" class="card">
        <p class="small">matched: <span class="mono">{{ result.matched }}</span> · outbound: <span class="mono">{{ result.outbound || 'none' }}</span> · rule {{ result.rule_index }}</p>
        <p v-if="result.mark" class="small muted">mark {{ result.mark }}</p>
      </div>
    </div>
  </div>`,
  setup() {
    const data = ref({});
    const loading = ref(false);
    const error = ref('');
    const result = ref(null);
    const form = reactive({ sip: '192.168.1.10', dip: '1.1.1.1', sport: 12345, dport: 443, proto: 'tcp' });

    async function load() {
      loading.value = true;
      error.value = '';
      try {
        data.value = await api.get('/api/v1/rules');
      } catch (err) {
        error.value = apiErrorText(err);
      } finally {
        loading.value = false;
      }
    }
    function detail(r) {
      if (r.prefixes && r.prefixes.length) return r.prefixes.join(', ');
      if (r.domains && r.domains.length) return r.domains.map((d) => d.kind + ':' + d.value).join(', ');
      return '-';
    }
    async function trace() {
      try {
        result.value = await api.post('/api/v1/routing/trace', form);
      } catch (err) {
        fail(err);
      }
    }
    onMounted(load);
    return { data, loading, error, result, form, load, detail, trace, shortHash };
  },
};

const LogsView = {
  template: `
  <div class="content">
    <div class="page-head">
      <div><h1>日志</h1><p class="sub">进程日志的 SSE 实时流</p></div>
      <div class="btn-row">
        <label class="check"><input type="checkbox" v-model="paused"> 暂停滚动</label>
        <button class="btn ghost" @click="clear">清空</button>
      </div>
    </div>
    <div class="card">
      <div class="inline">
        <label class="check">级别
          <select class="select" v-model="level">
            <option value="">全部</option><option value="info">info</option><option value="warn">warn</option><option value="error">error</option>
          </select>
        </label>
        <span class="badge">{{ entries.length }} 条</span>
        <span class="badge" :class="connected ? 'ok' : 'warn'">{{ connected ? '已连接' : '未连接' }}</span>
      </div>
      <div class="log-list" ref="box">
        <div class="log-line" v-for="(e, i) in entries" :key="i">
          <span class="num">{{ time(e.time) }}</span>
          <span :class="levelClass(e.level)">{{ e.level }}</span>
          <span class="msg">{{ e.message }}</span>
        </div>
        <div v-if="entries.length === 0" class="empty">等待日志…</div>
      </div>
    </div>
  </div>`,
  setup() {
    const entries = ref([]);
    const paused = ref(false);
    const level = ref('');
    const connected = ref(false);
    let source = null;
    let stopped = false;
    let retry = null;

    function connect() {
      if (stopped) return;
      if (source) source.close();
      const url = '/api/v1/logs' + (level.value ? '?level=' + encodeURIComponent(level.value) : '');
      source = new EventSource(url);
      source.onopen = () => { connected.value = true; };
      source.addEventListener('log', (ev) => {
        if (paused.value) return;
        try {
          entries.value.push(JSON.parse(ev.data));
        } catch {
          return;
        }
        if (entries.value.length > 500) entries.value.splice(0, entries.value.length - 500);
      });
      source.onerror = () => {
        connected.value = false;
        source.close();
        source = null;
        if (!stopped) retry = setTimeout(connect, 3000);
      };
    }
    function clear() { entries.value = []; }
    watch(level, connect);
    onMounted(connect);
    onUnmounted(() => {
      stopped = true;
      if (retry) clearTimeout(retry);
      if (source) source.close();
    });
    return { entries, paused, level, connected, clear, time: formatTime, levelClass };
  },
};

const AuditView = {
  template: `
  <div class="content">
    <div class="page-head">
      <div><h1>审计</h1><p class="sub">登录、设置与配置变更记录</p></div>
      <div class="btn-row">
        <input class="input" v-model.trim="filter" placeholder="按 action 过滤" @keyup.enter="load">
        <button class="btn" @click="load" :disabled="loading">查询</button>
      </div>
    </div>
    <div class="card">
      <div class="table-wrap">
        <table>
          <thead><tr><th>#</th><th>时间</th><th>操作者</th><th>动作</th><th>对象</th><th>详情</th><th>来源</th></tr></thead>
          <tbody>
            <tr v-for="a in items" :key="a.id">
              <td class="num">{{ a.id }}</td>
              <td class="num">{{ time(a.ts) }}</td>
              <td class="mono">{{ a.actor }}</td>
              <td class="mono">{{ a.action }}</td>
              <td class="wrap">{{ a.target }}</td>
              <td class="wrap">{{ a.detail }}</td>
              <td class="mono">{{ a.ip }}</td>
            </tr>
            <tr v-if="items.length === 0"><td colspan="7" class="empty">没有记录</td></tr>
          </tbody>
        </table>
      </div>
      <div class="btn-row">
        <button class="btn" v-if="next" @click="more" :disabled="loading">加载更多</button>
        <span class="muted small" v-if="!next">已到末尾</span>
      </div>
    </div>
  </div>`,
  setup() {
    const items = ref([]);
    const next = ref('');
    const filter = ref('');
    const loading = ref(false);
    async function fetchPage(cursor) {
      loading.value = true;
      try {
        const params = new URLSearchParams({ limit: '50' });
        if (filter.value) params.set('action', filter.value);
        if (cursor) params.set('before', cursor);
        const page = await api.get('/api/v1/audit?' + params.toString());
        items.value = cursor ? items.value.concat(page.items || []) : (page.items || []);
        next.value = page.next_cursor || '';
      } catch (err) {
        fail(err);
      } finally {
        loading.value = false;
      }
    }
    function load() { fetchPage(''); }
    function more() { fetchPage(next.value); }
    onMounted(load);
    return { items, next, filter, loading, load, more, time: formatTime };
  },
};

const SettingsView = {
  template: `
  <div class="content">
    <div class="page-head">
      <div><h1>设置</h1><p class="sub">登录阈值、DNS 上游、出站组与配置源</p></div>
      <button class="btn" @click="load" :disabled="loading">重新加载</button>
    </div>
    <div v-if="errors.length" class="card"><p v-for="(e, i) in errors" :key="i" class="error-text">{{ e }}</p></div>
    <div class="card">
      <h2>登录与会话</h2>
      <div class="form-grid">
        <label>失败阈值
          <input class="input num" type="number" min="1" max="100" v-model.number="auth.login_max_failures">
        </label>
        <label>锁定时长（秒）
          <input class="input num" type="number" min="0" max="86400" v-model.number="auth.lockout_seconds">
        </label>
        <label>会话有效期（小时）
          <input class="input num" type="number" min="1" max="720" v-model.number="auth.session_ttl_hours">
        </label>
      </div>
      <div class="btn-row"><button class="btn primary" @click="saveAuth" :disabled="busy">保存登录设置</button></div>
    </div>
    <div class="card">
      <div class="card-head"><h2>DNS 上游</h2>
        <button class="btn" @click="addUpstream">添加上游</button>
      </div>
      <p class="small muted">修改现有上游会立即生效；删除被 DNS 路由引用的上游会被拒绝。</p>
      <div v-for="(row, i) in upstreamRows" :key="i" class="field-row">
        <input class="input mono" v-model.trim="row.name" aria-label="上游名称" placeholder="name">
        <input class="input mono" v-model.trim="row.url" aria-label="上游 URL" placeholder="tls://1.1.1.1:853">
        <button class="btn danger" @click="removeUpstream(i)" aria-label="删除上游">删除</button>
      </div>
      <div class="btn-row"><button class="btn primary" @click="saveUpstreams" :disabled="busy">保存上游</button></div>
    </div>
    <div class="card">
      <div class="card-head"><h2>出站组</h2>
        <button class="btn" @click="addGroup">添加组</button>
      </div>
      <p class="small muted">组成员的变更需要重启或重新构建出站，保存后会返回 restart_required。</p>
      <div v-for="(g, i) in groups" :key="i" class="field-row groups">
        <input class="input mono" v-model.trim="g.name" aria-label="组名" placeholder="proxy">
        <input class="input" v-model.trim="g.memberText" aria-label="成员" placeholder="node1,node2">
        <select class="select" v-model="g.policy">
          <option v-for="p in policies" :key="p" :value="p">{{ p }}</option>
        </select>
        <button class="btn danger" @click="removeGroup(i)" aria-label="删除组">删除</button>
      </div>
      <div class="btn-row"><button class="btn primary" @click="saveGroups" :disabled="busy">保存组</button></div>
    </div>
    <div class="card" v-if="caps.config_write">
      <div class="card-head"><h2>配置源</h2><span class="badge mono">{{ shortHash(config.revision) }}</span></div>
      <p class="small muted">保存会先校验再原子替换，并在失败时回滚。路径：<span class="mono">{{ config.path }}</span></p>
      <textarea class="textarea" v-model="configText" spellcheck="false"></textarea>
      <div class="btn-row">
        <button class="btn" @click="validateConfig" :disabled="busy">校验</button>
        <button class="btn primary" @click="saveConfig" :disabled="busy">保存并重载</button>
        <button class="btn" @click="reload" :disabled="busy">仅重载</button>
      </div>
      <p v-if="configMessage" class="small" :class="configOK ? 'muted' : 'error-text'">{{ configMessage }}</p>
    </div>
    <div class="card" v-else>
      <h2>配置源</h2>
      <p class="muted small">当前进程未启用 api.config_write，配置源只读或不可用。</p>
    </div>
  </div>`,
  setup() {
    const auth = reactive({ login_max_failures: 5, lockout_seconds: 300, session_ttl_hours: 12 });
    const upstreamRows = ref([]);
    const groups = ref([]);
    const policies = SETTINGS_POLICIES;
    const loading = ref(false);
    const busy = ref(false);
    const errors = ref([]);
    const caps = computed(() => state.caps || {});
    const config = reactive({ revision: '', path: '' });
    const configText = ref('');
    const configMessage = ref('');
    const configOK = ref(true);

    async function load() {
      loading.value = true;
      errors.value = [];
      try {
        const s = await api.get('/api/v1/settings');
        Object.assign(auth, s.auth || {});
        upstreamRows.value = Object.entries((s.dns && s.dns.upstreams) || {}).map(([name, url]) => ({ name, url }));
        groups.value = (s.groups || []).map((g) => ({
          name: g.name, policy: g.policy, memberText: (g.members || []).join(','),
        }));
        if ((s.restart_required || []).length) toast(s.restart_required.join('；'), 'info');
      } catch (err) {
        errors.value.push(apiErrorText(err));
      } finally {
        loading.value = false;
      }
      await loadConfig();
    }
    async function loadConfig() {
      try {
        const c = await api.get('/api/v1/config');
        config.revision = c.revision || '';
        config.path = c.path || '';
        configText.value = (c.sources && c.sources[0] && c.sources[0].content) || '';
      } catch (err) {
        if (!(err instanceof ApiError) || err.code !== 'capability_not_supported') fail(err);
      }
    }
    function addUpstream() { upstreamRows.value.push({ name: '', url: '' }); }
    function removeUpstream(i) { upstreamRows.value.splice(i, 1); }
    function addGroup() { groups.value.push({ name: '', policy: 'select', memberText: '' }); }
    function removeGroup(i) { groups.value.splice(i, 1); }

    async function saveAuth() {
      errors.value = validateAuthSettings(auth);
      if (errors.value.length) return;
      busy.value = true;
      try {
        const s = await api.put('/api/v1/settings', { auth: { ...auth } });
        Object.assign(auth, s.auth || {});
        toast('登录设置已保存', 'ok');
      } catch (err) {
        fail(err);
      } finally {
        busy.value = false;
      }
    }
    async function saveUpstreams() {
      const map = {};
      upstreamRows.value.forEach((row) => { if (row.name) map[row.name] = row.url; });
      errors.value = validateUpstreams(map);
      if (errors.value.length) return;
      busy.value = true;
      try {
        const s = await api.put('/api/v1/settings', { dns: { upstreams: map } });
        upstreamRows.value = Object.entries(s.dns.upstreams || {}).map(([name, url]) => ({ name, url }));
        toast('DNS 上游已保存', 'ok');
      } catch (err) {
        fail(err);
      } finally {
        busy.value = false;
      }
    }
    async function saveGroups() {
      const list = groups.value.map((g) => ({
        name: g.name,
        policy: g.policy,
        members: g.memberText.split(',').map((m) => m.trim()).filter(Boolean),
      }));
      errors.value = validateGroups(list);
      if (errors.value.length) return;
      busy.value = true;
      try {
        const s = await api.put('/api/v1/settings', { groups: list });
        if ((s.restart_required || []).length) toast(s.restart_required.join('；'), 'info');
        toast('出站组已保存', 'ok');
      } catch (err) {
        fail(err);
      } finally {
        busy.value = false;
      }
    }
    async function validateConfig() {
      busy.value = true;
      configMessage.value = '';
      try {
        await api.post('/api/v1/config/validate', { content: configText.value, source: 'main' });
        configOK.value = true;
        configMessage.value = '校验通过';
      } catch (err) {
        configOK.value = false;
        configMessage.value = apiErrorText(err);
      } finally {
        busy.value = false;
      }
    }
    async function saveConfig() {
      busy.value = true;
      configMessage.value = '';
      try {
        const r = await api.put('/api/v1/config/sources/main', configText.value, { 'If-Match': config.revision });
        configOK.value = true;
        configMessage.value = '已保存并重载，revision ' + shortHash(r.revision);
        config.revision = r.revision;
      } catch (err) {
        configOK.value = false;
        configMessage.value = apiErrorText(err);
        await loadConfig();
      } finally {
        busy.value = false;
      }
    }
    async function reload() {
      busy.value = true;
      try {
        const r = await api.post('/api/v1/operations/reload');
        if (r.status === 'done') toast('重载完成，revision ' + shortHash(r.revision), 'ok');
        else toast(r.error || '重载失败', 'error');
        await loadConfig();
      } catch (err) {
        fail(err);
      } finally {
        busy.value = false;
      }
    }
    onMounted(load);
    return {
      auth, upstreamRows, groups, policies, loading, busy, errors, caps,
      config, configText, configMessage, configOK,
      load, addUpstream, removeUpstream, addGroup, removeGroup,
      saveAuth, saveUpstreams, saveGroups, validateConfig, saveConfig, reload, shortHash,
    };
  },
};

const AccountView = {
  template: `
  <div class="content">
    <div class="page-head">
      <div><h1>账户</h1><p class="sub">密码、恢复码、会话与 API token</p></div>
      <button class="btn" @click="load" :disabled="loading">刷新</button>
    </div>
    <div class="grid-2">
      <div class="card">
        <h2>修改密码</h2>
        <label>当前密码<input class="input" type="password" v-model="pwd.current" autocomplete="current-password"></label>
        <label>新密码<input class="input" type="password" v-model="pwd.next" autocomplete="new-password"></label>
        <label>确认新密码<input class="input" type="password" v-model="pwd.confirm" autocomplete="new-password"></label>
        <div class="btn-row"><button class="btn primary" @click="changePassword" :disabled="busy">修改密码</button></div>
        <p class="small muted">修改后其他会话会被吊销。</p>
      </div>
      <div class="card">
        <h2>恢复码</h2>
        <p class="small muted">重新生成后旧恢复码立即失效，新码只显示一次。</p>
        <label>当前密码<input class="input" type="password" v-model="recoveryPassword" autocomplete="current-password"></label>
        <div class="btn-row"><button class="btn" @click="rotateRecovery" :disabled="busy">生成新恢复码</button></div>
        <div v-if="newRecovery" class="code-box">{{ newRecovery }}</div>
      </div>
    </div>
    <div class="card">
      <div class="card-head"><h2>会话</h2><span class="badge">{{ sessions.length }}</span></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>ID</th><th>当前</th><th>创建</th><th>最近活动</th><th>过期</th><th>来源</th><th>UA</th><th></th></tr></thead>
          <tbody>
            <tr v-for="s in sessions" :key="s.id">
              <td class="mono">{{ s.id }}</td>
              <td><span class="badge" :class="s.current ? 'ok' : ''">{{ s.current ? '当前' : '-' }}</span></td>
              <td class="num">{{ time(s.created_at) }}</td>
              <td class="num">{{ time(s.last_seen) }}</td>
              <td class="num">{{ time(s.expires_at) }}</td>
              <td class="mono">{{ s.ip || '-' }}</td>
              <td class="wrap small">{{ truncate(s.user_agent, 48) || '-' }}</td>
              <td><button class="btn danger" @click="revoke(s)" :disabled="busy">吊销</button></td>
            </tr>
            <tr v-if="sessions.length === 0"><td colspan="8" class="empty">没有会话</td></tr>
          </tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <div class="card-head"><h2>API token</h2><span class="badge">{{ tokens.length }}</span></div>
      <form class="form-grid" @submit.prevent="createToken">
        <label>名称<input class="input" v-model.trim="tokenForm.name" placeholder="ci"></label>
        <label>权限
          <select class="select" v-model="tokenForm.scope">
            <option value="read">read</option><option value="write">write</option><option value="admin">admin</option>
          </select>
        </label>
        <div class="btn-row"><button class="btn primary" type="submit" :disabled="busy">创建</button></div>
      </form>
      <div v-if="newToken" class="card">
        <p class="small">新 token（仅显示一次）：</p>
        <div class="code-box">{{ newToken }}</div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>名称</th><th>权限</th><th>创建</th><th>最近使用</th><th></th></tr></thead>
          <tbody>
            <tr v-for="t in tokens" :key="t.id">
              <td>{{ t.name }}</td>
              <td>{{ t.scope }}</td>
              <td class="num">{{ time(t.created_at) }}</td>
              <td class="num">{{ t.last_used_at ? time(t.last_used_at) : '从未' }}</td>
              <td><button class="btn danger" @click="removeToken(t)" :disabled="busy">吊销</button></td>
            </tr>
            <tr v-if="tokens.length === 0"><td colspan="5" class="empty">没有 token</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>`,
  setup() {
    const sessions = ref([]);
    const tokens = ref([]);
    const pwd = reactive({ current: '', next: '', confirm: '' });
    const recoveryPassword = ref('');
    const newRecovery = ref('');
    const tokenForm = reactive({ name: '', scope: 'read' });
    const newToken = ref('');
    const busy = ref(false);
    const loading = ref(false);

    async function load() {
      loading.value = true;
      try {
        const [s, t] = await Promise.all([
          api.get('/api/v1/auth/sessions'),
          api.get('/api/v1/tokens'),
        ]);
        sessions.value = s.items || [];
        tokens.value = t.items || [];
      } catch (err) {
        fail(err);
      } finally {
        loading.value = false;
      }
    }
    async function changePassword() {
      if (pwd.next !== pwd.confirm) { toast('两次输入的新密码不一致', 'error'); return; }
      busy.value = true;
      try {
        await api.post('/api/v1/auth/password', { current_password: pwd.current, new_password: pwd.next });
        toast('密码已修改', 'ok');
        pwd.current = ''; pwd.next = ''; pwd.confirm = '';
        await load();
      } catch (err) {
        fail(err);
      } finally {
        busy.value = false;
      }
    }
    async function rotateRecovery() {
      busy.value = true;
      try {
        const r = await api.post('/api/v1/auth/recovery-code', { password: recoveryPassword.value });
        newRecovery.value = r.recovery_code;
        recoveryPassword.value = '';
        toast('恢复码已更新', 'ok');
      } catch (err) {
        fail(err);
      } finally {
        busy.value = false;
      }
    }
    async function revoke(s) {
      busy.value = true;
      try {
        await api.del('/api/v1/auth/sessions/' + encodeURIComponent(s.id));
        if (s.current) { await logout(); return; }
        toast('会话已吊销', 'ok');
        await load();
      } catch (err) {
        fail(err);
      } finally {
        busy.value = false;
      }
    }
    async function createToken() {
      busy.value = true;
      try {
        const r = await api.post('/api/v1/tokens', { name: tokenForm.name, scope: tokenForm.scope });
        newToken.value = r.token;
        tokenForm.name = '';
        await load();
      } catch (err) {
        fail(err);
      } finally {
        busy.value = false;
      }
    }
    async function removeToken(t) {
      busy.value = true;
      try {
        await api.del('/api/v1/tokens/' + encodeURIComponent(t.id));
        toast('token 已吊销', 'ok');
        await load();
      } catch (err) {
        fail(err);
      } finally {
        busy.value = false;
      }
    }
    onMounted(load);
    return {
      sessions, tokens, pwd, recoveryPassword, newRecovery, tokenForm, newToken, busy, loading,
      load, changePassword, rotateRecovery, revoke, createToken, removeToken, time: formatTime, truncate,
    };
  },
};

const PAGES = {
  overview: Overview,
  connections: Connections,
  dns: DNSView,
  rules: RulesView,
  logs: LogsView,
  audit: AuditView,
  settings: SettingsView,
  account: AccountView,
};

function routeFromHash() {
  const raw = (location.hash || '').replace(/^#\/?/, '').trim();
  return PAGES[raw] ? raw : 'overview';
}

const App = {
  components: { LoginScreen, SetupScreen },
  template: `
  <div v-if="state.boot === 'loading'" class="boot">正在加载控制台…</div>
  <SetupScreen v-else-if="state.boot === 'setup'" />
  <LoginScreen v-else-if="state.boot === 'login'" />
  <div v-else class="shell">
    <aside class="sidebar">
      <div class="brand"><strong>rock</strong><span>透明分流控制台</span></div>
      <nav class="nav">
        <a v-for="item in nav" :key="item.id" :href="'#/' + item.id" :class="{ active: state.route === item.id }">{{ item.label }}</a>
      </nav>
      <div class="sidebar-foot">
        <div>{{ version }}</div>
        <div class="mono">{{ shortHash(revision) }}</div>
        <div>datapath: {{ datapath }}</div>
      </div>
    </aside>
    <div class="main">
      <header class="topbar">
        <h1>{{ currentLabel }}</h1>
        <div class="who">
          <span v-if="state.me">{{ state.me.name }} · {{ state.me.scope }}</span>
          <button class="btn ghost" @click="logout" type="button">退出登录</button>
        </div>
      </header>
      <component :is="page" :key="state.route"></component>
    </div>
  </div>
  <div v-if="state.toast" class="toast" :class="state.toast.kind">{{ state.toast.text }}</div>`,
  setup() {
    const page = computed(() => PAGES[state.route] || Overview);
    const currentLabel = computed(() => {
      const item = NAV.find((n) => n.id === state.route);
      return item ? item.label : '概览';
    });
    const version = computed(() => (state.discovery && state.discovery.version) || '-');
    const revision = computed(() => (state.caps && state.caps.config_revision) || '');
    const datapath = computed(() => (state.caps && state.caps.datapath) || '-');

    function applyHash() {
      state.route = routeFromHash();
    }
    onMounted(() => {
      window.addEventListener('hashchange', applyHash);
      applyHash();
      boot();
    });
    onUnmounted(() => window.removeEventListener('hashchange', applyHash));
    return { state, nav: NAV, page, currentLabel, version, revision, datapath, logout, shortHash };
  },
};

createApp(App).mount('#app');
