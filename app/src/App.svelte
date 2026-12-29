<script lang="ts">
  import { onMount, onDestroy, tick, afterUpdate } from 'svelte';
  import { getCurrentWindow } from '@tauri-apps/api/window';
  import { api } from './lib/api';
  import brandIcon from '../src-tauri/icons/32x32.png';

  const SVG_OPEN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">';
  const ICONS: Record<string, string> = {
    overview: SVG_OPEN + '<rect x="3" y="3" width="7.5" height="7.5" rx="1"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="1"/><rect x="3" y="13.5" width="7.5" height="7.5" rx="1"/><rect x="13.5" y="13.5" width="7.5" height="7.5" rx="1"/></svg>',
    proxies: SVG_OPEN + '<path d="M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z"/><path d="M12 12l8-4.5M12 12v9M12 12L4 7.5"/></svg>',
    rules: SVG_OPEN + '<path d="M8 6h13M8 12h13M8 18h13"/><path d="M3.5 6h.01M3.5 12h.01M3.5 18h.01"/></svg>',
    processes: SVG_OPEN + '<path d="M3 12h4l2.5-7 5 14 2.5-7h4"/></svg>',
    settings: SVG_OPEN + '<circle cx="12" cy="12" r="3.2"/><path d="M19.4 15a1.7 1.7 0 00.34 1.87l.06.06a2 2 0 11-2.83 2.83l-.06-.06a1.7 1.7 0 00-1.87-.34 1.7 1.7 0 00-1 1.55V21a2 2 0 11-4 0v-.09a1.7 1.7 0 00-1.1-1.55 1.7 1.7 0 00-1.87.34l-.06.06a2 2 0 11-2.83-2.83l.06-.06A1.7 1.7 0 004.6 15a1.7 1.7 0 00-1.55-1H3a2 2 0 110-4h.09A1.7 1.7 0 004.64 8.9a1.7 1.7 0 00-.34-1.87l-.06-.06A2 2 0 117.07 4.14l.06.06a1.7 1.7 0 001.87.34H9a1.7 1.7 0 001-1.55V3a2 2 0 114 0v.09a1.7 1.7 0 001 1.55 1.7 1.7 0 001.87-.34l.06-.06a2 2 0 112.83 2.83l-.06.06a1.7 1.7 0 00-.34 1.87V10a1.7 1.7 0 001.55 1H21a2 2 0 110 4h-.09a1.7 1.7 0 00-1.55 1z"/></svg>',
    sun: SVG_OPEN + '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
    moon: SVG_OPEN + '<path d="M21 12.8A8.5 8.5 0 1111.2 3a7 7 0 109.8 9.8z"/></svg>',
    close: SVG_OPEN + '<path d="M6 6l12 12M18 6L6 18"/></svg>',
    chevronDown: SVG_OPEN + '<path d="M6 9l6 6 6-6"/></svg>',
    chevronUp: SVG_OPEN + '<path d="M6 15l6-6 6 6"/></svg>',
    sort: '<svg viewBox="0 0 12 12" fill="currentColor"><path d="M6 1.4l2.2 3H3.8z"/><path d="M6 10.6l-2.2-3h4.4z" opacity="0.5"/></svg>',
    sortAsc: '<svg viewBox="0 0 12 12" fill="currentColor"><path d="M6 2l3.2 4.6H2.8z"/></svg>',
    sortDesc: '<svg viewBox="0 0 12 12" fill="currentColor"><path d="M6 10L2.8 5.4h6.4z"/></svg>',
  };

  const NAV = [
    { id: 'overview', label: '概览', icon: ICONS.overview },
    { id: 'proxies', label: '代理', icon: ICONS.proxies },
    { id: 'rules', label: '规则', icon: ICONS.rules },
    { id: 'processes', label: '进程', icon: ICONS.processes },
    { id: 'settings', label: '设置', icon: ICONS.settings },
  ];

  const win = getCurrentWindow();

  let bootstrapped = false;
  let loadError = '';
  let status: any = null;
  let uiSettings: any = { theme: 'dark', last_tab: 'overview', autostart: false, auto_start_engine: false, openvpn_path: '' };
  let probingOvpn = false;
  let tab = 'overview';
  let engineBusy = false;

  let logs: any[] = [];
  let lastLogSeq = 0;
  let logCollapsed = true;
  let logListEl: HTMLDivElement | null = null;
  let logFollow = true;
  let logPointerDown = false;
  let logUserScrollAt = 0;
  let connWrapEl: HTMLDivElement | null = null;
  let connFollow = true;
  let connPointerDown = false;
  let connUserScrollAt = 0;
  const USER_SCROLL_GRACE = 700;

  // 进程表：后端分页 + 前端虚拟滚动（按需加载）
  const PROC_ROW_H = 32;
  const PROC_PAGE = 60;
  let procFilter = '';
  let procSortBy = 'name';
  let procSortDir = 'asc';
  let procTotal = 0;
  let procMap: Record<number, any> = {};
  let procPages: Record<number, string> = {};
  let procGen = 0;
  let procLoadedOnce = false;
  let procLoadingFirst = false;
  let manualRefreshing = false;
  let procFilterTimer: any = null;
  let procRowsEl: HTMLDivElement | null = null;
  let procScrollTop = 0;
  let procViewportH = 360;
  let attachModal: any = null;

  // 概览连接表 / 规则表排序（连接默认最早在上、最新在下，配合底部跟随滚动）
  let connSortBy = 'started';
  let connSortDir = 'asc';
  let ruleSortBy = 'order';
  let ruleSortDir = 'asc';

  let toast: any = null;
  let toastTimer: any = null;

  let proxyModal: any = null;
  let ruleModal: any = null;
  let importModal: any = null;
  let confirmModal: any = null;
  let driverBlockedModal: string | null = null;
  let quickParseTimer: any = null;
  let procPicker: any = null;
  let pickerGen = 0;
  let pickerSearchTimer: any = null;
  let pickerScrollEl: HTMLDivElement | null = null;
  const PICKER_PAGE = 60;

  // 启动引擎倒计时确认框（开启「启动时直接启动引擎」且手动打开程序时显示）
  let startupPrompt: any = null;
  let startupTimer: any = null;

  let testState: Record<string, any> = {};

  $: engineRunning = !!status?.engine_running;
  $: logsEnabled = status?.logs_enabled !== false;
  $: monitorEnabled = !!status?.monitor_enabled;
  $: proxies = status?.proxies ?? [];
  $: rules = status?.rules ?? [];
  $: attachments = status?.attachments ?? [];
  $: connections = status?.connections ?? [];
  $: activeConns = connections.filter((c: any) => c.status === 'active' || c.status === 'connecting');
  // 日志按时间正序（最新在下），便于底部跟随滚动
  $: displayLogs = logs;

  $: sortedConns = (() => {
    const list = connections.slice();
    const dir = connSortDir === 'asc' ? 1 : -1;
    list.sort((a: any, b: any) => {
      let va: any;
      let vb: any;
      switch (connSortBy) {
        case 'proto':
          va = a.proto;
          vb = b.proto;
          break;
        case 'proc':
          va = `${a.exe}#${a.pid}`;
          vb = `${b.exe}#${b.pid}`;
          break;
        case 'proxy':
          va = a.proxy;
          vb = b.proxy;
          break;
        case 'target':
          va = a.target;
          vb = b.target;
          break;
        case 'status':
          va = a.status;
          vb = b.status;
          break;
        case 'bytes':
          va = (a.bytes_up || 0) + (a.bytes_down || 0);
          vb = (b.bytes_up || 0) + (b.bytes_down || 0);
          break;
        default:
          va = a.started_ts || 0;
          vb = b.started_ts || 0;
      }
      if (typeof va === 'number' && typeof vb === 'number') {
        return (va - vb) * dir || (a.id - b.id) * dir;
      }
      return String(va ?? '').localeCompare(String(vb ?? '')) * dir || (a.id - b.id) * dir;
    });
    return list;
  })();

  $: sortedRules = (() => {
    const list = rules.map((r: any, i: number) => ({ r, idx: i + 1 }));
    if (ruleSortBy === 'order') {
      return ruleSortDir === 'desc' ? list.slice().reverse() : list;
    }
    const dir = ruleSortDir === 'asc' ? 1 : -1;
    list.sort((a: any, b: any) => {
      let va: any;
      let vb: any;
      switch (ruleSortBy) {
        case 'type':
          va = a.r.type;
          vb = b.r.type;
          break;
        case 'value':
          va = a.r.value.toLowerCase();
          vb = b.r.value.toLowerCase();
          break;
        case 'proxy':
          va = a.r.proxy;
          vb = b.r.proxy;
          break;
        case 'enabled':
          va = a.r.enabled ? 1 : 0;
          vb = b.r.enabled ? 1 : 0;
          break;
        default:
          va = a.idx;
          vb = b.idx;
      }
      const o = typeof va === 'number' ? va - vb : String(va).localeCompare(String(vb));
      return o * dir || a.idx - b.idx;
    });
    return list;
  })();

  $: procStart = Math.max(0, Math.floor(procScrollTop / PROC_ROW_H) - 4);
  $: procEnd = Math.min(procTotal, Math.ceil((procScrollTop + Math.max(procViewportH, 200)) / PROC_ROW_H) + 4);
  $: procVisible = (() => {
    const arr: any[] = [];
    for (let i = procStart; i < procEnd; i++) {
      const row = procMap[i];
      if (row) arr.push([i, row]);
    }
    return arr;
  })();

  function toastMsg(kind: 'ok' | 'err' | 'info', text: string) {
    toast = { kind, text };
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => (toast = null), 3200);
  }

  function applyTheme(theme: string) {
    document.documentElement.setAttribute('data-theme', theme === 'light' ? 'light' : 'dark');
  }

  async function toggleTheme() {
    const next = uiSettings.theme === 'dark' ? 'light' : 'dark';
    try {
      uiSettings = await api.setUiSettings({ theme: next });
      applyTheme(uiSettings.theme);
    } catch (e: any) {
      toastMsg('err', String(e));
    }
  }

  async function hideToTray() {
    try {
      await api.hideToTray();
    } catch (e: any) {
      toastMsg('err', String(e));
    }
  }

  function onTitlebarDown(e: MouseEvent) {
    if (e.button !== 0) return;
    const el = e.target as HTMLElement;
    if (el && el.closest('button')) return;
    try {
      const p = (win as any).startDragging();
      if (p && p.catch) p.catch(() => {});
    } catch {
      /* ignore */
    }
  }

  function startResize(e: PointerEvent, dir: string) {
    e.preventDefault();
    try {
      const p = (win as any).startResizeDragging(dir);
      if (p && p.catch) p.catch(() => {});
    } catch {
      /* ignore */
    }
  }

  function syncDriverBlocked(st: any) {
    const msg = st?.driver_blocked_error || '';
    if (!msg) {
      if (driverBlockedModal) driverBlockedModal = null;
      return;
    }
    if (!driverBlockedModal) driverBlockedModal = msg;
  }

  async function ackDriverBlocked() {
    driverBlockedModal = null;
    try {
      status = await api.ackDriverBlockedError();
    } catch {
      /* ignore */
    }
    await refreshStatus();
  }

  async function refreshStatus() {
    try {
      status = await api.getStatus();
      syncDriverBlocked(status);
    } catch (e) {
      console.error(e);
    }
  }

  async function refreshLogs() {
    try {
      const fresh = await api.getLogs(lastLogSeq || 0, 200);
      if (fresh && fresh.length) {
        const maxSeq = fresh[fresh.length - 1].seq;
        if (lastLogSeq === 0 && fresh.length >= 200) {
          logs = fresh.slice(-200);
        } else {
          logs = logs.concat(fresh).slice(-500);
        }
        lastLogSeq = maxSeq;
      }
    } catch (e) {
      console.error(e);
    }
  }

  async function clearLogs() {
    try {
      await api.clearLogs();
      logs = [];
      lastLogSeq = 0;
      logFollow = true;
    } catch (e: any) {
      toastMsg('err', String(e));
    }
  }

  async function toggleLogs() {
    try {
      await api.setLogsEnabled(!logsEnabled);
      await refreshStatus();
    } catch (e: any) {
      toastMsg('err', String(e));
    }
  }

  async function toggleMonitor() {
    if (!engineRunning) return;
    try {
      await api.setMonitorEnabled(!monitorEnabled);
      if (!monitorEnabled) connFollow = true;
      await refreshStatus();
    } catch (e: any) {
      toastMsg('err', String(e));
    }
  }

  function toggleLogCollapsed() {
    logCollapsed = !logCollapsed;
    if (!logCollapsed) logFollow = true;
  }

  function markConnUserScroll() {
    connUserScrollAt = performance.now();
  }
  function markLogUserScroll() {
    logUserScrollAt = performance.now();
  }
  function onConnPointerDown() {
    connPointerDown = true;
    markConnUserScroll();
  }
  function onLogPointerDown() {
    logPointerDown = true;
    markLogUserScroll();
  }
  function onGlobalPointerUp() {
    connPointerDown = false;
    logPointerDown = false;
  }
  function onConnWheel() {
    markConnUserScroll();
  }
  function onLogWheel() {
    markLogUserScroll();
  }

  function onConnScroll() {
    const el = connWrapEl;
    if (!el) return;
    // 仅在用户操作（滚轮/拖动滚动条/键盘）期间更新跟随状态；
    // 数据增删或自动跟随引起的滚动事件（含滚动锚定）不改变跟随状态。
    if (!connPointerDown && performance.now() - connUserScrollAt > USER_SCROLL_GRACE) return;
    connFollow = el.scrollHeight - el.scrollTop - el.clientHeight <= 6;
  }

  function onLogScroll() {
    const el = logListEl;
    if (!el) return;
    if (!logPointerDown && performance.now() - logUserScrollAt > USER_SCROLL_GRACE) return;
    logFollow = el.scrollHeight - el.scrollTop - el.clientHeight <= 6;
  }

  afterUpdate(() => {
    if (tab !== 'overview') return;
    if (connFollow && connWrapEl) {
      const el = connWrapEl;
      if (el.scrollHeight - el.scrollTop - el.clientHeight > 4) el.scrollTop = el.scrollHeight;
    }
    if (!logCollapsed && logFollow && logListEl) {
      const el = logListEl;
      if (el.scrollHeight - el.scrollTop - el.clientHeight > 4) el.scrollTop = el.scrollHeight;
    }
  });

  function procQuery(offset: number, limit: number, force = false) {
    return {
      filter: procFilter.trim() || undefined,
      sort_by: procSortBy,
      sort_dir: procSortDir,
      offset,
      limit,
      with_icons: true,
      force,
    };
  }

  async function ensureProcPages() {
    if (!procLoadedOnce || procLoadingFirst) return;
    const firstPage = Math.floor(procStart / PROC_PAGE);
    const lastPage = Math.floor(Math.max(procStart, procEnd - 1) / PROC_PAGE);
    for (let pg = firstPage; pg <= lastPage; pg++) {
      if (procPages[pg]) continue;
      const gen = procGen;
      procPages = { ...procPages, [pg]: 'loading' };
      try {
        const res = await api.listProcesses(procQuery(pg * PROC_PAGE, PROC_PAGE));
        if (gen !== procGen) return;
        const next = { ...procMap };
        res.rows.forEach((r: any, i: number) => {
          next[pg * PROC_PAGE + i] = r;
        });
        procMap = next;
        procTotal = res.total;
        procPages = { ...procPages, [pg]: 'done' };
      } catch (e: any) {
        if (gen !== procGen) return;
        procPages = { ...procPages, [pg]: 'done' };
        console.error(e);
      }
    }
  }

  async function loadProcesses(force = false, keepScroll = false) {
    const gen = ++procGen;
    procPages = {};
    procLoadingFirst = true;
    if (!keepScroll) {
      procMap = {};
      procTotal = 0;
      procScrollTop = 0;
      if (procRowsEl) procRowsEl.scrollTop = 0;
    }
    try {
      const res = await api.listProcesses(procQuery(0, PROC_PAGE, force));
      if (gen !== procGen) return;
      const map: Record<number, any> = {};
      res.rows.forEach((r: any, i: number) => {
        map[i] = r;
      });
      procMap = map;
      procTotal = res.total;
      procPages = { 0: 'done' };
      procLoadedOnce = true;
      if (keepScroll) {
        const firstPage = Math.floor(procScrollTop / PROC_ROW_H / PROC_PAGE);
        const lastPage = Math.floor(
          Math.min(res.total - 1, procScrollTop / PROC_ROW_H + procViewportH / PROC_ROW_H + 6) / PROC_PAGE
        );
        for (let pg = Math.max(0, firstPage); pg <= Math.max(0, lastPage); pg++) {
          if (pg === 0) continue;
          procPages = { ...procPages, [pg]: 'done' };
          const r2 = await api.listProcesses(procQuery(pg * PROC_PAGE, PROC_PAGE));
          if (gen !== procGen) return;
          const next = { ...procMap };
          r2.rows.forEach((r: any, i: number) => {
            next[pg * PROC_PAGE + i] = r;
          });
          procMap = next;
        }
      }
    } catch (e: any) {
      if (gen !== procGen) return;
      procLoadedOnce = true;
      toastMsg('err', String(e));
    } finally {
      if (gen === procGen) {
        procLoadingFirst = false;
        await tick();
        if (procRowsEl && procViewportH <= 0) procViewportH = procRowsEl.clientHeight;
        ensureProcPages();
      }
    }
  }

  function reloadProcesses(force = true) {
    return loadProcesses(force, true);
  }

  function onProcScroll(e: Event) {
    const el = e.currentTarget as HTMLDivElement;
    procScrollTop = el.scrollTop;
    if (procViewportH <= 0 || Math.abs(procViewportH - el.clientHeight) > 1) {
      procViewportH = el.clientHeight;
    }
    ensureProcPages();
  }

  function onProcFilterInput() {
    if (procFilterTimer) clearTimeout(procFilterTimer);
    procFilterTimer = setTimeout(() => {
      loadProcesses(false, false);
    }, 260);
  }

  function setProcSort(col: string) {
    if (procSortBy === col) {
      procSortDir = procSortDir === 'asc' ? 'desc' : 'asc';
    } else {
      procSortBy = col;
      procSortDir = 'asc';
    }
    loadProcesses(false, false);
  }

  async function manualRefreshProcs() {
    if (manualRefreshing) return;
    manualRefreshing = true;
    try {
      await loadProcesses(true, true);
    } finally {
      manualRefreshing = false;
    }
  }

  function setConnSort(col: string) {
    if (connSortBy === col) {
      connSortDir = connSortDir === 'asc' ? 'desc' : 'asc';
    } else {
      connSortBy = col;
      connSortDir = col === 'started' || col === 'bytes' ? 'desc' : 'asc';
    }
  }

  function setRuleSort(col: string) {
    if (ruleSortBy === col) {
      ruleSortDir = ruleSortDir === 'asc' ? 'desc' : 'asc';
    } else {
      ruleSortBy = col;
      ruleSortDir = 'asc';
    }
  }

  function sortSvg(active: boolean, dir: string): string {
    if (!active) return ICONS.sort;
    return dir === 'asc' ? ICONS.sortAsc : ICONS.sortDesc;
  }

  async function switchTab(id: string) {
    if (tab === id) return;
    tab = id;
    attachModal = null;
    try {
      await api.setLastTab(id);
    } catch {
      /* ignore */
    }
    if (id === 'processes') {
      await tick();
      if (procRowsEl) procViewportH = procRowsEl.clientHeight;
      if (!procLoadedOnce) {
        loadProcesses(false);
      } else {
        ensureProcPages();
      }
    }
  }

  async function startEngine() {
    if (engineBusy) return;
    engineBusy = true;
    try {
      status = await api.startEngine();
      syncDriverBlocked(status);
      toastMsg('ok', '引擎已启动');
    } catch (e: any) {
      await refreshStatus();
      const msg = String(e);
      if (!msg.includes('WinDivert 驱动被安全软件拦截')) {
        toastMsg('err', msg);
      }
    } finally {
      engineBusy = false;
    }
  }

  async function stopEngine() {
    if (engineBusy) return;
    engineBusy = true;
    try {
      status = await api.stopEngine();
      toastMsg('ok', '引擎已停止，流量恢复直连');
    } catch (e: any) {
      toastMsg('err', String(e));
      await refreshStatus();
    } finally {
      engineBusy = false;
    }
  }

  // ---------- 展示辅助 ----------
  function udpText(p: any): string {
    switch (p.udp_state) {
      case 'supported':
        return 'UDP 支持';
      case 'unsupported':
        return 'UDP 不支持';
      case 'failed':
        return 'UDP 探测失败';
      default:
        return 'UDP 未探测';
    }
  }
  function udpTagClass(p: any): string {
    if (p.udp_state === 'supported') return 'good';
    if (p.udp_state === 'unsupported') return 'warn';
    if (p.udp_state === 'failed') return 'bad';
    return '';
  }
  function matchLabel(p: any): string {
    const by = p.matched_by || 'direct';
    if (by === 'direct') return '直连';
    if (by.startsWith('attach:')) return '临时绑定';
    if (by === 'exe') return 'exe 规则';
    if (by === 'name') return '进程名规则';
    if (by.startsWith('dir:')) return '目录规则';
    if (by.startsWith('inherit:')) return '继承 ' + by.slice(8);
    return by;
  }
  function connStatusClass(s: string): string {
    if (s === 'active') return 'good';
    if (s === 'connecting') return 'warn';
    if (s === 'closed') return '';
    return 'bad';
  }
  function connStatusLabel(s: string): string {
    if (s === 'active') return '已连接';
    if (s === 'connecting') return '连接中';
    if (s === 'closed') return '已关闭';
    if (String(s).startsWith('failed')) return '失败';
    return s || '-';
  }
  function fmtBytes(n: number): string {
    if (!n) return '0 B';
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1024 / 1024).toFixed(2) + ' MB';
  }
  function levelClass(l: string): string {
    if (l === 'ERROR') return 'bad';
    if (l === 'WARN') return 'warn';
    if (l === 'DEBUG') return 'muted';
    return 'good';
  }

  // ---------- 代理管理 ----------
  function procName(path: string): string {
    if (!path) return '-';
    const s = String(path);
    const i = Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/'));
    return i >= 0 ? s.slice(i + 1) : s;
  }
  function protoLabel(proto: string): string {
    if (proto === 'http') return 'HTTP';
    if (proto === 'https') return 'HTTPS';
    if (proto === 'ovpn') return 'OVPN';
    return 'SOCKS5';
  }
  function tunnelStateLabel(state: string): string {
    if (state === 'starting') return '连接中';
    if (state === 'ready') return '已连接';
    if (state === 'failed') return '失败';
    return '未启动';
  }
  function tunnelStateClass(state: string): string {
    if (state === 'starting') return 'warn';
    if (state === 'ready') return 'good';
    if (state === 'failed') return 'bad';
    return '';
  }
  function tunnelTooltip(p: any): string {
    if (p.tunnel_detail) return p.tunnel_detail;
    if (p.tunnel_state === 'stopped' || !p.tunnel_state) return '启动引擎后首次命中或测试时自动连接';
    return tunnelStateLabel(p.tunnel_state);
  }
  function proxyAuthLabel(p: any): string {
    const hasCred = !!p.username || !!p.password_set;
    if (p.protocol === 'ovpn') return hasCred ? '证书+账密' : '证书';
    return hasCred ? '用户名密码' : '无';
  }
  function proxyEndpointLabel(p: any): string {
    if (p.protocol === 'ovpn') return p.ovpn_file || 'OVPN';
    return `${p.host}:${p.port}`;
  }
  function stopQuickParse() {
    if (quickParseTimer) {
      clearTimeout(quickParseTimer);
      quickParseTimer = null;
    }
  }
  function closeProxyModal() {
    stopQuickParse();
    proxyModal = null;
  }
  function openAddProxy() {
    stopQuickParse();
    proxyModal = {
      mode: 'add',
      name: '',
      protocol: 'socks5',
      host: '',
      port: 1081,
      username: '',
      password: '',
      showPass: false,
      quickLine: '',
      quickMsg: '',
      quickOk: false,
      saving: false,
      error: '',
      ovpnSource: '',
      ovpnSourceName: '',
      ovpnExistingFile: '',
    };
  }
  async function openEditProxy(p: any) {
    let secret = { username: p.username || '', password: '' };
    try {
      secret = await api.getProxySecret(p.name);
    } catch (e: any) {
      toastMsg('err', String(e));
      return;
    }
    stopQuickParse();
    proxyModal = {
      mode: 'edit',
      origName: p.name,
      name: p.name,
      protocol: p.protocol || 'socks5',
      host: p.host,
      port: p.port,
      username: secret.username || '',
      password: secret.password || '',
      showPass: false,
      quickLine: '',
      quickMsg: '',
      quickOk: false,
      saving: false,
      error: '',
      ovpnSource: '',
      ovpnSourceName: '',
      ovpnExistingFile: p.ovpn_file || '',
    };
  }
  async function browseOvpnFile() {
    if (!proxyModal) return;
    try {
      const p = await api.pickPath('ovpn');
      if (p && proxyModal) {
        if (!String(p).toLowerCase().endsWith('.ovpn')) {
          proxyModal.error = '请选择 .ovpn 文件';
          proxyModal = proxyModal;
          return;
        }
        proxyModal.ovpnSource = p;
        proxyModal.ovpnSourceName = procName(p);
        proxyModal.error = '';
        proxyModal = proxyModal;
      }
    } catch (e: any) {
      toastMsg('err', String(e));
    }
  }
  function onQuickLineInput() {
    if (!proxyModal) return;
    stopQuickParse();
    proxyModal.quickMsg = '';
    proxyModal.quickOk = false;
    proxyModal = proxyModal;
    quickParseTimer = setTimeout(() => runQuickParse(), 350);
  }
  async function runQuickParse() {
    stopQuickParse();
    const m = proxyModal;
    if (!m) return;
    const line = String(m.quickLine || '').trim();
    if (!line) {
      m.quickMsg = '';
      m.quickOk = false;
      proxyModal = m;
      return;
    }
    try {
      const res = await api.parseProxyLine(line);
      if (!proxyModal || String(proxyModal.quickLine || '').trim() !== line) return;
      const cur = proxyModal;
      cur.host = res.host;
      cur.port = res.port;
      cur.username = res.username || '';
      cur.password = res.password || '';
      if (res.protocol) cur.protocol = res.protocol;
      cur.quickOk = true;
      cur.quickMsg = `已解析：${protoLabel(cur.protocol)} ${res.host}:${res.port}`;
      cur.error = '';
      proxyModal = cur;
    } catch (e: any) {
      if (!proxyModal || String(proxyModal.quickLine || '').trim() !== line) return;
      const cur = proxyModal;
      cur.quickOk = false;
      cur.quickMsg = String(e);
      proxyModal = cur;
    }
  }
  async function saveProxy() {
    if (!proxyModal) return;
    const m = proxyModal;
    m.error = '';
    const isOvpn = m.protocol === 'ovpn';
    if (!m.name.trim()) {
      m.error = '代理名称不能为空';
      proxyModal = m;
      return;
    }
    let payload: any;
    if (isOvpn) {
      if (m.mode === 'add' && !m.ovpnSource) {
        m.error = '请选择 .ovpn 文件';
        proxyModal = m;
        return;
      }
      payload = {
        name: m.name.trim(),
        protocol: 'ovpn',
        host: '',
        port: 0,
        username: m.username || '',
        password: m.password || '',
        ovpnSource: m.ovpnSource || undefined,
      };
    } else {
      const port = Number(m.port);
      if (!m.host.trim()) {
        m.error = '主机不能为空';
        proxyModal = m;
        return;
      }
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        m.error = '端口必须在 1–65535';
        proxyModal = m;
        return;
      }
      payload = {
        name: m.name.trim(),
        protocol: m.protocol || 'socks5',
        host: m.host.trim(),
        port,
        username: m.username || '',
        password: m.password || '',
      };
    }
    m.saving = true;
    proxyModal = m;
    try {
      if (m.mode === 'edit') {
        await api.updateProxy(m.origName || m.name, payload);
      } else {
        await api.addProxy(payload);
      }
      closeProxyModal();
      toastMsg('ok', '代理已保存');
      await refreshStatus();
    } catch (e: any) {
      m.saving = false;
      m.error = String(e);
      proxyModal = m;
    }
  }
  function confirmDeleteProxy(p: any) {
    const text =
      p.protocol === 'ovpn'
        ? `确定删除代理「${p.name}」？将同时删除 data/ovpn/${p.ovpn_file || ''}。`
        : `确定删除代理「${p.name}」？`;
    confirmModal = {
      title: '删除代理',
      text,
      danger: true,
      run: async () => {
        try {
          await api.deleteProxy(p.name);
          toastMsg('ok', `已删除代理「${p.name}」`);
          await refreshStatus();
        } catch (e: any) {
          toastMsg('err', String(e));
        }
      },
    };
  }
  async function testProxy(name: string) {
    testState = { ...testState, [name]: { ...(testState[name] || {}), loading: true, result: null } };
    try {
      const res = await api.testProxy(name);
      testState = { ...testState, [name]: { loading: false, result: res } };
    } catch (e: any) {
      testState = { ...testState, [name]: { loading: false, result: { ok: false, error: String(e) } } };
    }
  }
  function openImport() {
    importModal = { protocol: 'socks5', prefix: 'proxy', path: '', saving: false, error: '' };
  }
  async function browseImportFile() {
    try {
      const p = await api.pickPath('txt');
      if (p && importModal) {
        importModal.path = p;
        importModal = importModal;
      }
    } catch (e: any) {
      toastMsg('err', String(e));
    }
  }
  async function saveImport() {
    if (!importModal) return;
    const m = importModal;
    m.error = '';
    if (!m.protocol) {
      m.error = '请选择协议类型（HTTP / HTTPS / SOCKS5）';
      importModal = m;
      return;
    }
    if (!m.prefix.trim()) {
      m.error = '请填写代理名称前缀';
      importModal = m;
      return;
    }
    if (!m.path.trim()) {
      m.error = '请选择代理 txt 文件（每行一条）';
      importModal = m;
      return;
    }
    m.saving = true;
    importModal = m;
    try {
      const res = await api.importProxyFile(m.prefix.trim(), m.protocol, m.path.trim());
      importModal = null;
      toastMsg('ok', `已导入 ${res.total} 个代理（新增 ${res.added}，覆盖 ${res.updated}）`);
      await refreshStatus();
    } catch (e: any) {
      m.saving = false;
      m.error = String(e);
      importModal = m;
    }
  }

  // ---------- 规则管理 ----------
  function exeDir(exe: string) {
    const s = String(exe || '');
    const i = Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/'));
    return i > 0 ? s.slice(0, i) : '';
  }
  function ruleValueFromProc(fromProc: any, kind: string) {
    if (!fromProc) return '';
    if (kind === 'dir') return fromProc.dir || '';
    if (kind === 'name') return fromProc.name || '';
    return fromProc.exe || '';
  }
  function openAddRule(kind = 'exe', value = '', fromProc: any = null) {
    if (proxies.length === 0) {
      toastMsg('err', '请先在“代理”页添加命名代理');
      return;
    }
    ruleModal = { kind, value, proxy: proxies[0].name, saving: false, error: '', fromProc };
  }
  function openAddRuleFromProc(p: any) {
    if (proxies.length === 0) {
      toastMsg('err', '请先在“代理”页添加命名代理');
      return;
    }
    const fp = { exe: p.exe || '', dir: exeDir(p.exe || ''), name: p.name || '' };
    openAddRule('exe', fp.exe, fp);
  }
  function setRuleKind(kind: string) {
    if (!ruleModal) return;
    ruleModal.kind = kind;
    if (ruleModal.fromProc) ruleModal.value = ruleValueFromProc(ruleModal.fromProc, kind);
    ruleModal = ruleModal;
  }
  async function browseRuleValue() {
    if (!ruleModal) return;
    try {
      const kind = ruleModal.kind === 'dir' ? 'dir' : 'exe';
      const p = await api.pickPath(kind);
      if (p) {
        ruleModal.value = p;
        ruleModal = ruleModal;
      }
    } catch (e: any) {
      toastMsg('err', String(e));
    }
  }
  async function saveRule() {
    if (!ruleModal) return;
    const m = ruleModal;
    m.error = '';
    if (!m.value.trim()) {
      m.error = m.fromProc
        ? '所选进程缺少对应的规则值'
        : m.kind === 'name'
          ? '请输入进程名（如 python.exe）'
          : '请选择或填写路径';
      ruleModal = m;
      return;
    }
    if (!m.proxy) {
      m.error = '请选择代理';
      ruleModal = m;
      return;
    }
    m.saving = true;
    ruleModal = m;
    try {
      await api.addRule(m.kind, m.value.trim(), m.proxy);
      ruleModal = null;
      toastMsg('ok', '规则已添加并热生效');
      await refreshStatus();
      if (tab === 'processes') reloadProcesses(true);
    } catch (e: any) {
      m.saving = false;
      m.error = String(e);
      ruleModal = m;
    }
  }

  // ---------- 进程选择弹窗（规则页进程名类型） ----------
  function openProcPicker() {
    if (!ruleModal || ruleModal.kind !== 'name') return;
    procPicker = {
      filter: '',
      sortBy: 'name',
      sortDir: 'asc',
      total: 0,
      rows: [],
      loading: false,
      gen: 0,
    };
    loadPicker(true);
  }
  function closeProcPicker() {
    if (pickerSearchTimer) {
      clearTimeout(pickerSearchTimer);
      pickerSearchTimer = null;
    }
    procPicker = null;
  }
  async function loadPicker(reset: boolean) {
    if (!procPicker) return;
    if (!reset && (procPicker.loading || procPicker.rows.length >= procPicker.total)) return;
    if (reset) {
      pickerGen++;
      procPicker.gen = pickerGen;
      procPicker.rows = [];
      procPicker.total = 0;
      procPicker.loading = true;
      if (pickerScrollEl) pickerScrollEl.scrollTop = 0;
    } else {
      procPicker.loading = true;
    }
    const p = procPicker;
    const gen = p.gen;
    const offset = reset ? 0 : p.rows.length;
    procPicker = p;
    try {
      const res = await api.listProcesses({
        filter: p.filter.trim() || undefined,
        sort_by: p.sortBy,
        sort_dir: p.sortDir,
        offset,
        limit: PICKER_PAGE,
        with_icons: true,
        force: false,
      });
      if (!procPicker || procPicker.gen !== gen) return;
      procPicker.total = res.total;
      procPicker.rows = reset ? res.rows : procPicker.rows.concat(res.rows);
      procPicker.loading = false;
      procPicker = procPicker;
    } catch (e: any) {
      if (!procPicker || procPicker.gen !== gen) return;
      procPicker.loading = false;
      procPicker = procPicker;
      toastMsg('err', String(e));
    }
  }
  function onPickerFilterInput() {
    if (pickerSearchTimer) clearTimeout(pickerSearchTimer);
    pickerSearchTimer = setTimeout(() => {
      if (procPicker) loadPicker(true);
    }, 260);
  }
  function setPickerSort(by: string) {
    if (!procPicker) return;
    if (procPicker.sortBy === by) {
      procPicker.sortDir = procPicker.sortDir === 'asc' ? 'desc' : 'asc';
    } else {
      procPicker.sortBy = by;
      procPicker.sortDir = 'asc';
    }
    procPicker = procPicker;
    loadPicker(true);
  }
  function onPickerScroll(e: Event) {
    const el = e.currentTarget as HTMLDivElement;
    if (el.scrollHeight - el.scrollTop - el.clientHeight < 120) loadPicker(false);
  }
  function selectPickerProc(p: any) {
    if (ruleModal) {
      ruleModal.value = p.name || '';
      ruleModal = ruleModal;
    }
    closeProcPicker();
  }
  async function toggleRule(r: any) {
    try {
      await api.setRuleEnabled(r.id, !r.enabled);
      await refreshStatus();
    } catch (e: any) {
      toastMsg('err', String(e));
    }
  }
  function confirmDeleteRule(r: any) {
    confirmModal = {
      title: '删除规则',
      text: `确定删除规则 ${r.type}「${r.value}」？`,
      danger: true,
      run: async () => {
        try {
          await api.deleteRule(r.id);
          toastMsg('ok', '规则已删除');
          await refreshStatus();
        } catch (e: any) {
          toastMsg('err', String(e));
        }
      },
    };
  }

  // ---------- 进程 ----------
  function openAttachModal(p: any) {
    if (proxies.length === 0) {
      toastMsg('err', '请先在“代理”页添加命名代理');
      return;
    }
    attachModal = p;
  }
  async function doAttach(pid: number, proxy: string) {
    try {
      await api.attachPid(pid, proxy);
      attachModal = null;
      toastMsg('ok', `已临时绑定 PID ${pid} → ${proxy}`);
      await refreshStatus();
      if (tab === 'processes') await reloadProcesses(true);
    } catch (e: any) {
      toastMsg('err', String(e));
    }
  }
  async function doDetach(pid: number) {
    try {
      await api.detachPid(pid);
      toastMsg('ok', `已解除 PID ${pid} 的临时绑定`);
      await refreshStatus();
      if (tab === 'processes') await reloadProcesses(true);
    } catch (e: any) {
      toastMsg('err', String(e));
    }
  }

  // ---------- 设置 ----------
  async function setTheme(theme: string) {
    try {
      uiSettings = await api.setUiSettings({ theme });
      applyTheme(uiSettings.theme);
    } catch (e: any) {
      toastMsg('err', String(e));
    }
  }
  async function toggleAutostart() {
    const next = !uiSettings.autostart;
    try {
      uiSettings = await api.setUiSettings({ autostart: next });
      toastMsg('ok', next ? '已开启开机自启到托盘' : '已关闭开机自启');
    } catch (e: any) {
      toastMsg('err', String(e));
      await refreshStatus();
    }
  }
  async function toggleAutoStartEngine() {
    const next = !uiSettings.auto_start_engine;
    try {
      uiSettings = await api.setUiSettings({ autoStartEngine: next });
      toastMsg('ok', next ? '已开启启动时直接启动引擎' : '已关闭启动时直接启动引擎');
    } catch (e: any) {
      toastMsg('err', String(e));
    }
  }
  async function openConfigDir() {
    try {
      await api.openConfigDir();
    } catch (e: any) {
      toastMsg('err', String(e));
    }
  }
  async function saveOvpnPath(path: string) {
    const next = String(path || '').trim();
    if (next === String(uiSettings.openvpn_path || '')) return;
    try {
      uiSettings = await api.setUiSettings({ openvpnPath: next });
      await refreshStatus();
      toastMsg('ok', next ? '已保存 OpenVPN 路径' : '已恢复自动探测 OpenVPN');
    } catch (e: any) {
      toastMsg('err', String(e));
    }
  }
  async function browseOvpnExe() {
    try {
      const p = await api.pickPath('exe');
      if (p) await saveOvpnPath(p);
    } catch (e: any) {
      toastMsg('err', String(e));
    }
  }
  async function probeOvpnPath() {
    if (probingOvpn) return;
    probingOvpn = true;
    try {
      uiSettings = await api.probeOpenvpnPath();
      await refreshStatus();
      toastMsg('ok', '已探测并保存 OpenVPN 路径');
    } catch (e: any) {
      toastMsg('err', String(e));
    } finally {
      probingOvpn = false;
    }
  }

  // ---------- 启动时直接启动引擎：5 秒倒计时确认框 ----------
  function stopStartupTimer() {
    if (startupTimer) {
      clearInterval(startupTimer);
      startupTimer = null;
    }
  }
  function beginStartupPrompt() {
    stopStartupTimer();
    startupPrompt = { countdown: 5 };
    startupTimer = setInterval(() => {
      if (!startupPrompt) {
        stopStartupTimer();
        return;
      }
      const next = startupPrompt.countdown - 1;
      if (next <= 0) {
        stopStartupTimer();
        startupPrompt = null;
        startEngine();
      } else {
        startupPrompt = { countdown: next };
      }
    }, 1000);
  }
  function cancelStartupPrompt() {
    stopStartupTimer();
    startupPrompt = null;
  }
  function confirmStartupPrompt() {
    stopStartupTimer();
    startupPrompt = null;
    startEngine();
  }

  function onKeydown(e: KeyboardEvent) {
    const tag = (e.target as HTMLElement | null)?.tagName || '';
    if (!['INPUT', 'TEXTAREA', 'SELECT'].includes(tag) && ['PageUp', 'PageDown', 'Home', 'End', 'ArrowUp', 'ArrowDown', ' '].includes(e.key)) {
      markConnUserScroll();
      markLogUserScroll();
    }
    if (e.key === 'Escape') {
      if (driverBlockedModal) ackDriverBlocked();
      else if (startupPrompt) cancelStartupPrompt();
      else if (confirmModal) confirmModal = null;
      else if (proxyModal) closeProxyModal();
      else if (procPicker) closeProcPicker();
      else if (ruleModal) ruleModal = null;
      else if (importModal) importModal = null;
      else if (attachModal) attachModal = null;
    }
  }

  onMount(async () => {
    try {
      const b = await api.bootstrap();
      status = b.status;
      syncDriverBlocked(status);
      uiSettings = b.ui_settings || uiSettings;
      tab = uiSettings.last_tab || 'overview';
      applyTheme(uiSettings.theme || 'dark');
      if (b.startup_notices && b.startup_notices.length) {
        toastMsg('info', b.startup_notices.join('；'));
      }
      if (b.prompt_start_engine && !status?.engine_running) {
        beginStartupPrompt();
      }
      await refreshLogs();
    } catch (e: any) {
      loadError = String(e);
    } finally {
      bootstrapped = true;
      await tick();
      await new Promise((r) => requestAnimationFrame(() => r(null)));
      try {
        await api.uiReady();
      } catch {
        /* ignore */
      }
      if (tab === 'processes') {
        await tick();
        if (procRowsEl) procViewportH = procRowsEl.clientHeight;
        loadProcesses(false);
      }
    }

    setInterval(() => {
      refreshStatus();
    }, 1000);
    setInterval(() => {
      refreshLogs();
    }, 1000);

    const onResize = () => {
      if (procRowsEl) {
        procViewportH = procRowsEl.clientHeight;
        ensureProcPages();
      }
    };
    window.addEventListener('resize', onResize);
  });

  onDestroy(() => {
    stopStartupTimer();
    stopQuickParse();
    if (procFilterTimer) clearTimeout(procFilterTimer);
    if (pickerSearchTimer) clearTimeout(pickerSearchTimer);
  });
</script>

<svelte:window on:keydown={onKeydown} on:pointerup={onGlobalPointerUp} on:pointercancel={onGlobalPointerUp} />

<div class="app">
  <div class="resize n" on:pointerdown={(e) => startResize(e, 'North')}></div>
  <div class="resize s" on:pointerdown={(e) => startResize(e, 'South')}></div>
  <div class="resize e" on:pointerdown={(e) => startResize(e, 'East')}></div>
  <div class="resize w" on:pointerdown={(e) => startResize(e, 'West')}></div>
  <div class="resize ne" on:pointerdown={(e) => startResize(e, 'NorthEast')}></div>
  <div class="resize nw" on:pointerdown={(e) => startResize(e, 'NorthWest')}></div>
  <div class="resize se" on:pointerdown={(e) => startResize(e, 'SouthEast')}></div>
  <div class="resize sw" on:pointerdown={(e) => startResize(e, 'SouthWest')}></div>

  <div class="titlebar" on:mousedown={onTitlebarDown}>
    <div class="tb-left">
      <span class="brand-mark" class:on={engineRunning}><img src={brandIcon} alt="" /></span>
      <span class="app-title">六度进程代理人</span>
    </div>
    <div class="tb-right">
      <button class="tb-btn" title="切换主题" on:click={toggleTheme}>{@html uiSettings.theme === 'dark' ? ICONS.sun : ICONS.moon}</button>
      <button class="tb-btn close" title="隐藏到托盘" on:click={hideToTray}>{@html ICONS.close}</button>
    </div>
  </div>

  {#if !bootstrapped}
    <div class="boot">
      <div class="spinner"></div>
      <div>正在加载…</div>
      {#if loadError}<div class="form-err">{loadError}</div>{/if}
    </div>
  {:else}
    <div class="body">
      <aside class="sidebar">
        {#each NAV as item}
          <button class="nav-item" class:active={tab === item.id} on:click={() => switchTab(item.id)}>
            <span class="nav-ico">{@html item.icon}</span>
            <span>{item.label}</span>
          </button>
        {/each}
        <div class="side-foot">
          <span class="status-dot" class:on={engineRunning}></span>
          <span>{engineRunning ? '运行中' : '已停止'}</span>
        </div>
      </aside>

      <main class="content" class:no-scroll={tab === 'overview' || tab === 'processes'}>
        {#if tab === 'overview'}
          <section class="page fill">
            <div class="status-strip">
              <span class="status-dot" class:on={engineRunning}></span>
              <span class="status-text">{engineRunning ? '引擎运行中' : '引擎已停止'}</span>
              {#if engineRunning && status?.started_at}
                <span class="muted small">启动于 {status.started_at}</span>
              {/if}
              <button
                class="btn small"
                class:primary={!engineRunning}
                class:danger={engineRunning}
                disabled={engineBusy}
                on:click={engineRunning ? stopEngine : startEngine}
              >
                {engineBusy ? '处理中…' : engineRunning ? '停止引擎' : '启动引擎'}
              </button>
              <div class="status-spacer"></div>
              <div class="status-counts">
                <span><b>{proxies.length}</b> 代理</span>
                <span><b>{rules.length}</b> 规则</span>
                <span><b>{attachments.length}</b> 绑定</span>
                <span><b>{activeConns.length}</b> 活跃连接</span>
              </div>
            </div>

            <div class="panel conn-panel">
              <div class="panel-head">
                <h2>活跃连接</h2>
                <span class="muted">{monitorEnabled ? `${connections.length} 条` : '监控已停止'}</span>
                <div class="status-spacer"></div>
                <div class="head-actions">
                  <button class="btn tiny" disabled={!engineRunning} title={engineRunning ? (monitorEnabled ? '停止记录活跃连接' : '开始记录活跃连接') : '启动引擎后可用'} on:click={toggleMonitor}>
                    {monitorEnabled ? '停止' : '监控'}
                  </button>
                </div>
              </div>
              <div class="table-wrap fill" bind:this={connWrapEl} on:scroll={onConnScroll} on:wheel={onConnWheel} on:pointerdown={onConnPointerDown}>
                <table class="tbl fixed">
                  <colgroup>
                    <col style="width:54px" />
                    <col style="width:24%" />
                    <col style="width:72px" />
                    <col />
                    <col style="width:72px" />
                    <col style="width:118px" />
                  </colgroup>
                  <thead>
                    <tr>
                      <th class="sortable" on:click={() => setConnSort('proto')}>协议 <span class="sort-ind">{@html sortSvg(connSortBy === 'proto', connSortDir)}</span></th>
                      <th class="sortable" on:click={() => setConnSort('proc')}>程序 / PID <span class="sort-ind">{@html sortSvg(connSortBy === 'proc', connSortDir)}</span></th>
                      <th class="sortable" on:click={() => setConnSort('proxy')}>代理 <span class="sort-ind">{@html sortSvg(connSortBy === 'proxy', connSortDir)}</span></th>
                      <th class="sortable" on:click={() => setConnSort('target')}>目标 <span class="sort-ind">{@html sortSvg(connSortBy === 'target', connSortDir)}</span></th>
                      <th class="sortable" on:click={() => setConnSort('status')}>状态 <span class="sort-ind">{@html sortSvg(connSortBy === 'status', connSortDir)}</span></th>
                      <th class="sortable" on:click={() => setConnSort('bytes')}>流量 <span class="sort-ind">{@html sortSvg(connSortBy === 'bytes', connSortDir)}</span></th>
                    </tr>
                  </thead>
                  <tbody>
                    {#if connections.length === 0}
                      <tr class="empty-row">
                        <td colspan="6">{monitorEnabled ? '暂无连接记录' : '监控已停止'}</td>
                      </tr>
                    {:else}
                      {#each sortedConns as c (c.id)}
                        <tr>
                          <td><span class="tag">{c.proto}</span></td>
                          <td>
                            <div class="proc-cell" title={c.exe}>
                              <span class="strong ellipsis">{procName(c.exe)}</span>
                              <span class="muted mono pid-tag">#{c.pid}</span>
                            </div>
                          </td>
                          <td class="strong" title={c.proxy}>{c.proxy}</td>
                          <td class="mono" title={c.target}>{c.target}</td>
                          <td>
                            <span class="state"><span class="status-dot sm {connStatusClass(c.status)}"></span>{connStatusLabel(c.status)}</span>
                          </td>
                          <td class="mono muted">↑{fmtBytes(c.bytes_up)} ↓{fmtBytes(c.bytes_down)}</td>
                        </tr>
                      {/each}
                    {/if}
                  </tbody>
                </table>
              </div>
            </div>

            <div class="panel log-panel" class:collapsed={logCollapsed}>
              <div class="panel-head">
                <button class="icon-btn" title={logCollapsed ? '展开日志' : '折叠日志'} on:click={toggleLogCollapsed}>
                  {@html logCollapsed ? ICONS.chevronDown : ICONS.chevronUp}
                </button>
                <h2>日志</h2>
                {#if logCollapsed && displayLogs.length > 0}
                  <span class="log-latest ellipsis"><span class="log-level {levelClass(displayLogs[displayLogs.length - 1].level)}">{displayLogs[displayLogs.length - 1].level}</span> {displayLogs[displayLogs.length - 1].message}</span>
                {/if}
                <div class="status-spacer"></div>
                <div class="head-actions">
                  <button class="btn tiny" on:click={toggleLogs}>{logsEnabled ? '停止' : '启用'}</button>
                  <button class="btn tiny" on:click={clearLogs}>清空</button>
                </div>
              </div>
              {#if !logCollapsed}
                <div class="log-list" bind:this={logListEl} on:scroll={onLogScroll} on:wheel={onLogWheel} on:pointerdown={onLogPointerDown}>
                  {#if displayLogs.length === 0}
                    <div class="empty small">暂无日志</div>
                  {:else}
                    {#each displayLogs as l (l.seq)}
                      <div class="log-row">
                        <span class="log-time">{String(l.time || '').slice(11)}</span>
                        <span class="log-level {levelClass(l.level)}">{l.level}</span>
                        <span class="log-msg">{l.message}</span>
                      </div>
                    {/each}
                  {/if}
                </div>
              {/if}
            </div>
          </section>
        {:else if tab === 'proxies'}
          <section class="page">
            <div class="page-head">
              <h1>代理</h1>
              <div class="head-actions">
                <button class="btn small" on:click={openImport}>导入 代理.txt</button>
                <button class="btn primary small" on:click={openAddProxy}>添加代理</button>
              </div>
            </div>
            <div class="panel grow-panel">
              {#if proxies.length === 0}
                <div class="empty">暂无代理</div>
              {:else}
                <div class="table-wrap fill">
                  <table class="tbl fixed">
                    <colgroup>
                      <col style="width:11%" />
                      <col style="width:22%" />
                      <col style="width:13%" />
                      <col style="width:16%" />
                      <col style="width:19%" />
                      <col style="width:19%" />
                    </colgroup>
                    <thead>
                      <tr>
                        <th>名称</th>
                        <th>地址</th>
                        <th>认证</th>
                        <th>状态</th>
                        <th>出口测试</th>
                        <th>操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {#each proxies as p (p.name)}
                        <tr>
                          <td title={p.name}>
                            <div class="strong ellipsis">{p.name}</div>
                            <div class="tag proto-tag">{protoLabel(p.protocol)}</div>
                          </td>
                          {#if p.protocol === 'ovpn'}
                            <td class="mono" title={p.ovpn_path || p.ovpn_file}>{p.ovpn_file || '—'}</td>
                            <td class="muted" title={p.protocol === 'ovpn' ? (p.username || p.password_set ? '证书 + 用户名密码认证' : '证书认证') : ''}>{proxyAuthLabel(p)}</td>
                            <td>
                              <span class="state tunnel-state {tunnelStateClass(p.tunnel_state)}" title={tunnelTooltip(p)}>
                                <span class="status-dot sm {tunnelStateClass(p.tunnel_state)}"></span>{tunnelStateLabel(p.tunnel_state)}
                              </span>
                            </td>
                          {:else}
                            <td class="mono" title="{p.host}:{p.port}">{p.host}:{p.port}</td>
                            <td class="muted">{proxyAuthLabel(p)}</td>
                            <td>
                              <span class="tag {udpTagClass(p)}" title={p.udp_detail || udpText(p)}>{udpText(p)}</span>
                            </td>
                          {/if}
                          <td class="mono">
                            {#if testState[p.name]?.loading}
                              <span class="muted">测试中…</span>
                            {:else if testState[p.name]?.result}
                              {@const r = testState[p.name].result}
                              {#if r.ok}
                                <div class="test-line text-good" title="出口 IP">{r.exit_ip}</div>
                                <div class="test-sub">{r.latency_ms} ms</div>
                              {:else}
                                <div class="test-line text-bad">失败</div>
                                <div class="test-sub" title={r.error}>{r.error}</div>
                              {/if}
                            {:else}
                              <span class="muted">—</span>
                            {/if}
                          </td>
                          <td>
                            <div class="row-actions">
                              <button class="btn tiny" disabled={testState[p.name]?.loading} on:click={() => testProxy(p.name)}>测试</button>
                              <button class="btn tiny" on:click={() => openEditProxy(p)}>编辑</button>
                              <button class="btn tiny danger-ghost" on:click={() => confirmDeleteProxy(p)}>删除</button>
                            </div>
                          </td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                </div>
              {/if}
            </div>
          </section>
        {:else if tab === 'rules'}
          <section class="page">
            <div class="page-head">
              <h1>规则</h1>
              <div class="head-actions">
                <button class="btn primary small" on:click={() => openAddRule()}>添加规则</button>
              </div>
            </div>
            <div class="hint">优先级：PID 绑定 &gt; exe &gt; 进程名 &gt; 目录；未命中直连。</div>
            {#if rules.length === 0}
              <div class="panel"><div class="empty">暂无规则</div></div>
            {:else}
              <div class="panel grow-panel">
                <div class="table-wrap fill">
                  <table class="tbl fixed">
                    <colgroup>
                      <col style="width:40px" />
                      <col style="width:78px" />
                      <col />
                      <col style="width:112px" />
                      <col style="width:64px" />
                      <col style="width:64px" />
                    </colgroup>
                    <thead>
                      <tr>
                        <th class="sortable" on:click={() => setRuleSort('order')}># <span class="sort-ind">{@html sortSvg(ruleSortBy === 'order', ruleSortDir)}</span></th>
                        <th class="sortable" on:click={() => setRuleSort('type')}>类型 <span class="sort-ind">{@html sortSvg(ruleSortBy === 'type', ruleSortDir)}</span></th>
                        <th class="sortable" on:click={() => setRuleSort('value')}>值 <span class="sort-ind">{@html sortSvg(ruleSortBy === 'value', ruleSortDir)}</span></th>
                        <th class="sortable" on:click={() => setRuleSort('proxy')}>代理 <span class="sort-ind">{@html sortSvg(ruleSortBy === 'proxy', ruleSortDir)}</span></th>
                        <th class="sortable" on:click={() => setRuleSort('enabled')}>启用 <span class="sort-ind">{@html sortSvg(ruleSortBy === 'enabled', ruleSortDir)}</span></th>
                        <th>操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {#each sortedRules as row (row.r.id)}
                        {@const r = row.r}
                        <tr>
                          <td class="muted mono">{row.idx}</td>
                          <td><span class="tag">{r.type}</span></td>
                          <td class="mono" title={r.value}>{r.value}</td>
                          <td class="strong" title={r.proxy}>{r.proxy}</td>
                          <td>
                            <button class="switch" class:on={r.enabled} title={r.enabled ? '已启用' : '已禁用'} aria-label={r.enabled ? '已启用' : '已禁用'} on:click={() => toggleRule(r)}>
                              <span class="knob"></span>
                            </button>
                          </td>
                          <td>
                            <button class="btn tiny danger-ghost" on:click={() => confirmDeleteRule(r)}>删除</button>
                          </td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                </div>
              </div>
            {/if}
          </section>
        {:else if tab === 'processes'}
          <section class="page fill">
            <div class="page-head">
              <h1>进程</h1>
              <div class="muted">{procTotal} 个进程</div>
            </div>
            <div class="toolbar">
              <input class="search" placeholder="搜索进程名 / PID / 路径…" bind:value={procFilter} on:input={onProcFilterInput} />
              <button class="btn small" disabled={manualRefreshing} on:click={manualRefreshProcs}>{manualRefreshing ? '刷新中…' : '刷新'}</button>
            </div>
            <div class="panel grow-panel proc-panel">
              <div class="proc-table">
                <div class="proc-head">
                  <div class="pc pc-ico"></div>
                  <div class="pc sortable" on:click={() => setProcSort('name')}>名称 <span class="sort-ind">{@html sortSvg(procSortBy === 'name', procSortDir)}</span></div>
                  <div class="pc sortable" on:click={() => setProcSort('pid')}>PID <span class="sort-ind">{@html sortSvg(procSortBy === 'pid', procSortDir)}</span></div>
                  <div class="pc sortable" on:click={() => setProcSort('match')}>匹配 <span class="sort-ind">{@html sortSvg(procSortBy === 'match', procSortDir)}</span></div>
                  <div class="pc sortable" on:click={() => setProcSort('exe')}>路径 <span class="sort-ind">{@html sortSvg(procSortBy === 'exe', procSortDir)}</span></div>
                  <div class="pc pc-actions">操作</div>
                </div>
                <div class="proc-body" bind:this={procRowsEl} on:scroll={onProcScroll}>
                  {#if procLoadingFirst && !procLoadedOnce}
                    <div class="empty small">正在加载进程列表…</div>
                  {:else if procTotal === 0 && procLoadedOnce}
                    <div class="empty small">无匹配进程</div>
                  {:else}
                    <div class="proc-spacer" style="height:{procTotal * PROC_ROW_H}px">
                      {#each procVisible as [idx, p] (p.pid)}
                        <div class="proc-row" style="transform: translateY({idx * PROC_ROW_H}px)">
                          <div class="pc pc-ico">
                            {#if p.icon}
                              <img class="proc-ico" src={p.icon} alt="" />
                            {:else}
                              <span class="proc-ico placeholder"></span>
                            {/if}
                          </div>
                          <div class="pc ellipsis strong" title={p.name}>{p.name}</div>
                          <div class="pc mono muted">{p.pid}</div>
                          <div class="pc pc-match">
                            {#if p.matched_proxy}
                              <span class="state"><span class="status-dot sm accent"></span><span class="text-accent strong ellipsis">{p.matched_proxy}</span></span>
                              <span class="tag">{matchLabel(p)}</span>
                            {:else}
                              <span class="state"><span class="status-dot sm"></span><span class="muted">直连</span></span>
                            {/if}
                          </div>
                          <div class="pc ellipsis mono muted" title={p.exe}>{p.exe}</div>
                          <div class="pc pc-actions">
                            {#if p.matched_by && p.matched_by.startsWith('attach:')}
                              <button class="btn tiny" on:click={() => doDetach(p.pid)}>解除</button>
                            {:else}
                              <button class="btn tiny" on:click={() => openAttachModal(p)}>绑定</button>
                            {/if}
                            {#if p.exe && !p.exe.startsWith('(')}
                              <button class="btn tiny" on:click={() => openAddRuleFromProc(p)}>加规则</button>
                            {/if}
                          </div>
                        </div>
                      {/each}
                    </div>
                  {/if}
                </div>
              </div>
            </div>
          </section>
        {:else if tab === 'settings'}
          <section class="page">
            <div class="page-head"><h1>设置</h1></div>

            <div class="section">
              <h2>外观</h2>
              <div class="setting-row">
                <div>
                  <div class="strong">主题</div>
                  <div class="muted">切换深色 / 浅色主题。</div>
                </div>
                <div class="theme-cards">
                  <button class="theme-card" class:active={uiSettings.theme === 'dark'} on:click={() => setTheme('dark')}>
                    <span class="theme-swatch dark-swatch"></span>深色
                  </button>
                  <button class="theme-card" class:active={uiSettings.theme === 'light'} on:click={() => setTheme('light')}>
                    <span class="theme-swatch light-swatch"></span>浅色
                  </button>
                </div>
              </div>
            </div>

            <div class="section">
              <h2>启动</h2>
              <div class="setting-row">
                <div>
                  <div class="strong">开机自启到托盘</div>
                  <div class="muted">登录 Windows 后自动启动到托盘。</div>
                </div>
                <button class="switch" class:on={uiSettings.autostart} aria-label="开机自启到托盘" on:click={toggleAutostart}><span class="knob"></span></button>
              </div>
              <div class="setting-row">
                <div>
                  <div class="strong">启动时直接启动引擎</div>
                  <div class="muted">手动打开倒计时 5 秒启动；托盘自启直接启动。</div>
                </div>
                <button class="switch" class:on={uiSettings.auto_start_engine} aria-label="启动时直接启动引擎" on:click={toggleAutoStartEngine}><span class="knob"></span></button>
              </div>
            </div>

            <div class="section">
              <h2>OpenVPN</h2>
              <div class="setting-row">
                <div>
                  <div class="strong">OpenVPN 路径</div>
                  <div class="muted ellipsis" title={status?.openvpn_path}>{status?.openvpn_path ? `当前：${status.openvpn_path}` : '未探测到 openvpn.exe，请点击探测或选择。'}</div>
                </div>
                <div class="ovpn-path-ctrl">
                  <button class="btn small" disabled={probingOvpn} on:click={probeOvpnPath}>{probingOvpn ? '探测中…' : '探测'}</button>
                  <button class="btn small" on:click={browseOvpnExe}>选择</button>
                </div>
              </div>
            </div>

            <div class="section">
              <h2>关于</h2>
              <div class="about-grid">
                <div class="muted">应用</div><div>{status?.app_name || '六度进程代理人'} v{status?.version || ''}</div>
                <div class="muted">配置文件</div><div class="mono ellipsis" title={status?.config_path}>{status?.config_path || '-'}</div>
                <div class="muted">日志文件</div><div class="mono ellipsis" title={status?.log_path}>{status?.log_path || '-'}</div>
                <div class="muted">引擎模式</div><div>WinDivert 透明重定向</div>
                <div class="muted">退出</div><div>关闭窗口隐藏到托盘；托盘右键“退出”结束程序</div>
              </div>
              <div class="head-actions" style="margin-top:10px">
                <button class="btn small" on:click={openConfigDir}>打开配置目录</button>
              </div>
            </div>
          </section>
        {/if}
      </main>
    </div>
  {/if}

  <!-- 代理添加/编辑弹窗 -->
  {#if proxyModal}
    <div class="overlay">
      <div class="modal">
        <h3>{proxyModal.mode === 'add' ? '添加代理' : '编辑代理'}</h3>
        <label>名称</label>
        <input placeholder="例如 work" bind:value={proxyModal.name} />
        <label>类型</label>
        <div class="seg">
          <button class:active={proxyModal.protocol === 'http'} on:click={() => (proxyModal.protocol = 'http')}>HTTP</button>
          <button class:active={proxyModal.protocol === 'https'} on:click={() => (proxyModal.protocol = 'https')}>HTTPS</button>
          <button class:active={proxyModal.protocol === 'socks5'} on:click={() => (proxyModal.protocol = 'socks5')}>SOCKS5</button>
          <button class:active={proxyModal.protocol === 'ovpn'} on:click={() => (proxyModal.protocol = 'ovpn')}>OVPN</button>
        </div>
        {#if proxyModal.protocol === 'ovpn'}
          <label>.ovpn 文件</label>
          <div class="pass-row">
            <input
              readonly
              value={proxyModal.ovpnSource ? proxyModal.ovpnSourceName : proxyModal.ovpnExistingFile}
              placeholder="选择 .ovpn 文件…"
              title={proxyModal.ovpnSource || proxyModal.ovpnExistingFile}
            />
            <button class="btn small" on:click={browseOvpnFile}>{proxyModal.ovpnSource || proxyModal.ovpnExistingFile ? '更换' : '选择文件'}</button>
          </div>
          <div class="quick-hint ovpn-hint">
            {proxyModal.ovpnSource ? '保存后复制到 data/ovpn 并自动命名' : proxyModal.ovpnExistingFile ? `当前：data/ovpn/${proxyModal.ovpnExistingFile}` : '复制到 data/ovpn 并自动命名'}
          </div>
        {:else}
          <label>快速解析</label>
          <input
            placeholder="粘贴一行，如 user:pass@host:port"
            bind:value={proxyModal.quickLine}
            on:input={onQuickLineInput}
          />
          {#if proxyModal.quickMsg}
            <div class="quick-hint" class:ok={proxyModal.quickOk}>{proxyModal.quickMsg}</div>
          {/if}
          <div class="row2">
            <div>
              <label>主机</label>
              <input placeholder="主机地址" bind:value={proxyModal.host} />
            </div>
            <div class="w-narrow">
              <label>端口</label>
              <input type="number" min="1" max="65535" bind:value={proxyModal.port} />
            </div>
          </div>
        {/if}
        <label>用户名（可选）</label>
        <input placeholder="可选" bind:value={proxyModal.username} />
        <label>密码（可选）</label>
        <div class="pass-row">
          <input type={proxyModal.showPass ? 'text' : 'password'} placeholder="可选" bind:value={proxyModal.password} />
          <button class="btn small" on:click={() => (proxyModal.showPass = !proxyModal.showPass)}>{proxyModal.showPass ? '隐藏' : '显示'}</button>
        </div>
        {#if proxyModal.error}<div class="form-err">{proxyModal.error}</div>{/if}
        <div class="modal-foot">
          <button class="btn" on:click={closeProxyModal}>取消</button>
          <button class="btn primary" disabled={proxyModal.saving} on:click={saveProxy}>{proxyModal.saving ? '保存中…' : '保存'}</button>
        </div>
      </div>
    </div>
  {/if}

  <!-- 导入代理.txt -->
  {#if importModal}
    <div class="overlay">
      <div class="modal">
        <h3>导入 代理文件</h3>
        <div class="muted" style="margin-bottom:4px;font-size:11px;line-height:1.55">每行一条，支持 host:port:user:pass 等常见格式。</div>
        <label>协议类型</label>
        <div class="seg">
          <button class:active={importModal.protocol === 'http'} on:click={() => (importModal.protocol = 'http')}>HTTP</button>
          <button class:active={importModal.protocol === 'https'} on:click={() => (importModal.protocol = 'https')}>HTTPS</button>
          <button class:active={importModal.protocol === 'socks5'} on:click={() => (importModal.protocol = 'socks5')}>SOCKS5</button>
        </div>
        <label>名称前缀</label>
        <input placeholder="例如 proxy" bind:value={importModal.prefix} />
        <div class="muted" style="font-size:11px">同名同地址覆盖，否则追加后缀。</div>
        <label>代理文件</label>
        <div class="pass-row">
          <input placeholder="选择 代理.txt…" bind:value={importModal.path} />
          <button class="btn small" on:click={browseImportFile}>选择文件</button>
        </div>
        {#if importModal.error}<div class="form-err">{importModal.error}</div>{/if}
        <div class="modal-foot">
          <button class="btn" on:click={() => (importModal = null)}>取消</button>
          <button class="btn primary" disabled={importModal.saving} on:click={saveImport}>{importModal.saving ? '导入中…' : '导入'}</button>
        </div>
      </div>
    </div>
  {/if}

  <!-- 规则添加弹窗 -->
  {#if ruleModal}
    <div class="overlay">
      <div class="modal">
        <h3>添加规则</h3>
        <label>规则类型</label>
        <div class="seg">
          <button class:active={ruleModal.kind === 'exe'} on:click={() => setRuleKind('exe')}>exe 路径</button>
          <button class:active={ruleModal.kind === 'dir'} on:click={() => setRuleKind('dir')}>目录</button>
          <button class:active={ruleModal.kind === 'name'} on:click={() => setRuleKind('name')}>进程名</button>
        </div>
        {#if ruleModal.fromProc}
          <label>{ruleModal.kind === 'exe' ? 'exe 路径' : ruleModal.kind === 'dir' ? '目录路径' : '进程名'}</label>
          <div class="rule-fixed mono" title={ruleModal.value}>{ruleModal.value || '—'}</div>
        {:else}
          <label>{ruleModal.kind === 'exe' ? 'exe 绝对路径' : ruleModal.kind === 'dir' ? '目录绝对路径' : '进程名'}</label>
          <div class="pass-row">
            <input placeholder={ruleModal.kind === 'name' ? '例如 python.exe' : '选择或输入路径'} bind:value={ruleModal.value} />
            {#if ruleModal.kind === 'name'}
              <button class="btn small" on:click={openProcPicker}>选择</button>
            {:else}
              <button class="btn small" on:click={browseRuleValue}>浏览…</button>
            {/if}
          </div>
        {/if}
        <label>使用代理</label>
        <select bind:value={ruleModal.proxy}>
          {#each proxies as p (p.name)}
            <option value={p.name}>{p.name}（{proxyEndpointLabel(p)}）</option>
          {/each}
        </select>
        {#if ruleModal.error}<div class="form-err">{ruleModal.error}</div>{/if}
        <div class="modal-foot">
          <button class="btn" on:click={() => (ruleModal = null)}>取消</button>
          <button class="btn primary" disabled={ruleModal.saving} on:click={saveRule}>{ruleModal.saving ? '保存中…' : '添加'}</button>
        </div>
      </div>
    </div>
  {/if}

  <!-- 进程选择弹窗（规则页按进程名添加） -->
  {#if procPicker}
    <div class="overlay">
      <div class="modal picker-modal">
        <h3>选择进程</h3>
        <input class="search" placeholder="搜索进程名 / PID…" bind:value={procPicker.filter} on:input={onPickerFilterInput} />
        <div class="picker-table">
          <div class="picker-head">
            <div class="pk pk-ico"></div>
            <div class="pk sortable" on:click={() => setPickerSort('name')}>进程名 <span class="sort-ind">{@html sortSvg(procPicker.sortBy === 'name', procPicker.sortDir)}</span></div>
            <div class="pk sortable" on:click={() => setPickerSort('pid')}>PID <span class="sort-ind">{@html sortSvg(procPicker.sortBy === 'pid', procPicker.sortDir)}</span></div>
            <div class="pk pk-act">选择</div>
          </div>
          <div class="picker-body" bind:this={pickerScrollEl} on:scroll={onPickerScroll}>
            {#if procPicker.rows.length === 0 && procPicker.loading}
              <div class="empty small">正在加载进程列表…</div>
            {:else if procPicker.rows.length === 0}
              <div class="empty small">无匹配进程</div>
            {:else}
              {#each procPicker.rows as p (p.pid)}
                <div class="picker-row">
                  <div class="pk pk-ico">
                    {#if p.icon}
                      <img class="proc-ico" src={p.icon} alt="" />
                    {:else}
                      <span class="proc-ico placeholder"></span>
                    {/if}
                  </div>
                  <div class="pk ellipsis strong" title={p.exe}>{p.name}</div>
                  <div class="pk mono muted">{p.pid}</div>
                  <div class="pk pk-act"><button class="btn tiny" on:click={() => selectPickerProc(p)}>选择</button></div>
                </div>
              {/each}
              {#if procPicker.loading}
                <div class="picker-loading muted small">加载中…</div>
              {/if}
            {/if}
          </div>
        </div>
        <div class="modal-foot">
          <button class="btn" on:click={closeProcPicker}>取消</button>
        </div>
      </div>
    </div>
  {/if}

  <!-- 临时绑定进程弹窗 -->
  {#if attachModal}
    <div class="overlay">
      <div class="modal">
        <h3>临时绑定进程</h3>
        <div class="muted" style="margin-bottom:10px">PID {attachModal.pid} · {attachModal.name}</div>
        <div class="attach-list">
          {#each proxies as p (p.name)}
            <button class="attach-item" on:click={() => doAttach(attachModal.pid, p.name)}>
              <b>{p.name}</b>
              <span class="muted mono">{proxyEndpointLabel(p)}</span>
            </button>
          {/each}
        </div>
        <div class="modal-foot">
          <button class="btn" on:click={() => (attachModal = null)}>取消</button>
        </div>
      </div>
    </div>
  {/if}

  <!-- 确认弹窗 -->
  {#if confirmModal}
    <div class="overlay">
      <div class="modal small-modal">
        <h3>{confirmModal.title}</h3>
        <div class="confirm-text">{confirmModal.text}</div>
        <div class="modal-foot">
          <button class="btn" on:click={() => (confirmModal = null)}>取消</button>
          <button
            class="btn"
            class:danger={confirmModal.danger}
            class:primary={!confirmModal.danger}
            on:click={async () => {
              const m = confirmModal;
              confirmModal = null;
              if (m?.run) await m.run();
            }}>确定</button
          >
        </div>
      </div>
    </div>
  {/if}

  <!-- WinDivert 驱动被安全软件拦截提示框（点击外部不关闭；Esc 或按钮关闭） -->
  {#if driverBlockedModal}
    <div class="overlay">
      <div class="modal small-modal blocked-modal">
        <h3>驱动被安全软件拦截</h3>
        <div class="confirm-text blocked-text">
          <p>检测到 WinDivert 驱动被安全软件拦截或驱动文件被隔离，引擎无法启动。</p>
          <p>请在杀毒软件（如 360、火绒、Windows Defender 等）中解除对 <b>WinDivert64.sys</b> 的拦截、从隔离区恢复文件，并将本程序目录加入信任/白名单；同时确认 <b>WinDivert64.sys</b> 与程序在同一目录。</p>
          <p>处理后请重新点击启动引擎。</p>
          <p class="blocked-detail" title={driverBlockedModal}>{driverBlockedModal}</p>
        </div>
        <div class="modal-foot">
          <button class="btn primary" on:click={ackDriverBlocked}>知道了</button>
        </div>
      </div>
    </div>
  {/if}

  <!-- 启动引擎倒计时确认框（点击外部不关闭；取消或 Esc 则本次不启动） -->
  {#if startupPrompt}
    <div class="overlay">
      <div class="modal small-modal">
        <h3>启动引擎？</h3>
        <div class="confirm-text">{startupPrompt.countdown} 秒后自动启动引擎。</div>
        <div class="modal-foot">
          <button class="btn" on:click={cancelStartupPrompt}>取消</button>
          <button class="btn primary" on:click={confirmStartupPrompt}>启动({startupPrompt.countdown})</button>
        </div>
      </div>
    </div>
  {/if}

  {#if toast}
    <div class="toast {toast.kind}">{toast.text}</div>
  {/if}
</div>
