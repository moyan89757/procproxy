import { invoke } from '@tauri-apps/api/core';

export interface ProxyInput {
  name: string;
  protocol: string;
  host: string;
  port: number;
  username?: string;
  password?: string;
  ovpnSource?: string;
}

export interface ImportSummary {
  total: number;
  added: number;
  updated: number;
  names: string[];
}

export interface ParsedProxyLine {
  protocol: string | null;
  host: string;
  port: number;
  username: string;
  password: string;
}

export const api = {
  bootstrap: () => invoke<any>('bootstrap'),
  getStatus: () => invoke<any>('get_status'),
  startEngine: () => invoke<any>('start_engine'),
  stopEngine: () => invoke<any>('stop_engine'),

  addProxy: (proxy: ProxyInput) => invoke<void>('add_proxy', { proxy }),
  updateProxy: (origName: string, proxy: ProxyInput) => invoke<void>('update_proxy', { origName, proxy }),
  deleteProxy: (name: string) => invoke<void>('delete_proxy', { name }),
  getProxySecret: (name: string) => invoke<{ username: string; password: string }>('get_proxy_secret', { name }),
  importProxyFile: (prefix: string, protocol: string, path: string) =>
    invoke<ImportSummary>('import_proxy_file', { prefix, protocol, path }),
  parseProxyLine: (line: string) => invoke<ParsedProxyLine>('parse_proxy_line', { line }),
  testProxy: (name: string) =>
    invoke<{ ok: boolean; exit_ip: string; latency_ms: number; error: string }>('test_proxy', { name }),

  addRule: (kind: string, value: string, proxy: string) => invoke<any>('add_rule', { kind, value, proxy }),
  deleteRule: (id: string) => invoke<void>('delete_rule', { id }),
  setRuleEnabled: (id: string, enabled: boolean) => invoke<void>('set_rule_enabled', { id, enabled }),

  listProcesses: (query: any = {}) => invoke<any>('list_processes', { query }),
  attachPid: (pid: number, proxy: string) => invoke<void>('attach_pid', { pid, proxy }),
  detachPid: (pid: number) => invoke<boolean>('detach_pid', { pid }),

  getConnections: () => invoke<any[]>('get_connections'),
  getLogs: (sinceSeq?: number, limit?: number) => invoke<any[]>('get_logs', { sinceSeq: sinceSeq ?? null, limit: limit ?? 200 }),
  clearLogs: () => invoke<void>('clear_logs'),
  ackDriverBlockedError: () => invoke<any>('ack_driver_blocked_error'),
  setLogsEnabled: (enabled: boolean) => invoke<boolean>('set_logs_enabled', { enabled }),
  setMonitorEnabled: (enabled: boolean) => invoke<boolean>('set_monitor_enabled', { enabled }),

  getUiSettings: () => invoke<any>('get_ui_settings'),
  setUiSettings: (patch: { theme?: string; autostart?: boolean; autoStartEngine?: boolean; openvpnPath?: string }) =>
    invoke<any>('set_ui_settings', patch),
  probeOpenvpnPath: () => invoke<any>('probe_openvpn_path'),
  setLastTab: (tab: string) => invoke<void>('set_last_tab', { tab }),

  uiReady: () => invoke<void>('ui_ready'),
  hideToTray: () => invoke<void>('hide_to_tray'),
  quitApp: () => invoke<void>('quit_app'),
  openConfigDir: () => invoke<void>('open_config_dir'),
  pickPath: (kind: string) => invoke<string | null>('pick_path', { kind }),
};
