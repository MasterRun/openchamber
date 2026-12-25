import { Capacitor, registerPlugin } from '@capacitor/core';
import { androidProxyChannel, androidProxyPlugin } from './mobileProxyAndroid';
import { managedRuntime } from '../lib/managed-mobile';
import { createManagedRuntime, type ManagedPlugin } from '../lib/managed-runtime';
import { useAuthSessionStore } from '../lib/runtime-auth-expiry';
import { switchRuntimeEndpoint } from '../lib/runtime-switch';
import { resumeAutoConnect } from './mobileAutoConnectGate';

import { createProxyTransport, type ProxyLoginPlugin, type ProxyResult } from './mobileProxyTransport';

const channel = Capacitor.getPlatform() === 'android' ? androidProxyChannel() : undefined;
const plugin = channel ? androidProxyPlugin(channel) : registerPlugin<ProxyLoginPlugin & ManagedPlugin>('ProxyLogin');
export const proxyLogin = createProxyTransport(plugin, async ({ id, proxy, expectedServerId }, lease, signal, isCurrent) => {
  const native = Capacitor.isPluginAvailable('ProxyLogin');
  if (!lease || (!channel && !native)) return false;
  const current = managedRuntime();
  if (current?.binding.instanceId === id && current.binding.lease === lease && !current.signal.aborted) return true;
  const managed = createManagedRuntime(plugin, { instanceId: id, lease }, proxy.baseUrl, () => {
    if (managedRuntime() === managed) useAuthSessionStore.getState().markExpired();
  });
  if (!await managed.verify(expectedServerId, signal) || !isCurrent()) {
    managed.close();
    return false;
  }
  resumeAutoConnect();
  switchRuntimeEndpoint({ apiBaseUrl: proxy.baseUrl, runtimeKey: `proxy:${id}`, managed });
  return managedRuntime() === managed;
});

export const proxyResumeOutcome = (result: ProxyResult, warm: boolean, onProxyBlocked?: (reason: ProxyResult['kind'], detail?: ProxyResult['detail']) => void) => {
  if (result.kind === 'connected' || result.kind === 'stale') return 'unchanged';
  if (result.kind === 'unavailable' && warm && managedRuntime()?.signal.aborted === false) return 'unchanged';
  if (result.kind === 'session-locked' || result.kind === 'client-required') return 'needs-login';
  if (result.kind === 'identity-mismatch') return 'identity-mismatch';
  onProxyBlocked?.(result.kind, result.detail);
  return 'proxy-blocked';
};

export const proxyDetail = (detail?: string) => (detail ? ` [${detail}]` : '');

export const proxyText = (locale: string) => {
  const zh = locale?.startsWith('zh');
  return {
    login: zh ? '登录地址（填 IP:端口 或 域名:端口）' : 'Login address (IP:port or host:port)',
    invalid: zh ? '请填写业务地址和登录地址，支持 IP:端口 或 域名:端口；HTTPS 与 /login 会自动补全。' : 'Enter the server and login addresses as IP:port or host:port; HTTPS and /login are added automatically.',
    manual: zh ? '打开 Tinyauth 登录页' : 'Open Tinyauth sign-in',
    logout: zh ? '退出 Tinyauth' : 'Sign out of Tinyauth',
    inactive: zh ? '请先断开当前实例，再修改代理设置。' : 'Disconnect this instance before changing its proxy settings.',
    result: (kind: ProxyResult['kind']) => {
      switch (kind) {
        case 'blocked': return zh ? '登录跳转或响应不符合信任规则，请核对登录地址。' : 'Sign-in navigation or response blocked. Check the login URL.';
        case 'failed': return zh ? '登录页加载失败，请检查网络后重试。' : 'Sign-in page failed to load. Check the connection and retry.';
        case 'paused': return zh ? '已暂停自动登录，请手动连接。' : 'Automatic sign-in paused. Connect manually to resume.';
        case 'unavailable': return zh ? '连接暂时不可用，请检查网络后重试。' : 'Connection temporarily unavailable. Check your network and retry.';
        case 'runtime-unavailable': return zh ? '登录已通过，但无法验证 OpenChamber 业务接口。' : 'Signed in, but the OpenChamber API check failed.';
        case 'write-unknown': return zh ? '提交结果未知。请重新连接以检查会话。' : 'Submission outcome unknown. Reconnect to check the session.';
        case 'identity-mismatch': return zh ? '服务器身份不匹配。' : 'Server identity mismatch.';
        case 'rate-limited': return zh ? '登录次数受限，请稍后再试。' : 'Too many attempts. Try again later.';
        case 'wrong-password': return zh ? 'OpenChamber 密码错误。' : 'Incorrect OpenChamber password.';
        case 'tunnel-locked': return zh ? '隧道已锁定，请检查实例地址。' : 'Tunnel locked. Check the server URL.';
        case 'manual': return zh ? '无法识别响应。请核对地址后从实例菜单手动登录。' : 'Unknown response. Check the URLs and sign in from the instance menu.';
        case 'session-locked':
        case 'client-required': return zh ? '请连接实例以完成 OpenChamber 登录。' : 'Connect to complete OpenChamber sign-in.';
        default: return zh ? '无法使用受管连接。' : 'Managed connection unavailable.';
      }
    },
  };
};
