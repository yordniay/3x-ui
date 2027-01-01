import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Button,
  Card,
  Col,
  ConfigProvider,
  Form,
  Input,
  InputNumber,
  Layout,
  Modal,
  Popconfirm,
  Row,
  Segmented,
  Select,
  Space,
  Spin,
  Statistic,
  Switch,
  Tag,
  Typography,
  message,
} from 'antd';
import {
  ApiOutlined,
  BarChartOutlined,
  CloudOutlined,
  CopyOutlined,
  DeleteOutlined,
  DownloadOutlined,
  EditOutlined,
  FilterOutlined,
  GlobalOutlined,
  InfoCircleOutlined,
  NodeIndexOutlined,
  PlusOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  SaveOutlined,
  SnippetsOutlined,
  StopOutlined,
  ThunderboltOutlined,
  UploadOutlined,
  WifiOutlined,
} from '@ant-design/icons';

import { useTheme } from '@/hooks/useTheme';
import AppSidebar from '@/layouts/AppSidebar';
import { HttpUtil } from '@/utils';
import { setMessageInstance } from '@/utils/messageBus';

interface SshWsUser {
  username: string;
  expiry: string;
  blocked: boolean;
  online: boolean;
  expired: boolean;
  speedMbps?: number;
  maxConnections?: number;
  tls?: boolean;
  upBytes?: number;
  downBytes?: number;
  password?: string;
}

interface SshWsInfo {
  username: string;
  password: string;
  expiry: string;
  host: string;
  port: number;
  speedMbps?: number;
  maxConnections?: number;
  tls?: boolean;
  blocked?: boolean;
  expired?: boolean;
  online?: boolean;
  upBytes?: number;
  downBytes?: number;
}

interface SshWsPortState {
  key: string;
  label: string;
  port: number;
  enabled: boolean;
}

interface SshWsVisualRule {
  id: string;
  name: string;
  destination: string;
  output: 'direct' | 'warp' | 'block';
  enabled: boolean;
}

interface SshWsRouting {
  enabled: boolean;
  network?: string;
  domainStrategy?: string;
  dnsPreset?: string;
  dns4_1?: string;
  dns4_2?: string;
  dns6_1?: string;
  dns6_2?: string;
  fakeDns?: boolean;
  warp?: boolean;
  warpActive?: boolean;
  ads: boolean;
  trackers?: boolean;
  adult: boolean;
  malware?: boolean;
  hcaptcha?: boolean;
  social: boolean;
  streaming: boolean;
  speedtest?: boolean;
  p2p: boolean;
  private: boolean;
  active?: boolean;
  adsDomains?: number;
  trackersDomains?: number;
  adultDomains?: number;
  malwareDomains?: number;
  allowed?: number;
  blocked?: number;
  warpCount?: number;
  directCount?: number;
  lastBlocked?: string[];
  rules?: string;
  visualRules?: SshWsVisualRule[];
}

const DNS_PRESETS: Record<string, { label: string; dns4_1: string; dns4_2: string; dns6_1: string; dns6_2: string }> = {
  cloudflare: { label: 'Cloudflare', dns4_1: '1.1.1.1', dns4_2: '1.0.0.1', dns6_1: '2606:4700:4700::1111', dns6_2: '2606:4700:4700::1001' },
  google: { label: 'Google', dns4_1: '8.8.8.8', dns4_2: '8.8.4.4', dns6_1: '2001:4860:4860::8888', dns6_2: '2001:4860:4860::8844' },
  adguard: { label: 'AdGuard', dns4_1: '94.140.14.14', dns4_2: '94.140.15.15', dns6_1: '2a10:50c0::ad1:ff', dns6_2: '2a10:50c0::ad2:ff' },
  quad9: { label: 'Quad9', dns4_1: '9.9.9.9', dns4_2: '149.112.112.112', dns6_1: '2620:fe::fe', dns6_2: '2620:fe::9' },
  opendns: { label: 'OpenDNS', dns4_1: '208.67.222.222', dns4_2: '208.67.220.220', dns6_1: '2620:119:35::35', dns6_2: '2620:119:53::53' },
};

interface SshWsList {
  users: SshWsUser[];
  host: string;
  port: number;
  portStates?: SshWsPortState[];
  banner?: string;
  bannerEnabled?: boolean;
  trafficUp?: number;
  trafficDown?: number;
  routing?: SshWsRouting;
}


function randomText(length: number, chars: string): string {
  const bytes = new Uint32Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (n) => chars[n % chars.length]).join('');
}

function generateUsername(existing: SshWsUser[]): string {
  const taken = new Set(existing.map((u) => u.username));
  let name = '';
  do {
    name = `user${randomText(6, 'abcdefghjkmnpqrstuvwxyz23456789')}`;
  } while (taken.has(name));
  return name;
}

function generatePassword(): string {
  return randomText(10, 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789');
}

function formatBytes(bytes?: number): string {
  let value = bytes ?? 0;
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i += 1;
  }
  return i === 0 ? `${Math.round(value)} ${units[i]}` : `${value.toFixed(2)} ${units[i]}`;
}

export default function SshWsPage() {
  const { isDark, isUltra, antdThemeConfig } = useTheme();
  const [messageApi, messageContextHolder] = message.useMessage();
  useEffect(() => {
    setMessageInstance(messageApi);
  }, [messageApi]);

  const [users, setUsers] = useState<SshWsUser[]>([]);
  const [portStates, setPortStates] = useState<SshWsPortState[]>([]);
  const [host, setHost] = useState('');
  const [port, setPort] = useState<number>(8080);
  const [editPorts, setEditPorts] = useState<Record<number, number | null>>({});
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState('');
  const [busy, setBusy] = useState(false);
  const [createOpen, setCreateOpen] = useState(false);
  const [editUser, setEditUser] = useState<SshWsUser | null>(null);
  const [info, setInfo] = useState<SshWsInfo | null>(null);
  const [createForm] = Form.useForm();
  const [editForm] = Form.useForm();
  const [banner, setBanner] = useState('');
  const [bannerEnabled, setBannerEnabled] = useState(true);
  const [bannerDirty, setBannerDirty] = useState(false);
  const bannerDirtyRef = useRef(false);
  const bannerRef = useRef('');
  const bannerSaveTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [trafficUp, setTrafficUp] = useState(0);
  const [trafficDown, setTrafficDown] = useState(0);
  const [routing, setRouting] = useState<SshWsRouting | null>(null);
  const [rules, setRules] = useState('');
  const [rulesDirty, setRulesDirty] = useState(false);
  const rulesDirtyRef = useRef(false);
  const [openCard, setOpenCard] = useState<string>('');
  const [dnsFields, setDnsFields] = useState({ dns4_1: '', dns4_2: '', dns6_1: '', dns6_2: '' });
  const dnsDirtyRef = useRef(false);
  const [visualRules, setVisualRules] = useState<SshWsVisualRule[]>([]);
  const visualDirtyRef = useRef(false);
  const importRef = useRef<HTMLInputElement | null>(null);

  const load = useCallback(async (showSpinner = true, notify = false): Promise<boolean> => {
    if (showSpinner) setLoading(true);
    // _t evita que el navegador o Cloudflare sirvan una copia vieja en caché:
    // cada Actualizar trae los datos frescos del servidor.
    const msg = await HttpUtil.get<SshWsList>(
      '/panel/api/sshws/list',
      { _t: Date.now() },
      { silent: true },
    );
    if (msg?.success && msg.obj) {
      setUsers(Array.isArray(msg.obj.users) ? msg.obj.users : []);
      setPortStates(Array.isArray(msg.obj.portStates) ? msg.obj.portStates : []);
      setHost(msg.obj.host || '');
      if (msg.obj.port) setPort(msg.obj.port);
      setTrafficUp(msg.obj.trafficUp ?? 0);
      setTrafficDown(msg.obj.trafficDown ?? 0);
      if (!bannerDirtyRef.current) {
        bannerRef.current = msg.obj.banner ?? '';
        setBanner(bannerRef.current);
      }
      setBannerEnabled(msg.obj.bannerEnabled !== false);
      if (msg.obj.routing) {
        setRouting(msg.obj.routing);
        if (!rulesDirtyRef.current) setRules(msg.obj.routing.rules ?? '');
        if (!dnsDirtyRef.current) {
          setDnsFields({
            dns4_1: msg.obj.routing.dns4_1 ?? '',
            dns4_2: msg.obj.routing.dns4_2 ?? '',
            dns6_1: msg.obj.routing.dns6_1 ?? '',
            dns6_2: msg.obj.routing.dns6_2 ?? '',
          });
        }
        if (!visualDirtyRef.current) {
          setVisualRules(msg.obj.routing.visualRules ?? []);
        }
      }
      setLastUpdated(
        new Date().toLocaleTimeString('es-DO', {
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
        }),
      );
      if (notify) messageApi.success('Datos actualizados');
    } else {
      messageApi.error(msg?.msg || 'No se pudieron cargar los usuarios');
    }
    if (showSpinner) setLoading(false);
    return Boolean(msg?.success && msg.obj);
  }, [messageApi]);

  const onRefresh = async () => {
    if (refreshing) return;
    setRefreshing(true);
    try {
      await load(false, true);
    } finally {
      setRefreshing(false);
    }
  };

  useEffect(() => {
    void load();
    // Contador de trafico en vivo: refresco silencioso cada 10 s.
    const timer = setInterval(() => void load(false), 10000);
    return () => clearInterval(timer);
  }, [load]);

  const act = useCallback(
    async (path: string, data: Record<string, unknown>): Promise<boolean> => {
      setBusy(true);
      const msg = await HttpUtil.post<SshWsInfo>(path, data, { silent: true });
      setBusy(false);
      if (msg?.success) {
        if (msg.msg) messageApi.success(msg.msg);
        if (msg.obj && msg.obj.password) setInfo(msg.obj);
        await load();
        return true;
      }
      messageApi.error(msg?.msg || 'Algo salió mal');
      return false;
    },
    [load, messageApi],
  );

  const onClearAllTraffic = async () => {
    if (users.length === 0) return;
    setBusy(true);
    let ok = true;
    for (const u of users) {
      const msg = await HttpUtil.post<SshWsInfo>('/panel/api/sshws/traffic-reset', { username: u.username }, { silent: true });
      if (!msg?.success) ok = false;
    }
    setBusy(false);
    await load(false);
    if (ok) messageApi.success('Tráfico general limpiado');
    else messageApi.error('No se pudo limpiar todo el tráfico');
  };

  const openCreate = () => {
    createForm.setFieldsValue({
      username: generateUsername(users),
      password: generatePassword(),
      days: 30,
      speedMbps: 0,
      maxConnections: 0,
      tipo: 'sin-tls',
    });
    setCreateOpen(true);
  };

  const onCreate = async () => {
    const values = await createForm.validateFields();
    const ok = await act('/panel/api/sshws/create', {
      username: (values.username || '').trim() || generateUsername(users),
      days: values.days ?? 30,
      password: (values.password || '').trim() || generatePassword(),
      speedMbps: values.speedMbps ?? 0,
      maxConnections: values.maxConnections ?? 0,
      tls: values.tipo === 'tls',
    });
    if (ok) {
      setCreateOpen(false);
      createForm.resetFields();
    }
  };

  const openEdit = (u: SshWsUser) => {
    let days = 0;
    if (u.expiry) {
      const diff = new Date(`${u.expiry}T00:00:00Z`).getTime() - Date.now();
      days = Math.max(0, Math.ceil(diff / 86400000));
    }
    editForm.setFieldsValue({
      username: u.username,
      password: '',
      editDays: days,
      speedMbps: u.speedMbps ?? 0,
      maxConnections: u.maxConnections ?? 0,
      tipo: u.tls ? 'tls' : 'sin-tls',
      blocked: u.blocked,
    });
    setEditUser(u);
  };

  const onEdit = async () => {
    if (!editUser) return;
    const values = await editForm.validateFields();
    const ok = await act('/panel/api/sshws/edit', {
      username: editUser.username,
      newUsername: values.username,
      password: values.password || '',
      editDays: values.editDays ?? 0,
      speedMbps: values.speedMbps ?? 0,
      maxConnections: values.maxConnections ?? 0,
      tls: values.tipo === 'tls',
      blocked: !!values.blocked,
    });
    if (ok) setEditUser(null);
  };

  const onChangePort = async (oldPort: number) => {
    const target = editPorts[oldPort];
    if (!target || target === oldPort) return;
    if (await act('/panel/api/sshws/port', { oldPort, port: target })) {
      setEditPorts((prev) => {
        const next = { ...prev };
        delete next[oldPort];
        return next;
      });
    }
  };

  const onToggle = async (target: number, enabled: boolean) => {
    await act('/panel/api/sshws/toggle', { port: target, enabled });
  };

  const postRouting = async (next: SshWsRouting) => {
    setRouting(next);
    await act('/panel/api/sshws/routing', {
      enabled: next.enabled,
      network: next.network ?? 'dual',
      domainStrategy: next.domainStrategy ?? 'IPIfNonMatch',
      dnsPreset: next.dnsPreset ?? 'cloudflare',
      dns4_1: dnsFields.dns4_1 || next.dns4_1 || '',
      dns4_2: dnsFields.dns4_2 || next.dns4_2 || '',
      dns6_1: dnsFields.dns6_1 || next.dns6_1 || '',
      dns6_2: dnsFields.dns6_2 || next.dns6_2 || '',
      fakeDns: !!next.fakeDns,
      warp: !!next.warp,
      ads: next.ads,
      trackers: !!next.trackers,
      adult: next.adult,
      malware: !!next.malware,
      hcaptcha: !!next.hcaptcha,
      social: next.social,
      streaming: next.streaming,
      speedtest: !!next.speedtest,
      p2p: next.p2p,
      private: next.private,
    });
  };

  const onRouting = async (patch: Partial<SshWsRouting>) => {
    if (!routing) return;
    await postRouting({ ...routing, ...patch });
  };

  const onDnsPreset = async (key: string) => {
    if (!routing) return;
    const preset = DNS_PRESETS[key];
    if (!preset) return;
    const fields = {
      dns4_1: preset.dns4_1,
      dns4_2: preset.dns4_2,
      dns6_1: preset.dns6_1,
      dns6_2: preset.dns6_2,
    };
    setDnsFields(fields);
    dnsDirtyRef.current = false;
    const next = { ...routing, dnsPreset: key, ...fields };
    setRouting(next);
    await act('/panel/api/sshws/routing', {
      dnsPreset: key,
      ...fields,
    });
  };

  const onSaveDns = async () => {
    if (!routing) return;
    if (
      await act('/panel/api/sshws/routing', {
        dnsPreset: routing.dnsPreset ?? 'custom',
        ...dnsFields,
      })
    ) {
      dnsDirtyRef.current = false;
    }
  };

  const onSaveRules = async () => {
    if (await act('/panel/api/sshws/routing-rules', { rules })) {
      rulesDirtyRef.current = false;
      setRulesDirty(false);
    }
  };

  const onSaveVisualRules = async () => {
    if (
      await act('/panel/api/sshws/routing-rules-json', {
        rulesJson: JSON.stringify(visualRules),
      })
    ) {
      visualDirtyRef.current = false;
    }
  };

  const editVisualRule = (idx: number, patch: Partial<SshWsVisualRule>) => {
    visualDirtyRef.current = true;
    setVisualRules((prev) => prev.map((r, i) => (i === idx ? { ...r, ...patch } : r)));
  };

  const exportRules = () => {
    const blob = new Blob([JSON.stringify(visualRules, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'net-servic-reglas-ssh.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  const importRules = async (file: File) => {
    try {
      const parsed = JSON.parse(await file.text()) as SshWsVisualRule[];
      if (!Array.isArray(parsed)) throw new Error('formato');
      visualDirtyRef.current = true;
      setVisualRules(
        parsed.map((r, i) => ({
          id: String(r.id || `regla-${Date.now()}-${i}`),
          name: String(r.name || ''),
          destination: String(r.destination || ''),
          output: (['direct', 'warp', 'block'].includes(r.output)
            ? r.output
            : 'block') as SshWsVisualRule['output'],
          enabled: r.enabled !== false,
        })),
      );
      messageApi.success('Reglas importadas, pulsa Guardar reglas');
    } catch {
      messageApi.error('Archivo de reglas inválido');
    }
  };

  // Sin botón Guardar: el banner se guarda solo al pegar o al escribir
  // (con una pequeña espera al escribir, sin recargar la página).
  const saveBannerValue = async (value: string, notify = false) => {
    const msg = await HttpUtil.post<SshWsInfo>(
      '/panel/api/sshws/banner',
      { banner: value },
      { silent: true },
    );
    if (msg?.success) {
      if (bannerRef.current === value) {
        bannerDirtyRef.current = false;
        setBannerDirty(false);
      }
      if (notify) messageApi.success('Banner pegado y guardado');
      return true;
    }
    messageApi.error(msg?.msg || 'No se pudo guardar el banner');
    return false;
  };

  const scheduleBannerSave = (value: string) => {
    if (bannerSaveTimerRef.current) clearTimeout(bannerSaveTimerRef.current);
    bannerSaveTimerRef.current = setTimeout(() => {
      void saveBannerValue(value);
    }, 900);
  };

  const onPasteBanner = async () => {
    try {
      const text = (await navigator.clipboard.readText()).slice(0, 4000);
      if (!text) {
        messageApi.error('El portapapeles está vacío');
        return;
      }
      if (bannerSaveTimerRef.current) clearTimeout(bannerSaveTimerRef.current);
      bannerRef.current = text;
      setBanner(text);
      bannerDirtyRef.current = true;
      setBannerDirty(true);
      await saveBannerValue(text, true);
    } catch {
      messageApi.error('No se pudo pegar: mantén presionado el cuadro y toca Pegar');
    }
  };

  const onClearBanner = async () => {
    if (bannerSaveTimerRef.current) clearTimeout(bannerSaveTimerRef.current);
    bannerRef.current = '';
    setBanner('');
    if (await act('/panel/api/sshws/banner', { banner: '' })) {
      bannerDirtyRef.current = false;
      setBannerDirty(false);
    } else {
      bannerDirtyRef.current = true;
      setBannerDirty(true);
    }
  };

  // Interruptor del banner: apagado no sale nada al conectar (ni el
  // automatico); el texto guardado se conserva para cuando se encienda.
  const onToggleBanner = async (enabled: boolean) => {
    setBannerEnabled(enabled);
    if (!(await act('/panel/api/sshws/banner-enabled', { enabled }))) {
      setBannerEnabled(!enabled);
    }
  };

  const daysLeft = (expiry?: string): number | null => {
    if (!expiry) return null;
    const diff = new Date(`${expiry}T00:00:00Z`).getTime() - Date.now();
    return Math.max(0, Math.ceil(diff / 86400000));
  };

  const openInfo = (u: SshWsUser) => {
    setInfo({
      username: u.username,
      password: u.password ?? '',
      expiry: u.expiry,
      host,
      port,
      speedMbps: u.speedMbps,
      maxConnections: u.maxConnections,
      tls: u.tls,
      blocked: u.blocked,
      expired: u.expired,
      online: u.online,
      upBytes: u.upBytes,
      downBytes: u.downBytes,
    });
  };

  const copyInfo = async () => {
    if (!info) return;
    const days = daysLeft(info.expiry);
    const text = [
      `Host: ${info.host}`,
      `Usuario: ${info.username}`,
      `Clave: ${info.password || '(no guardada: cámbiala una vez en Editar para verla aquí)'}`,
      `Vence: ${info.expiry || 'sin vencimiento'}${days !== null ? ` (${days} días restantes)` : ''}`,
      `Puerto: ${info.port || port}`,
      `TLS: ${info.tls ? 'Sí' : 'No'}`,
      ...(info.speedMbps ? [`Velocidad: ${info.speedMbps} Mbps`] : ['Velocidad: sin límite']),
      ...(info.maxConnections
        ? [`Conexiones: máximo ${info.maxConnections} simultánea(s)`]
        : ['Conexiones: sin límite']),
      ...(info.blocked !== undefined
        ? [`Estado: ${info.blocked ? 'Bloqueado' : info.expired ? 'Vencido' : 'Activo'}${info.online ? ' · En línea' : ''}`]
        : []),
      ...(info.upBytes !== undefined || info.downBytes !== undefined
        ? [
            `Tráfico: ↑ ${formatBytes(info.upBytes)} · ↓ ${formatBytes(info.downBytes)} · Total: ${formatBytes((info.upBytes ?? 0) + (info.downBytes ?? 0))}`,
          ]
        : []),
      `Check User: http://${info.host}:${info.port || port}/checkUser?user=${info.username}`,
    ].join('\n');
    try {
      await navigator.clipboard.writeText(text);
      messageApi.success('Datos copiados');
    } catch {
      messageApi.error('No se pudo copiar');
    }
  };

  const onlineCount = users.filter((u) => u.online).length;
  const pageClass = ['sshws-page', isDark ? 'is-dark' : '', isUltra ? 'is-ultra' : '']
    .filter(Boolean)
    .join(' ');

  return (
    <ConfigProvider theme={antdThemeConfig}>
      {messageContextHolder}
      <Layout className={pageClass}>
        <AppSidebar />
        <Layout className="content-shell">
          <Layout.Content id="content-layout" className="content-area">
            <Spin spinning={loading} delay={200} size="large">
              <Row gutter={[16, 12]}>
                <Col span={24}>
                  <Card size="small" hoverable className="summary-card">
                    <Row gutter={[16, 12]}>
                      <Col xs={12} sm={8}>
                        <Statistic
                          title="Usuarios SSH WebSocket"
                          value={String(users.length)}
                          prefix={<ThunderboltOutlined aria-hidden />}
                        />
                      </Col>
                      <Col xs={12} sm={8}>
                        <Statistic title="En línea" value={String(onlineCount)} />
                      </Col>
                      <Col xs={24} sm={8}>
                        <Space wrap>
                          <Button
                            type="primary"
                            icon={<PlusOutlined aria-hidden />}
                            onClick={openCreate}
                          >
                            Crear usuario
                          </Button>
                          <Button
                            icon={<ReloadOutlined aria-hidden />}
                            loading={refreshing}
                            disabled={refreshing}
                            onClick={() => void onRefresh()}
                          >
                            {refreshing ? 'Actualizando…' : 'Actualizar'}
                          </Button>
                          {lastUpdated ? (
                            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                              Actualizado {lastUpdated}
                            </Typography.Text>
                          ) : null}
                        </Space>
                      </Col>
                    </Row>
                    {host ? (
                      <Typography.Paragraph style={{ marginTop: 12, marginBottom: 0 }}>
                        Host: <strong>{host}</strong>
                      </Typography.Paragraph>
                    ) : null}
                    <Space direction="vertical" size={8} style={{ marginTop: 12, width: '100%' }}>
                      {portStates.map((st) => (
                        <Space key={st.key} wrap>
                          <Switch
                            checked={st.enabled}
                            loading={busy}
                            onChange={(v) => void onToggle(st.port, v)}
                          />
                          <InputNumber
                            min={1}
                            max={65535}
                            value={editPorts[st.port] ?? st.port}
                            onChange={(v) =>
                              setEditPorts((prev) => ({
                                ...prev,
                                [st.port]: typeof v === 'number' ? v : null,
                              }))
                            }
                            style={{ width: 120 }}
                          />
                          <Button
                            loading={busy}
                            disabled={!editPorts[st.port] || editPorts[st.port] === st.port}
                            onClick={() => void onChangePort(st.port)}
                          >
                            Cambiar
                          </Button>
                        </Space>
                      ))}
                    </Space>
                    <Space direction="vertical" size={8} style={{ marginTop: 16, width: '100%' }}>
                      <Space wrap>
                        <Typography.Text strong>
                          Banner SSH (lo ve el cliente al conectar)
                        </Typography.Text>
                        <Switch
                          checked={bannerEnabled}
                          loading={busy}
                          checkedChildren="Encendido"
                          unCheckedChildren="Apagado"
                          onChange={(v) => void onToggleBanner(v)}
                        />
                      </Space>
                      {!bannerEnabled ? (
                        <Typography.Text type="secondary">
                          Banner apagado: al conectar no sale nada, ni el automático. El texto guardado se conserva.
                        </Typography.Text>
                      ) : null}
                      <Input.TextArea
                        value={banner}
                        onChange={(e) => {
                          bannerRef.current = e.target.value;
                          setBanner(e.target.value);
                          bannerDirtyRef.current = true;
                          setBannerDirty(true);
                          scheduleBannerSave(e.target.value);
                        }}
                        rows={6}
                        disabled={!bannerEnabled}
                        maxLength={4000}
                        showCount
                        placeholder="Ej.: Bienvenido a NET-SERVIC"
                      />
                      <Space wrap>
                        <Button
                          type="primary"
                          icon={<SnippetsOutlined aria-hidden />}
                          loading={busy}
                          disabled={!bannerEnabled}
                          onClick={() => void onPasteBanner()}
                        >
                          Pegar
                        </Button>
                        <Popconfirm
                          title="¿Limpiar el banner?"
                          description="Se borrará el texto y saldrá el banner automático con los datos de cada cliente (rojo si está a vencer)."
                          okText="Limpiar"
                          cancelText="Cancelar"
                          onConfirm={() => void onClearBanner()}
                        >
                          <Button
                            danger
                            icon={<DeleteOutlined aria-hidden />}
                            loading={busy}
                            disabled={!bannerEnabled || (!banner && !bannerDirty)}
                          >
                            Limpiar
                          </Button>
                        </Popconfirm>
                        <Typography.Text type="secondary">
                          Se guarda solo al pegar o escribir · Vacío = banner automático con los datos del Check User
                          (rojo si el cliente está a vencer) · Variables: USER, EXP,
                          DAYS, TRF, LIMIT (se reemplazan por los datos de cada cliente)
                        </Typography.Text>
                      </Space>
                      {host ? (
                        <Space wrap>
                          <Typography.Text type="secondary">
                            Check User:{' '}
                            <strong>
                              http://{host}:{port}/checkUser?user=USUARIO
                            </strong>
                          </Typography.Text>
                          <Button
                            size="small"
                            icon={<CopyOutlined aria-hidden />}
                            onClick={() => {
                              void navigator.clipboard
                                .writeText(`http://${host}:${port}/checkUser`)
                                .then(() => messageApi.success('Check User copiado'))
                                .catch(() => messageApi.error('No se pudo copiar'));
                            }}
                          >
                            Copiar
                          </Button>
                        </Space>
                      ) : null}
                    </Space>
                    {routing ? (
                      <div style={{ marginTop: 20 }}>
                        <div
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            gap: 12,
                            flexWrap: 'wrap',
                          }}
                        >
                          <Typography.Title level={3} style={{ margin: 0 }}>
                            Enrutamiento
                          </Typography.Title>
                          <Space wrap>
                            {routing.active ? (
                              <Tag color="green">Servicio activo</Tag>
                            ) : (
                              <Tag color="orange">Servicio inactivo</Tag>
                            )}
                            <Switch
                              checked={routing.enabled}
                              loading={busy}
                              onChange={(v) => void onRouting({ enabled: v })}
                            />
                          </Space>
                        </div>
                        <Typography.Text type="secondary">
                          Permitidas: {routing.allowed ?? 0} · Bloqueadas:{' '}
                          {routing.blocked ?? 0} · Por WARP: {routing.warpCount ?? 0} ·
                          Directas: {routing.directCount ?? 0}
                        </Typography.Text>

                        <div className="ssh-routing-grid">
                        {(
                          [
                            {
                              key: 'red',
                              icon: <NodeIndexOutlined aria-hidden />,
                              color: '#2f6fed',
                              title: 'Tipo de Red',
                              desc: 'IPv4 o IPv6 estrictos; Dual consulta IPv4 primero y IPv6 como respaldo',
                            },
                            {
                              key: 'dns',
                              icon: <GlobalOutlined aria-hidden />,
                              color: '#0f9d76',
                              title: 'DNS para VPN y servidor',
                              desc: 'Consultas DNS para el VPN y resolver local del servidor',
                            },
                            {
                              key: 'warp',
                              icon: <CloudOutlined aria-hidden />,
                              color: '#d97a16',
                              title: 'WARP global',
                              desc: routing.warp && routing.warpActive ? '● ACTIVO' : '○ INACTIVO',
                            },
                            {
                              key: 'filtros',
                              icon: <FilterOutlined aria-hidden />,
                              color: '#8b5cf6',
                              title: 'Filtros de Contenido',
                              desc: 'Anuncios, malware, velocidad',
                            },
                            {
                              key: 'reglas',
                              icon: <ApiOutlined aria-hidden />,
                              color: '#1d7fb8',
                              title: 'Reglas Personalizadas',
                              desc: 'Reglas visuales por destino y salida',
                            },
                          ] as const
                        ).map((card) => (
                          <div
                            key={card.key}
                            className={`ssh-routing-card${openCard === card.key ? ' is-open' : ''}`}
                            style={{
                              marginTop: 14,
                              border: '1px solid rgba(128,140,160,0.35)',
                              borderRadius: 18,
                              padding: '16px 18px',
                              background: isDark ? 'rgba(20,24,34,0.85)' : 'rgba(245,247,252,0.9)',
                            }}
                          >
                            <button
                              type="button"
                              className="ssh-routing-card-btn"
                              onClick={() =>
                                setOpenCard(openCard === card.key ? '' : card.key)
                              }
                              style={{
                                display: 'flex',
                                alignItems: 'center',
                                gap: 14,
                                width: '100%',
                                background: 'none',
                                border: 'none',
                                cursor: 'pointer',
                                textAlign: 'left',
                                color: 'inherit',
                                padding: 0,
                              }}
                            >
                              <span
                                className="ssh-routing-card-icon"
                                style={{
                                  width: 48,
                                  height: 48,
                                  borderRadius: 14,
                                  display: 'grid',
                                  placeItems: 'center',
                                  fontSize: 22,
                                  color: card.color,
                                  background: `${card.color}26`,
                                  flexShrink: 0,
                                }}
                              >
                                {card.icon}
                              </span>
                              <span style={{ flex: 1, minWidth: 0 }}>
                                <span
                                  className="ssh-routing-card-title"
                                  style={{ display: 'block', fontSize: 18, fontWeight: 700 }}
                                >
                                  {card.title}
                                </span>
                                <span
                                  className="ssh-routing-card-desc"
                                  style={{
                                    display: 'block',
                                    opacity: 0.72,
                                    color:
                                      card.key === 'warp' && routing.warp && routing.warpActive
                                        ? '#f59e0b'
                                        : undefined,
                                  }}
                                >
                                  {card.desc}
                                </span>
                              </span>
                              <span className="ssh-routing-card-chevron" style={{ fontSize: 18, opacity: 0.8 }}>
                                {openCard === card.key ? '⌃' : '⌄'}
                              </span>
                            </button>

                            {openCard === card.key && card.key === 'red' ? (
                              <div style={{ marginTop: 16 }}>
                                <Row gutter={[12, 12]}>
                                  {(
                                    [
                                      ['ipv4', 'Solo IPv4', <WifiOutlined key="i" aria-hidden />],
                                      ['ipv6', 'Solo IPv6', <ApiOutlined key="i" aria-hidden />],
                                      ['dual', 'IPv4 + IPv6', <GlobalOutlined key="i" aria-hidden />],
                                    ] as const
                                  ).map(([value, label, icon]) => (
                                    <Col xs={8} key={value}>
                                      <button
                                        type="button"
                                        disabled={busy || !routing.enabled}
                                        onClick={() => void onRouting({ network: value })}
                                        style={{
                                          width: '100%',
                                          padding: '18px 6px',
                                          borderRadius: 16,
                                          cursor: 'pointer',
                                          color: 'inherit',
                                          background:
                                            (routing.network ?? 'dual') === value
                                              ? 'rgba(47,111,237,0.18)'
                                              : 'rgba(128,140,160,0.10)',
                                          border:
                                            (routing.network ?? 'dual') === value
                                              ? '2px solid #2f6fed'
                                              : '1px solid rgba(128,140,160,0.35)',
                                        }}
                                      >
                                        <span style={{ display: 'block', fontSize: 24 }}>
                                          {icon}
                                        </span>
                                        <strong>{label}</strong>
                                      </button>
                                    </Col>
                                  ))}
                                </Row>
                                <Typography.Text
                                  strong
                                  style={{ display: 'block', margin: '16px 0 8px' }}
                                >
                                  ESTRATEGIA DE DOMINIO
                                </Typography.Text>
                                <Select
                                  style={{ width: '100%' }}
                                  size="large"
                                  disabled={busy || !routing.enabled}
                                  value={routing.domainStrategy ?? 'IPIfNonMatch'}
                                  onChange={(v) => void onRouting({ domainStrategy: v })}
                                  options={[
                                    {
                                      value: 'IPIfNonMatch',
                                      label: 'IPIfNonMatch (recomendado)',
                                    },
                                    { value: 'IPOnDemand', label: 'IPOnDemand' },
                                    { value: 'AsIs', label: 'AsIs' },
                                  ]}
                                />
                              </div>
                            ) : null}

                            {openCard === card.key && card.key === 'dns' ? (
                              <div style={{ marginTop: 16 }}>
                                <Row gutter={[12, 12]}>
                                  {Object.entries(DNS_PRESETS).map(([key, preset]) => (
                                    <Col xs={12} sm={8} key={key}>
                                      <button
                                        type="button"
                                        disabled={busy || !routing.enabled}
                                        onClick={() => void onDnsPreset(key)}
                                        style={{
                                          width: '100%',
                                          padding: '14px 12px',
                                          borderRadius: 16,
                                          cursor: 'pointer',
                                          color: 'inherit',
                                          textAlign: 'left',
                                          background:
                                            routing.dnsPreset === key
                                              ? 'rgba(15,157,118,0.16)'
                                              : 'rgba(128,140,160,0.10)',
                                          border:
                                            routing.dnsPreset === key
                                              ? '2px solid #0f9d76'
                                              : '1px solid rgba(128,140,160,0.35)',
                                        }}
                                      >
                                        <CloudOutlined aria-hidden />{' '}
                                        <strong>{preset.label}</strong>
                                        <span style={{ display: 'block', opacity: 0.72 }}>
                                          {preset.dns4_1}
                                        </span>
                                      </button>
                                    </Col>
                                  ))}
                                </Row>
                                {(
                                  [
                                    ['dns4_1', 'IPV4 PRIMARIO'],
                                    ['dns4_2', 'IPV4 SECUNDARIO'],
                                    ['dns6_1', 'IPV6 PRIMARIO'],
                                    ['dns6_2', 'IPV6 SECUNDARIO'],
                                  ] as const
                                ).map(([field, label]) => (
                                  <div key={field} style={{ marginTop: 14 }}>
                                    <Typography.Text strong>
                                      <GlobalOutlined aria-hidden /> {label}
                                    </Typography.Text>
                                    <Input
                                      size="large"
                                      style={{ marginTop: 6, borderRadius: 14 }}
                                      value={dnsFields[field]}
                                      disabled={!routing.enabled}
                                      onChange={(e) => {
                                        dnsDirtyRef.current = true;
                                        setDnsFields((prev) => ({
                                          ...prev,
                                          [field]: e.target.value,
                                        }));
                                        setRouting((prev) =>
                                          prev ? { ...prev, dnsPreset: 'custom' } : prev,
                                        );
                                      }}
                                    />
                                  </div>
                                ))}
                                <div
                                  style={{
                                    marginTop: 16,
                                    padding: '14px 16px',
                                    borderRadius: 16,
                                    background: 'rgba(128,140,160,0.10)',
                                    display: 'flex',
                                    justifyContent: 'space-between',
                                    alignItems: 'center',
                                    gap: 12,
                                  }}
                                >
                                  <span>
                                    <strong>⚡ Fake DNS Boost</strong>
                                    <span style={{ display: 'block', opacity: 0.72 }}>
                                      DoH y caché extendida
                                    </span>
                                  </span>
                                  <Switch
                                    checked={!!routing.fakeDns}
                                    loading={busy}
                                    disabled={!routing.enabled}
                                    onChange={(v) => void onRouting({ fakeDns: v })}
                                  />
                                </div>
                                <Button
                                  type="primary"
                                  size="large"
                                  block
                                  style={{ marginTop: 14, borderRadius: 14 }}
                                  icon={<SaveOutlined aria-hidden />}
                                  loading={busy}
                                  disabled={!routing.enabled}
                                  onClick={() => void onSaveDns()}
                                >
                                  Guardar DNS
                                </Button>
                              </div>
                            ) : null}

                            {openCard === card.key && card.key === 'warp' ? (
                              <div style={{ marginTop: 16 }}>
                                <div
                                  style={{
                                    padding: '16px',
                                    borderRadius: 16,
                                    background: 'rgba(128,140,160,0.10)',
                                    display: 'flex',
                                    justifyContent: 'space-between',
                                    alignItems: 'center',
                                    gap: 12,
                                  }}
                                >
                                  <span>
                                    <strong style={{ fontSize: 17 }}>
                                      Enrutar todo por WARP
                                    </strong>
                                    <span style={{ display: 'block', opacity: 0.72 }}>
                                      Todo el tráfico de Internet por Cloudflare; redes
                                      privadas siguen directas
                                    </span>
                                  </span>
                                  <Switch
                                    checked={!!routing.warp}
                                    loading={busy}
                                    disabled={!routing.enabled}
                                    onChange={(v) => void onRouting({ warp: v })}
                                  />
                                </div>
                                <Button
                                  size="large"
                                  block
                                  style={{ marginTop: 14, borderRadius: 14 }}
                                  icon={<ReloadOutlined aria-hidden />}
                                  loading={busy}
                                  disabled={!routing.enabled}
                                  onClick={() =>
                                    void act('/panel/api/sshws/warp-refresh', {})
                                  }
                                >
                                  Actualizar ruta WARP
                                </Button>
                              </div>
                            ) : null}

                            {openCard === card.key && card.key === 'filtros' ? (
                              <div style={{ marginTop: 8 }}>
                                {(
                                  [
                                    [
                                      'ads',
                                      'Bloqueo de anuncios',
                                      `Anuncios, rastreo y telemetría (${(routing.adsDomains ?? 0).toLocaleString()} dominios)`,
                                      <StopOutlined key="i" aria-hidden />,
                                      '#e5484d',
                                    ],
                                    [
                                      'trackers',
                                      'Bloquear rastreadores',
                                      `Rastreadores públicos (${(routing.trackersDomains ?? 0).toLocaleString()} dominios)`,
                                      <GlobalOutlined key="i" aria-hidden />,
                                      '#d9a406',
                                    ],
                                    [
                                      'adult',
                                      'Bloquear adulto',
                                      `Contenido adulto (${(routing.adultDomains ?? 0).toLocaleString()} dominios)`,
                                      <StopOutlined key="i" aria-hidden />,
                                      '#d94f8e',
                                    ],
                                    [
                                      'malware',
                                      'Bloquear malware',
                                      `Dominios maliciosos URLhaus (${(routing.malwareDomains ?? 0).toLocaleString()} dominios)`,
                                      <SafetyCertificateOutlined key="i" aria-hidden />,
                                      '#e5484d',
                                    ],
                                    [
                                      'hcaptcha',
                                      'Bypass hCaptcha',
                                      'Enruta hcaptcha.com directo, también con WARP activo',
                                      <SafetyCertificateOutlined key="i" aria-hidden />,
                                      '#0f9d76',
                                    ],
                                    [
                                      'p2p',
                                      'Bloquear BitTorrent',
                                      'P2P',
                                      <DownloadOutlined key="i" aria-hidden />,
                                      '#2f6fed',
                                    ],
                                    [
                                      'social',
                                      'Bloquear redes sociales',
                                      'Facebook, Instagram, TikTok, X, WhatsApp, Telegram…',
                                      <GlobalOutlined key="i" aria-hidden />,
                                      '#8b5cf6',
                                    ],
                                    [
                                      'streaming',
                                      'Bloquear streaming',
                                      'Netflix, YouTube, Twitch, Spotify…',
                                      <ThunderboltOutlined key="i" aria-hidden />,
                                      '#d97a16',
                                    ],
                                    [
                                      'speedtest',
                                      'Bloquear pruebas de velocidad',
                                      'Speedtest, Fast.com, nPerf y apps/APK',
                                      <BarChartOutlined key="i" aria-hidden />,
                                      '#e5484d',
                                    ],
                                    [
                                      'private',
                                      'Permitir red local (router)',
                                      'Las redes privadas siguen directas',
                                      <WifiOutlined key="i" aria-hidden />,
                                      '#0f9d76',
                                    ],
                                  ] as const
                                ).map(([key, label, desc, icon, color]) => (
                                  <div
                                    key={key}
                                    style={{
                                      display: 'flex',
                                      alignItems: 'center',
                                      gap: 14,
                                      padding: '14px 2px',
                                      borderBottom: '1px solid rgba(128,140,160,0.18)',
                                    }}
                                  >
                                    <span
                                      style={{
                                        width: 44,
                                        height: 44,
                                        borderRadius: 13,
                                        display: 'grid',
                                        placeItems: 'center',
                                        fontSize: 20,
                                        color,
                                        background: `${color}26`,
                                        flexShrink: 0,
                                      }}
                                    >
                                      {icon}
                                    </span>
                                    <span style={{ flex: 1, minWidth: 0 }}>
                                      <strong style={{ display: 'block', fontSize: 16 }}>
                                        {label}
                                      </strong>
                                      <span style={{ opacity: 0.72 }}>{desc}</span>
                                    </span>
                                    <Switch
                                      checked={!!routing[key]}
                                      loading={busy}
                                      disabled={!routing.enabled}
                                      onChange={(v) =>
                                        void onRouting({ [key]: v } as Partial<SshWsRouting>)
                                      }
                                    />
                                  </div>
                                ))}
                              </div>
                            ) : null}

                            {openCard === card.key && card.key === 'reglas' ? (
                              <div style={{ marginTop: 16 }}>
                                <Space wrap>
                                  <Button
                                    size="large"
                                    style={{ borderRadius: 14 }}
                                    icon={<DownloadOutlined aria-hidden />}
                                    onClick={exportRules}
                                  >
                                    Exportar
                                  </Button>
                                  <Button
                                    size="large"
                                    style={{ borderRadius: 14 }}
                                    icon={<UploadOutlined aria-hidden />}
                                    onClick={() => importRef.current?.click()}
                                  >
                                    Importar
                                  </Button>
                                  <input
                                    ref={importRef}
                                    type="file"
                                    accept="application/json"
                                    style={{ display: 'none' }}
                                    onChange={(e) => {
                                      const file = e.target.files?.[0];
                                      if (file) void importRules(file);
                                      e.target.value = '';
                                    }}
                                  />
                                </Space>
                                <div style={{ textAlign: 'right', marginTop: 12 }}>
                                  <Button
                                    type="primary"
                                    size="large"
                                    style={{ borderRadius: 14 }}
                                    icon={<PlusOutlined aria-hidden />}
                                    disabled={!routing.enabled}
                                    onClick={() => {
                                      visualDirtyRef.current = true;
                                      setVisualRules((prev) => [
                                        ...prev,
                                        {
                                          id: `regla-${Date.now()}`,
                                          name: '',
                                          destination: '',
                                          output: 'block',
                                          enabled: true,
                                        },
                                      ]);
                                    }}
                                  >
                                    Nueva regla
                                  </Button>
                                </div>
                                {visualRules.length === 0 ? (
                                  <div style={{ textAlign: 'center', padding: '28px 8px' }}>
                                    <ApiOutlined
                                      aria-hidden
                                      style={{ fontSize: 44, opacity: 0.55 }}
                                    />
                                    <Typography.Title level={5} style={{ marginTop: 10 }}>
                                      Sin reglas todavía
                                    </Typography.Title>
                                    <Typography.Text type="secondary">
                                      Crea una regla con varios criterios y salidas.
                                    </Typography.Text>
                                  </div>
                                ) : (
                                  visualRules.map((rule, idx) => (
                                    <div
                                      key={rule.id}
                                      style={{
                                        marginTop: 12,
                                        padding: 14,
                                        borderRadius: 16,
                                        background: 'rgba(128,140,160,0.10)',
                                      }}
                                    >
                                      <Row gutter={[10, 10]}>
                                        <Col xs={24} sm={8}>
                                          <Input
                                            placeholder="Nombre (ej. Netflix directo)"
                                            value={rule.name}
                                            onChange={(e) =>
                                              editVisualRule(idx, { name: e.target.value })
                                            }
                                          />
                                        </Col>
                                        <Col xs={24} sm={8}>
                                          <Input
                                            placeholder="Destino: dominio, IP/CIDR o port:443"
                                            value={rule.destination}
                                            onChange={(e) =>
                                              editVisualRule(idx, {
                                                destination: e.target.value,
                                              })
                                            }
                                          />
                                        </Col>
                                        <Col xs={14} sm={5}>
                                          <Select
                                            style={{ width: '100%' }}
                                            value={rule.output}
                                            onChange={(v) =>
                                              editVisualRule(idx, {
                                                output: v as SshWsVisualRule['output'],
                                              })
                                            }
                                            options={[
                                              { value: 'direct', label: 'Directo' },
                                              { value: 'warp', label: 'WARP' },
                                              { value: 'block', label: 'Bloquear' },
                                            ]}
                                          />
                                        </Col>
                                        <Col xs={10} sm={3}>
                                          <Space>
                                            <Switch
                                              checked={rule.enabled}
                                              onChange={(v) =>
                                                editVisualRule(idx, { enabled: v })
                                              }
                                            />
                                            <Button
                                              danger
                                              icon={<DeleteOutlined aria-hidden />}
                                              onClick={() => {
                                                visualDirtyRef.current = true;
                                                setVisualRules((prev) =>
                                                  prev.filter((_, i) => i !== idx),
                                                );
                                              }}
                                            />
                                          </Space>
                                        </Col>
                                      </Row>
                                    </div>
                                  ))
                                )}
                                <Button
                                  type="primary"
                                  size="large"
                                  block
                                  style={{ marginTop: 14, borderRadius: 14 }}
                                  icon={<SaveOutlined aria-hidden />}
                                  loading={busy}
                                  disabled={!routing.enabled}
                                  onClick={() => void onSaveVisualRules()}
                                >
                                  Guardar reglas
                                </Button>
                                <Typography.Text
                                  strong
                                  style={{ display: 'block', margin: '18px 0 8px' }}
                                >
                                  Reglas por texto
                                </Typography.Text>
                                <Input.TextArea
                                  value={rules}
                                  onChange={(e) => {
                                    setRules(e.target.value);
                                    rulesDirtyRef.current = true;
                                    setRulesDirty(true);
                                  }}
                                  rows={4}
                                  maxLength={20000}
                                  showCount
                                  placeholder={'ejemplo.com\n!permitido.com'}
                                />
                                <Space wrap style={{ marginTop: 10 }}>
                                  <Button
                                    icon={<SaveOutlined aria-hidden />}
                                    loading={busy}
                                    disabled={!rulesDirty}
                                    onClick={() => void onSaveRules()}
                                  >
                                    Guardar texto
                                  </Button>
                                  <Typography.Text type="secondary">
                                    Una por línea: dominio o IP/CIDR para bloquear,
                                    !dominio para permitir
                                  </Typography.Text>
                                </Space>
                              </div>
                            ) : null}
                          </div>
                        ))}
                          <div
                            className="ssh-routing-card ssh-traffic-card"
                            style={{
                              marginTop: 14,
                              border: '1px solid rgba(128,140,160,0.35)',
                              borderRadius: 18,
                              padding: '16px 18px',
                              background: isDark ? 'rgba(20,24,34,0.85)' : 'rgba(245,247,252,0.9)',
                              display: 'flex',
                              flexDirection: 'column',
                              gap: 10,
                            }}
                          >
                            <span
                              className="ssh-routing-card-icon"
                              style={{
                                width: 48,
                                height: 48,
                                borderRadius: 14,
                                display: 'grid',
                                placeItems: 'center',
                                fontSize: 22,
                                color: '#ce1126',
                                background: 'rgba(206,17,38,0.15)',
                                flexShrink: 0,
                              }}
                            >
                              <BarChartOutlined aria-hidden />
                            </span>
                            <span className="ssh-routing-card-title" style={{ display: 'block', fontSize: 18, fontWeight: 700 }}>
                              Tráfico general
                            </span>
                            <span className="ssh-routing-card-desc" style={{ display: 'block', opacity: 0.72 }}>
                              Total: {formatBytes(trafficUp + trafficDown)} · ↑ {formatBytes(trafficUp)} · ↓ {formatBytes(trafficDown)}
                            </span>
                            <Popconfirm
                              title="¿Limpiar todo el tráfico general?"
                              description="Se reiniciarán los contadores de todos los clientes SSH."
                              okText="Limpiar todo"
                              okType="danger"
                              cancelText="Cancelar"
                              onConfirm={() => void onClearAllTraffic()}
                            >
                              <Button
                                danger
                                block
                                icon={<DeleteOutlined aria-hidden />}
                                loading={busy}
                                disabled={users.length === 0 || trafficUp + trafficDown === 0}
                                style={{ marginTop: 'auto' }}
                              >
                                Limpiar todo
                              </Button>
                            </Popconfirm>
                          </div>
                        </div>
                      </div>
                    ) : null}
                  </Card>
                </Col>

                {users.length === 0 && !loading ? (
                  <Col span={24}>
                    <Card size="small">
                      <Typography.Text type="secondary">
                        No hay usuarios SSH WebSocket. Crea el primero con «Crear usuario».
                      </Typography.Text>
                    </Card>
                  </Col>
                ) : null}

                {users.map((u) => (
                  <Col span={24} key={u.username}>
                    <Card size="small" hoverable>
                      <Space direction="vertical" size={4} style={{ width: '100%' }}>
                        <Space wrap>
                          <strong>{u.username}</strong>
                          {u.online ? <Tag color="red">En línea</Tag> : null}
                          {u.tls ? <Tag color="blue">Con TLS</Tag> : <Tag>Sin TLS</Tag>}
                          {u.blocked ? (
                            <Tag color="default">Bloqueado</Tag>
                          ) : u.expired ? (
                            <Tag color="orange">Vencido</Tag>
                          ) : (
                            <Tag color="green">Activo</Tag>
                          )}
                        </Space>
                        <Typography.Text type="secondary">
                          Vence: {u.expiry || 'sin vencimiento'}
                          {' · '}
                          {u.speedMbps ? `Velocidad: ${u.speedMbps} Mbps` : 'Sin límite de velocidad'}
                          {' · '}
                          {u.maxConnections
                            ? `Conexiones: máximo ${u.maxConnections}`
                            : 'Conexiones: sin límite'}
                        </Typography.Text>
                        <Typography.Text type="secondary">
                          Tráfico: ↑ {formatBytes(u.upBytes)} · ↓ {formatBytes(u.downBytes)}
                          {' · Total: '}
                          {formatBytes((u.upBytes ?? 0) + (u.downBytes ?? 0))}
                        </Typography.Text>
                        <Space wrap>
                          <Button
                            size="small"
                            icon={<InfoCircleOutlined aria-hidden />}
                            onClick={() => openInfo(u)}
                          >
                            Información
                          </Button>
                          <Button
                            size="small"
                            type="primary"
                            icon={<EditOutlined aria-hidden />}
                            onClick={() => openEdit(u)}
                          >
                            Editar
                          </Button>
                          <Popconfirm
                            title={`¿Reiniciar el contador de ${u.username}?`}
                            okText="Reiniciar"
                            cancelText="Cancelar"
                            onConfirm={() =>
                              void act('/panel/api/sshws/traffic-reset', { username: u.username })
                            }
                          >
                            <Button size="small" icon={<ReloadOutlined aria-hidden />}>
                              Reiniciar contador
                            </Button>
                          </Popconfirm>
                          <Popconfirm
                            title={`¿Eliminar a ${u.username}?`}
                            okText="Eliminar"
                            okType="danger"
                            cancelText="Cancelar"
                            onConfirm={() =>
                              void act('/panel/api/sshws/delete', { username: u.username })
                            }
                          >
                            <Button size="small" danger icon={<DeleteOutlined aria-hidden />}>
                              Eliminar
                            </Button>
                          </Popconfirm>
                        </Space>
                      </Space>
                    </Card>
                  </Col>
                ))}
              </Row>
            </Spin>
          </Layout.Content>
        </Layout>

        <Modal
          title="Crear usuario SSH WebSocket"
          open={createOpen}
          onOk={() => void onCreate()}
          onCancel={() => setCreateOpen(false)}
          okText="Crear"
          cancelText="Cancelar"
          confirmLoading={busy}
        >
          <Form form={createForm} layout="vertical" initialValues={{ days: 30, speedMbps: 0, maxConnections: 0, tipo: 'sin-tls' }}>
            <Form.Item
              name="username"
              label="Usuario (automático, editable)"
              extra="Se genera solo; cámbialo si quieres otro. Vacío = se genera al crear."
              rules={[
                {
                  validator: (_rule, value) =>
                    !value || /^[a-z_][a-z0-9_-]{2,31}$/.test(value)
                      ? Promise.resolve()
                      : Promise.reject(new Error('Minúsculas, números, - o _, 3-32 caracteres')),
                },
              ]}
            >
              <Input
                placeholder="Automático"
                autoComplete="off"
                addonAfter={
                  <Button
                    type="text"
                    size="small"
                    icon={<ReloadOutlined aria-hidden />}
                    onClick={() => createForm.setFieldValue('username', generateUsername(users))}
                  >
                    Generar
                  </Button>
                }
              />
            </Form.Item>
            <Form.Item name="days" label="Días">
              <InputNumber min={1} max={3650} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item
              name="password"
              label="Clave (automática, editable)"
              extra="Se genera sola; cámbiala si quieres otra. Vacío = se genera al crear."
            >
              <Input
                placeholder="Automática"
                autoComplete="off"
                addonAfter={
                  <Button
                    type="text"
                    size="small"
                    icon={<ReloadOutlined aria-hidden />}
                    onClick={() => createForm.setFieldValue('password', generatePassword())}
                  >
                    Generar
                  </Button>
                }
              />
            </Form.Item>
            <Form.Item name="speedMbps" label="Velocidad (Mbps, 0 = sin límite)">
              <InputNumber min={0} max={10000} step={0.5} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item
              name="maxConnections"
              label="Conexiones simultáneas (0 = sin límite)"
              extra="Cuántas conexiones puede tener abiertas a la vez; la que pase del número se corta."
            >
              <InputNumber min={0} max={100} step={1} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item name="tipo" label="Tipo">
              <Segmented
                block
                options={[
                  { label: 'Sin TLS', value: 'sin-tls' },
                  { label: 'Con TLS', value: 'tls' },
                ]}
              />
            </Form.Item>
          </Form>
        </Modal>

        <Modal
          title={editUser ? `Editar a ${editUser.username}` : 'Editar'}
          open={editUser !== null}
          onOk={() => void onEdit()}
          onCancel={() => setEditUser(null)}
          okText="Guardar"
          cancelText="Cancelar"
          confirmLoading={busy}
        >
          <Form form={editForm} layout="vertical">
            <Form.Item
              name="username"
              label="Usuario"
              rules={[
                { required: true, message: 'Pon el usuario' },
                {
                  pattern: /^[a-z_][a-z0-9_-]{2,31}$/,
                  message: 'Minúsculas, números, - o _, 3-32 caracteres',
                },
              ]}
            >
              <Input autoComplete="off" />
            </Form.Item>
            <Form.Item name="password" label="Clave (vacío = no cambiar)">
              <Input
                placeholder="Sin cambio"
                autoComplete="off"
                addonAfter={
                  <Button
                    type="text"
                    size="small"
                    icon={<ReloadOutlined aria-hidden />}
                    onClick={() => editForm.setFieldValue('password', generatePassword())}
                  >
                    Generar
                  </Button>
                }
              />
            </Form.Item>
            <Form.Item name="editDays" label="Días restantes (0 = sin vencimiento)">
              <InputNumber min={0} max={3650} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item name="speedMbps" label="Velocidad (Mbps, 0 = sin límite)">
              <InputNumber min={0} max={10000} step={0.5} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item
              name="maxConnections"
              label="Conexiones simultáneas (0 = sin límite)"
              extra="Cuántas conexiones puede tener abiertas a la vez; la que pase del número se corta."
            >
              <InputNumber min={0} max={100} step={1} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item name="tipo" label="Tipo">
              <Segmented
                block
                options={[
                  { label: 'Sin TLS', value: 'sin-tls' },
                  { label: 'Con TLS', value: 'tls' },
                ]}
              />
            </Form.Item>
            <Form.Item name="blocked" label="Bloqueado" valuePropName="checked">
              <Switch />
            </Form.Item>
          </Form>
        </Modal>

        <Modal
          title="Datos del usuario"
          open={info !== null}
          onCancel={() => setInfo(null)}
          footer={[
            <Button key="copy" type="primary" icon={<CopyOutlined aria-hidden />} onClick={() => void copyInfo()}>
              Copiar datos
            </Button>,
            <Button key="close" onClick={() => setInfo(null)}>
              Cerrar
            </Button>,
          ]}
        >
          {info ? (
            <Typography.Paragraph style={{ marginBottom: 0 }}>
              Host: <strong>{info.host}</strong>
              <br />
              Usuario: <strong>{info.username}</strong>
              <br />
              Clave:{' '}
              {info.password ? (
                <strong>{info.password}</strong>
              ) : (
                <Typography.Text type="warning">
                  no guardada todavía: cámbiala una vez en Editar y quedará guardada para verla aquí
                </Typography.Text>
              )}
              <br />
              Vence: {info.expiry || 'sin vencimiento'}
              {daysLeft(info.expiry) !== null ? ` (${daysLeft(info.expiry)} días restantes)` : ''}
              <br />
              Puerto: <strong>{info.port || port}</strong>
              <br />
              TLS: <strong>{info.tls ? 'Sí' : 'No'}</strong>
              <br />
              Velocidad: <strong>{info.speedMbps ? `${info.speedMbps} Mbps` : 'sin límite'}</strong>
              <br />
              Conexiones:{' '}
              <strong>
                {info.maxConnections ? `máximo ${info.maxConnections} simultánea(s)` : 'sin límite'}
              </strong>
              {info.blocked !== undefined ? (
                <>
                  <br />
                  Estado:{' '}
                  <strong>
                    {info.blocked ? 'Bloqueado' : info.expired ? 'Vencido' : 'Activo'}
                    {info.online ? ' · En línea' : ''}
                  </strong>
                </>
              ) : null}
              {info.upBytes !== undefined || info.downBytes !== undefined ? (
                <>
                  <br />
                  Tráfico: ↑ {formatBytes(info.upBytes)} · ↓ {formatBytes(info.downBytes)}
                  {' · Total: '}
                  {formatBytes((info.upBytes ?? 0) + (info.downBytes ?? 0))}
                </>
              ) : null}
              <br />
              Check User: http://{info.host}:{info.port || port}/checkUser?user={info.username}
            </Typography.Paragraph>
          ) : null}
        </Modal>
      </Layout>
    </ConfigProvider>
  );
}
