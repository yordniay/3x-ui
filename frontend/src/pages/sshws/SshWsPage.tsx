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
  Space,
  Spin,
  Statistic,
  Switch,
  Tag,
  Typography,
  message,
} from 'antd';
import {
  CopyOutlined,
  DeleteOutlined,
  EditOutlined,
  PlusOutlined,
  ReloadOutlined,
  SaveOutlined,
  ThunderboltOutlined,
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
  tls?: boolean;
  upBytes?: number;
  downBytes?: number;
}

interface SshWsInfo {
  username: string;
  password: string;
  expiry: string;
  host: string;
  port: number;
  speedMbps?: number;
  tls?: boolean;
}

interface SshWsPortState {
  key: string;
  label: string;
  port: number;
  enabled: boolean;
}

interface SshWsRouting {
  enabled: boolean;
  ads: boolean;
  adult: boolean;
  social: boolean;
  streaming: boolean;
  p2p: boolean;
  private: boolean;
  active?: boolean;
  adsDomains?: number;
  adultDomains?: number;
  allowed?: number;
  blocked?: number;
  lastBlocked?: string[];
  rules?: string;
}

interface SshWsList {
  users: SshWsUser[];
  host: string;
  port: number;
  portStates?: SshWsPortState[];
  banner?: string;
  trafficUp?: number;
  trafficDown?: number;
  routing?: SshWsRouting;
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
  const [busy, setBusy] = useState(false);
  const [createOpen, setCreateOpen] = useState(false);
  const [editUser, setEditUser] = useState<SshWsUser | null>(null);
  const [info, setInfo] = useState<SshWsInfo | null>(null);
  const [createForm] = Form.useForm();
  const [editForm] = Form.useForm();
  const [banner, setBanner] = useState('');
  const [bannerDirty, setBannerDirty] = useState(false);
  const bannerDirtyRef = useRef(false);
  const [trafficUp, setTrafficUp] = useState(0);
  const [trafficDown, setTrafficDown] = useState(0);
  const [routing, setRouting] = useState<SshWsRouting | null>(null);
  const [rules, setRules] = useState('');
  const [rulesDirty, setRulesDirty] = useState(false);
  const rulesDirtyRef = useRef(false);

  const load = useCallback(async (showSpinner = true) => {
    if (showSpinner) setLoading(true);
    const msg = await HttpUtil.get<SshWsList>('/panel/api/sshws/list', undefined, {
      silent: true,
    });
    if (msg?.success && msg.obj) {
      setUsers(Array.isArray(msg.obj.users) ? msg.obj.users : []);
      setPortStates(Array.isArray(msg.obj.portStates) ? msg.obj.portStates : []);
      setHost(msg.obj.host || '');
      if (msg.obj.port) setPort(msg.obj.port);
      setTrafficUp(msg.obj.trafficUp ?? 0);
      setTrafficDown(msg.obj.trafficDown ?? 0);
      if (!bannerDirtyRef.current) setBanner(msg.obj.banner ?? '');
      if (msg.obj.routing) {
        setRouting(msg.obj.routing);
        if (!rulesDirtyRef.current) setRules(msg.obj.routing.rules ?? '');
      }
    } else {
      messageApi.error(msg?.msg || 'No se pudieron cargar los usuarios');
    }
    if (showSpinner) setLoading(false);
  }, [messageApi]);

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

  const onCreate = async () => {
    const values = await createForm.validateFields();
    const ok = await act('/panel/api/sshws/create', {
      username: values.username,
      days: values.days ?? 30,
      password: values.password || '',
      speedMbps: values.speedMbps ?? 0,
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

  const onRouting = async (key: keyof SshWsRouting, value: boolean) => {
    if (!routing) return;
    const next = { ...routing, [key]: value };
    setRouting(next);
    await act('/panel/api/sshws/routing', {
      routing: {
        enabled: next.enabled,
        ads: next.ads,
        adult: next.adult,
        social: next.social,
        streaming: next.streaming,
        p2p: next.p2p,
        private: next.private,
      },
    });
  };

  const onSaveRules = async () => {
    if (await act('/panel/api/sshws/routing-rules', { rules })) {
      rulesDirtyRef.current = false;
      setRulesDirty(false);
    }
  };

  const onSaveBanner = async () => {
    if (await act('/panel/api/sshws/banner', { banner })) {
      bannerDirtyRef.current = false;
      setBannerDirty(false);
    }
  };

  const copyInfo = async () => {
    if (!info) return;
    const text = [
      `Host: ${info.host}`,
      `Usuario: ${info.username}`,
      `Clave: ${info.password}`,
      `Vence: ${info.expiry || 'sin vencimiento'}`,
      `Puerto: ${info.port || port}`,
      `TLS: ${info.tls ? 'Sí' : 'No'}`,
      ...(info.speedMbps ? [`Velocidad: ${info.speedMbps} Mbps`] : []),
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
                      <Col xs={12} sm={6}>
                        <Statistic
                          title="Usuarios SSH WebSocket"
                          value={String(users.length)}
                          prefix={<ThunderboltOutlined aria-hidden />}
                        />
                      </Col>
                      <Col xs={12} sm={6}>
                        <Statistic title="En línea" value={String(onlineCount)} />
                      </Col>
                      <Col xs={12} sm={6}>
                        <Statistic
                          title="Tráfico SSH total"
                          value={formatBytes(trafficUp + trafficDown)}
                        />
                        <Typography.Text type="secondary">
                          ↑ {formatBytes(trafficUp)} · ↓ {formatBytes(trafficDown)}
                        </Typography.Text>
                      </Col>
                      <Col xs={12} sm={6}>
                        <Space wrap>
                          <Button
                            type="primary"
                            icon={<PlusOutlined aria-hidden />}
                            onClick={() => setCreateOpen(true)}
                          >
                            Crear usuario
                          </Button>
                          <Button icon={<ReloadOutlined aria-hidden />} onClick={() => void load()}>
                            Actualizar
                          </Button>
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
                      <Typography.Text strong>
                        Banner SSH (lo ve el cliente al conectar)
                      </Typography.Text>
                      <Input.TextArea
                        value={banner}
                        onChange={(e) => {
                          setBanner(e.target.value);
                          bannerDirtyRef.current = true;
                          setBannerDirty(true);
                        }}
                        rows={6}
                        maxLength={4000}
                        showCount
                        placeholder="Ej.: Bienvenido a NET-SERVIC"
                      />
                      <Space wrap>
                        <Button
                          type="primary"
                          icon={<SaveOutlined aria-hidden />}
                          loading={busy}
                          disabled={!bannerDirty}
                          onClick={() => void onSaveBanner()}
                        >
                          Guardar banner
                        </Button>
                        <Typography.Text type="secondary">
                          Vacío = sin banner · Variables: USER, EXP, DAYS, TRF, LIMIT
                          (se reemplazan por los datos de cada cliente)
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
                      <Space direction="vertical" size={8} style={{ marginTop: 16, width: '100%' }}>
                        <Typography.Text strong>Enrutamiento SSH</Typography.Text>
                        <Space wrap>
                          <Switch
                            checked={routing.enabled}
                            loading={busy}
                            onChange={(v) => void onRouting('enabled', v)}
                          />
                          <Typography.Text>Enrutamiento activado</Typography.Text>
                          {routing.active ? (
                            <Tag color="green">Servicio activo</Tag>
                          ) : (
                            <Tag color="orange">Servicio inactivo</Tag>
                          )}
                        </Space>
                        {(
                          [
                            ['ads', 'Bloquear anuncios y malware'],
                            ['adult', 'Bloquear adultos'],
                            ['social', 'Bloquear redes sociales'],
                            ['streaming', 'Bloquear streaming'],
                            ['p2p', 'Bloquear P2P / torrent'],
                            ['private', 'Permitir red local (router)'],
                          ] as [keyof SshWsRouting, string][]
                        ).map(([key, label]) => (
                          <Space key={key} wrap>
                            <Switch
                              checked={!!routing[key]}
                              loading={busy}
                              disabled={!routing.enabled}
                              onChange={(v) => void onRouting(key, v)}
                            />
                            <Typography.Text>{label}</Typography.Text>
                          </Space>
                        ))}
                        <Typography.Text type="secondary">
                          Permitidas: {routing.allowed ?? 0} · Bloqueadas: {routing.blocked ?? 0}
                          {' · '}Lista anuncios: {(routing.adsDomains ?? 0).toLocaleString()} dominios
                          {' · '}Lista adultos: {(routing.adultDomains ?? 0).toLocaleString()} dominios
                        </Typography.Text>
                        {routing.lastBlocked && routing.lastBlocked.length > 0 ? (
                          <Typography.Text type="secondary">
                            Últimos bloqueados: {routing.lastBlocked.slice(-5).join(' · ')}
                          </Typography.Text>
                        ) : null}
                        <Typography.Text strong>Reglas personalizadas</Typography.Text>
                        <Input.TextArea
                          value={rules}
                          onChange={(e) => {
                            setRules(e.target.value);
                            rulesDirtyRef.current = true;
                            setRulesDirty(true);
                          }}
                          rows={5}
                          maxLength={20000}
                          showCount
                          placeholder={'ejemplo.com\n!permitido.com'}
                        />
                        <Space wrap>
                          <Button
                            type="primary"
                            icon={<SaveOutlined aria-hidden />}
                            loading={busy}
                            disabled={!rulesDirty}
                            onClick={() => void onSaveRules()}
                          >
                            Guardar reglas
                          </Button>
                          <Typography.Text type="secondary">
                            Una por línea: dominio o IP/CIDR para bloquear, !dominio para permitir
                          </Typography.Text>
                        </Space>
                      </Space>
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
                        </Typography.Text>
                        <Typography.Text type="secondary">
                          Tráfico: ↑ {formatBytes(u.upBytes)} · ↓ {formatBytes(u.downBytes)}
                          {' · Total: '}
                          {formatBytes((u.upBytes ?? 0) + (u.downBytes ?? 0))}
                        </Typography.Text>
                        <Space wrap>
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
          <Form form={createForm} layout="vertical" initialValues={{ days: 30, speedMbps: 0, tipo: 'sin-tls' }}>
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
              <Input placeholder="cliente1" autoComplete="off" />
            </Form.Item>
            <Form.Item name="days" label="Días">
              <InputNumber min={1} max={3650} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item name="password" label="Clave (vacío = automática)">
              <Input placeholder="Automática" autoComplete="off" />
            </Form.Item>
            <Form.Item name="speedMbps" label="Velocidad (Mbps, 0 = sin límite)">
              <InputNumber min={0} max={10000} step={0.5} style={{ width: '100%' }} />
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
              <Input placeholder="Sin cambio" autoComplete="off" />
            </Form.Item>
            <Form.Item name="editDays" label="Días restantes (0 = sin vencimiento)">
              <InputNumber min={0} max={3650} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item name="speedMbps" label="Velocidad (Mbps, 0 = sin límite)">
              <InputNumber min={0} max={10000} step={0.5} style={{ width: '100%' }} />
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
              Clave: <strong>{info.password}</strong>
              <br />
              Vence: {info.expiry || 'sin vencimiento'}
              <br />
              Puerto: <strong>{info.port || port}</strong>
              <br />
              TLS: <strong>{info.tls ? 'Sí' : 'No'}</strong>
              {info.speedMbps ? (
                <>
                  <br />
                  Velocidad: <strong>{info.speedMbps} Mbps</strong>
                </>
              ) : null}
            </Typography.Paragraph>
          ) : null}
        </Modal>
      </Layout>
    </ConfigProvider>
  );
}
