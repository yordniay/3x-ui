import { useCallback, useEffect, useState } from 'react';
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
  KeyOutlined,
  LockOutlined,
  PlusOutlined,
  ReloadOutlined,
  ThunderboltOutlined,
  UnlockOutlined,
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
}

interface SshWsInfo {
  username: string;
  password: string;
  expiry: string;
  host: string;
  port: number;
  ports: string;
  payload: string;
}

interface SshWsPortState {
  key: string;
  label: string;
  port: number;
  enabled: boolean;
}

interface SshWsV2User {
  client_id: number;
  email: string;
  username: string;
  password: string;
  enabled: boolean;
  expiry: string;
}

interface SshWsList {
  users: SshWsUser[];
  host: string;
  port: number;
  ports: string;
  portStates?: SshWsPortState[];
  v2Users?: SshWsV2User[];
  payload: string;
}

export default function SshWsPage() {
  const { isDark, isUltra, antdThemeConfig } = useTheme();
  const [messageApi, messageContextHolder] = message.useMessage();
  useEffect(() => {
    setMessageInstance(messageApi);
  }, [messageApi]);

  const [users, setUsers] = useState<SshWsUser[]>([]);
  const [portStates, setPortStates] = useState<SshWsPortState[]>([]);
  const [v2Users, setV2Users] = useState<SshWsV2User[]>([]);
  const [host, setHost] = useState('');
  const [ports, setPorts] = useState('');
  const [port, setPort] = useState<number>(8080);
  const [newPort, setNewPort] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [createOpen, setCreateOpen] = useState(false);
  const [renewUser, setRenewUser] = useState<SshWsUser | null>(null);
  const [info, setInfo] = useState<SshWsInfo | null>(null);
  const [createForm] = Form.useForm();
  const [renewForm] = Form.useForm();

  const load = useCallback(async () => {
    setLoading(true);
    const msg = await HttpUtil.get<SshWsList>('/panel/api/sshws/list', undefined, {
      silent: true,
    });
    if (msg?.success && msg.obj) {
      setUsers(Array.isArray(msg.obj.users) ? msg.obj.users : []);
      setPortStates(Array.isArray(msg.obj.portStates) ? msg.obj.portStates : []);
      setV2Users(Array.isArray(msg.obj.v2Users) ? msg.obj.v2Users : []);
      setHost(msg.obj.host || '');
      setPorts(msg.obj.ports || '');
      if (msg.obj.port) {
        setPort(msg.obj.port);
        setNewPort(msg.obj.port);
      }
    } else {
      messageApi.error(msg?.msg || 'No se pudieron cargar los usuarios');
    }
    setLoading(false);
  }, [messageApi]);

  useEffect(() => {
    void load();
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
    });
    if (ok) {
      setCreateOpen(false);
      createForm.resetFields();
    }
  };

  const onRenew = async () => {
    if (!renewUser) return;
    const values = await renewForm.validateFields();
    const ok = await act('/panel/api/sshws/renew', {
      username: renewUser.username,
      days: values.days ?? 30,
    });
    if (ok) setRenewUser(null);
  };

  const onPort = async () => {
    if (!newPort || newPort === port) return;
    await act('/panel/api/sshws/port', { port: newPort });
  };

  const onToggle = async (which: string, enabled: boolean) => {
    await act('/panel/api/sshws/toggle', { which, enabled });
  };

  const onSyncV2 = async () => {
    await act('/panel/api/sshws/sync-v2', {});
  };

  const copyV2 = async (u: SshWsV2User) => {
    const activos = portStates.filter((st) => st.enabled);
    const text = [
      `Host: ${host}`,
      `Usuario SSH: ${u.username}`,
      `Clave SSH: ${u.password}`,
      `Vence: ${u.expiry || 'sin vencimiento'}`,
      activos.length
        ? `Puertos activos: ${activos.map((st) => st.port).join(', ')}`
        : 'Puertos SSH: ninguno activado (actívalo en el panel)',
      'Payload: vacío',
    ].join('\n');
    try {
      await navigator.clipboard.writeText(text);
      messageApi.success('Datos copiados');
    } catch {
      messageApi.error('No se pudo copiar');
    }
  };

  const copyInfo = async () => {
    if (!info) return;
    const text = [
      `Host: ${info.host}`,
      `Usuario: ${info.username}`,
      `Clave: ${info.password}`,
      `Vence: ${info.expiry || 'sin vencimiento'}`,
      `Puerto: ${info.port || port} (manual, directo al 22, encabezado 101)`,
      `Puertos: ${info.ports}`,
      'Payload: vacío',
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
                        <br />
                        Puerto manual: <strong>{port}</strong> (directo al 22, encabezado 101, sin
                        payload)
                        <br />
                        Puertos: {ports}
                        <br />
                        Payload: vacío
                      </Typography.Paragraph>
                    ) : null}
                    <Space direction="vertical" size={8} style={{ marginTop: 12, width: '100%' }}>
                      <Typography.Text strong>
                        Puertos SSH (desactivados por defecto, actívalos tú):
                      </Typography.Text>
                      {portStates.map((st) => (
                        <Space key={st.key} wrap>
                          <Switch
                            checked={st.enabled}
                            loading={busy}
                            onChange={(v) => void onToggle(st.key, v)}
                          />
                          <Typography.Text>
                            <strong>{st.port}</strong> {st.label} —{' '}
                            {st.enabled ? 'activado' : 'desactivado'}
                          </Typography.Text>
                        </Space>
                      ))}
                      <Space wrap>
                        <Button loading={busy} onClick={() => void onSyncV2()}>
                          Sincronizar usuarios V2
                        </Button>
                        <Typography.Text type="secondary">
                          Los clientes V2Ray/XHTTP entran por SSH con su nombre limpio y clave =
                          su clave V2 o UUID. Se sincroniza solo cada minuto.
                        </Typography.Text>
                      </Space>
                    </Space>
                    <Space wrap style={{ marginTop: 12 }}>
                      <Typography.Text>Puerto manual:</Typography.Text>
                      <InputNumber
                        min={1}
                        max={65535}
                        value={newPort ?? port}
                        onChange={(v) => setNewPort(typeof v === 'number' ? v : null)}
                        style={{ width: 120 }}
                      />
                      <Popconfirm
                        title={`¿Cambiar el puerto SSH a ${newPort ?? port}?`}
                        description="Se reinicia el servicio SSH y los clientes deben usar el puerto nuevo."
                        okText="Cambiar"
                        cancelText="Cancelar"
                        disabled={!newPort || newPort === port}
                        onConfirm={() => void onPort()}
                      >
                        <Button loading={busy} disabled={!newPort || newPort === port}>
                          Cambiar puerto
                        </Button>
                      </Popconfirm>
                    </Space>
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

                {v2Users.map((u) => (
                  <Col span={24} key={`v2-${u.client_id}`}>
                    <Card size="small" hoverable>
                      <Space direction="vertical" size={4} style={{ width: '100%' }}>
                        <Space wrap>
                          <strong>{u.username}</strong>
                          <Tag color="blue">V2 → SSH</Tag>
                          {u.enabled ? <Tag color="green">Activo</Tag> : <Tag>Bloqueado</Tag>}
                        </Space>
                        <Typography.Text type="secondary">
                          Cliente V2: {u.email} · Usuario SSH: {u.username} · Clave SSH: su clave
                          V2 o UUID · Vence: {u.expiry || 'sin vencimiento'}
                        </Typography.Text>
                        <Space wrap>
                          <Button
                            size="small"
                            icon={<CopyOutlined aria-hidden />}
                            onClick={() => void copyV2(u)}
                          >
                            Copiar datos SSH
                          </Button>
                        </Space>
                      </Space>
                    </Card>
                  </Col>
                ))}

                {users.map((u) => (
                  <Col span={24} key={u.username}>
                    <Card size="small" hoverable>
                      <Space direction="vertical" size={4} style={{ width: '100%' }}>
                        <Space wrap>
                          <strong>{u.username}</strong>
                          {u.online ? <Tag color="red">En línea</Tag> : null}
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
                        </Typography.Text>
                        <Space wrap>
                          <Button
                            size="small"
                            onClick={() => {
                              renewForm.setFieldsValue({ days: 30 });
                              setRenewUser(u);
                            }}
                          >
                            Renovar
                          </Button>
                          <Button
                            size="small"
                            icon={<KeyOutlined aria-hidden />}
                            loading={busy}
                            onClick={() =>
                              void act('/panel/api/sshws/password', { username: u.username })
                            }
                          >
                            Nueva clave
                          </Button>
                          {u.blocked ? (
                            <Button
                              size="small"
                              icon={<UnlockOutlined aria-hidden />}
                              loading={busy}
                              onClick={() =>
                                void act('/panel/api/sshws/unblock', { username: u.username })
                              }
                            >
                              Desbloquear
                            </Button>
                          ) : (
                            <Button
                              size="small"
                              icon={<LockOutlined aria-hidden />}
                              loading={busy}
                              onClick={() =>
                                void act('/panel/api/sshws/block', { username: u.username })
                              }
                            >
                              Bloquear
                            </Button>
                          )}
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
          <Form form={createForm} layout="vertical" initialValues={{ days: 30 }}>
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
          </Form>
        </Modal>

        <Modal
          title={renewUser ? `Renovar a ${renewUser.username}` : 'Renovar'}
          open={renewUser !== null}
          onOk={() => void onRenew()}
          onCancel={() => setRenewUser(null)}
          okText="Renovar"
          cancelText="Cancelar"
          confirmLoading={busy}
        >
          <Form form={renewForm} layout="vertical" initialValues={{ days: 30 }}>
            <Form.Item name="days" label="Días a sumar">
              <InputNumber min={1} max={3650} style={{ width: '100%' }} />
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
              Puerto: <strong>{info.port || port}</strong> (manual, directo al 22, encabezado 101)
              <br />
              Puertos: {info.ports}
              <br />
              Payload: vacío
            </Typography.Paragraph>
          ) : null}
        </Modal>
      </Layout>
    </ConfigProvider>
  );
}
