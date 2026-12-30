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
  DashboardOutlined,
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
  speedMbps?: number;
}

interface SshWsInfo {
  username: string;
  password: string;
  expiry: string;
  host: string;
  port: number;
  speedMbps?: number;
}

interface SshWsPortState {
  key: string;
  label: string;
  port: number;
  enabled: boolean;
}

interface SshWsList {
  users: SshWsUser[];
  host: string;
  port: number;
  portStates?: SshWsPortState[];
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
  const [renewUser, setRenewUser] = useState<SshWsUser | null>(null);
  const [speedUser, setSpeedUser] = useState<SshWsUser | null>(null);
  const [info, setInfo] = useState<SshWsInfo | null>(null);
  const [createForm] = Form.useForm();
  const [renewForm] = Form.useForm();
  const [speedForm] = Form.useForm();

  const load = useCallback(async () => {
    setLoading(true);
    const msg = await HttpUtil.get<SshWsList>('/panel/api/sshws/list', undefined, {
      silent: true,
    });
    if (msg?.success && msg.obj) {
      setUsers(Array.isArray(msg.obj.users) ? msg.obj.users : []);
      setPortStates(Array.isArray(msg.obj.portStates) ? msg.obj.portStates : []);
      setHost(msg.obj.host || '');
      if (msg.obj.port) setPort(msg.obj.port);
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
      speedMbps: values.speedMbps ?? 0,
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

  const onSpeed = async () => {
    if (!speedUser) return;
    const values = await speedForm.validateFields();
    const ok = await act('/panel/api/sshws/speed', {
      username: speedUser.username,
      speedMbps: values.speedMbps ?? 0,
    });
    if (ok) setSpeedUser(null);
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

  const copyInfo = async () => {
    if (!info) return;
    const text = [
      `Host: ${info.host}`,
      `Usuario: ${info.username}`,
      `Clave: ${info.password}`,
      `Vence: ${info.expiry || 'sin vencimiento'}`,
      `Puerto: ${info.port || port}`,
      ...(info.speedMbps ? [`Velocidad: ${info.speedMbps} Mbps`] : []),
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
                            icon={<DashboardOutlined aria-hidden />}
                            onClick={() => {
                              speedForm.setFieldsValue({ speedMbps: u.speedMbps ?? 0 });
                              setSpeedUser(u);
                            }}
                          >
                            Velocidad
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
          <Form form={createForm} layout="vertical" initialValues={{ days: 30, speedMbps: 0 }}>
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
          title={speedUser ? `Velocidad de ${speedUser.username}` : 'Velocidad'}
          open={speedUser !== null}
          onOk={() => void onSpeed()}
          onCancel={() => setSpeedUser(null)}
          okText="Guardar"
          cancelText="Cancelar"
          confirmLoading={busy}
        >
          <Form form={speedForm} layout="vertical">
            <Form.Item name="speedMbps" label="Velocidad (Mbps, 0 = sin límite)">
              <InputNumber min={0} max={10000} step={0.5} style={{ width: '100%' }} />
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
