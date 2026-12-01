// Management API v1 shapes used by the configuration editor.
export type PortName = "rs232" | "rs485";
export type Ethernet =
  | { mode: "dhcp" }
  | { mode: "static"; address: string; prefix_length: number; gateway?: string; dns?: string[] };

export type SerialPort = {
  mode: "disabled" | "raw" | "modbus_gateway";
  baud_rate: number;
  data_bits: 7 | 8;
  parity: "none" | "even" | "odd";
  stop_bits: 1 | 2;
  allowed_unit_ids?: number[];
  allowed_write_functions?: number[];
  write_ranges?: { unit_id: number; first_address: number; last_address: number }[];
};

export type TcpTransport =
  | { mode: "client"; addresses: { host: string; port: number }[] }
  | { mode: "server"; tcp_port: number; allowed_sources: string[] };

export type TcpConnection = {
  enabled: boolean;
  port: PortName;
  protocol: "raw" | "modbus_tcp";
  transport: TcpTransport;
  utc_hours?: number[];
  frame?: { idle_ms: number; max_bytes: number };
  identification_hex?: string;
  eldis_serial_hex?: { serial_number: number; custom_id_hex: string };
};

export type GatewayConfig = {
  schema_version: 1;
  network: { ethernet: Ethernet };
  relay: {
    policy: "mtls" | "vpn_required";
    endpoints: string[];
    identification_hex?: string;
    serial_chunk_bytes?: number;
  };
  ports: Record<PortName, SerialPort>;
  connections?: TcpConnection[];
};

export type ConfigTrial = {
  job_id: string;
  config_revision: number;
  state: "applying" | "awaiting_confirmation" | "reverting";
  remaining_seconds: number;
};

export type ConfigSnapshot = {
  active_revision: number;
  active_config: GatewayConfig;
  trial_job_id?: string | null;
  trial?: ConfigTrial;
  last_trial?: {
    job_id: string;
    config_revision: number;
    state: "succeeded" | "cancelled" | "rolled_back";
  };
};

export type Job = {
  job_id: string;
  kind: "config" | "firmware_update" | "diagnostics";
  state:
    | "queued" | "accepted" | "awaiting_image" | "receiving" | "staged"
    | "applying" | "awaiting_confirmation" | "rebooting" | "trial"
    | "succeeded" | "failed" | "rolled_back" | "cancelled" | "expired" | "unknown_outcome";
  progress_percent?: number;
  reason?: string;
  applied_version?: string;
  active_slot?: string;
};

export type DeviceStatus = {
  serial: string;
  fw_version: string;
  active_slot?: string;
  link: string;
  time_quality: string;
  ports: Record<PortName, {
    state: string;
    rx_bytes: number;
    tx_bytes: number;
    timeouts: number;
    crc_errors?: number;
    overruns?: number;
  }>;
  tcp_connections?: string[];
};

export type DiagnosticEvent = {
  code: string;
  level: string;
  monotonic_ms: number;
};
