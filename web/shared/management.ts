import type { components } from "./api.generated";

type Schemas = components["schemas"];

export type GatewayConfig = Schemas["GatewayConfig"];
export type PortName = keyof GatewayConfig["ports"];
export type Ethernet = Schemas["EthernetConfig"];
export type EthernetReconnect = Schemas["EthernetReconnect"];
export type SerialPort = Schemas["PortConfig"];
export type TcpConnection = Schemas["TcpConnection"];
export type TcpTransport = TcpConnection["transport"];
export type ConfigTrial = Schemas["ConfigTrialStatus"];
export type ConfigSnapshot = Schemas["ConfigSnapshot"];
export type FleetConfigSnapshot = Schemas["FleetConfigSnapshot"];
export type DeviceStatus = Schemas["DeviceStatus"];
export type DiagnosticEvent = Schemas["DiagnosticEvent"];
export type SupportReport = Schemas["SupportReport"];
export type SupportDryContact = Schemas["SupportDryContact"];
export type FirmwareManifest = Schemas["FirmwareManifest"];
export type FirmwareRollout = Schemas["FirmwareRollout"];
export type Job = Schemas["Job"];
export type LocalSession = Schemas["Session"];
export type LocalEnrollmentStatus = Schemas["LocalEnrollmentStatus"];
export type ConsoleSession = Schemas["ConsoleSession"];

export const uplinkNames = { ethernet: "Ethernet", wifi: "Wi-Fi", lte: "LTE", none: "—" };

export function tcpAddressLabel(position?: number | null): string {
  if (position === 1) return " · Основной адрес";
  return position ? ` · Резервный адрес ${position}` : "";
}

export function tcpUplinkLabel(uplink?: "ethernet" | "lte" | null): string {
  return uplink ? ` · ${uplinkNames[uplink]}` : "";
}

const identificationReasons = {
  timeout: "Тайм-аут подтверждения",
  mismatch: "Неверное подтверждение",
  transport: "Обрыв при подтверждении",
};

export function tcpIdentificationFailureLabel(failure?: Schemas["TcpIdentificationFailure"] | null): string {
  if (!failure) return "";
  const address = failure.address_position ? ` · Адрес ${failure.address_position}` : "";
  return `Последний отказ${address} · ${identificationReasons[failure.reason]}`;
}

export function downloadSupportReport(report: SupportReport) {
  downloadJson(report, "ognivo-diagnostics.json");
}

export function downloadJson(data: unknown, filename: string) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
