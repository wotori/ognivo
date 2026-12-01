import type { ReactNode } from "react";
import type { EnrollmentCertificate } from "./api";

// The firmware reserves one byte each for a separator and the terminating NUL.
const maxBundleBytes = 6142;

function certificateCount(pem: string): number {
  const parts = pem.trim().split("-----END CERTIFICATE-----");
  if (parts.pop()?.trim()) return -1;
  for (const part of parts) {
    const [begin, ...payload] = part.trim().split(/\r?\n/);
    if (begin !== "-----BEGIN CERTIFICATE-----" || !/^[A-Za-z0-9+/]+={0,2}$/.test(payload.join(""))) {
      return -1;
    }
  }
  return parts.length;
}

export function downloadCsr(id: string, csr: string) {
  const url = URL.createObjectURL(new Blob([csr], { type: "application/pkcs10" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `ognivo-${id}.csr.pem`;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function readCertificate(inputs: FormData): Promise<EnrollmentCertificate> {
  const leaf = inputs.get("certificate");
  const chain = inputs.get("chain");
  if (!(leaf instanceof File) || !(chain instanceof File) || !leaf.size || leaf.size + chain.size > maxBundleBytes) {
    throw new Error("Выберите сертификат и, при необходимости, цепочку PEM общим размером до 6142 байт.");
  }
  const [certificate, intermediates] = await Promise.all([leaf.text(), chain.text()]);
  const chainCount = certificateCount(intermediates);
  if (certificateCount(certificate) !== 1 || chainCount < 0 || chainCount > 4) {
    throw new Error("Выберите один сертификат шлюза и до четырёх промежуточных сертификатов в формате PEM.");
  }
  return { client_certificate_pem: certificate, issuer_chain_pem: intermediates };
}

export function CertificateForm({ children, busy, onPublish }: {
  children: ReactNode;
  busy: boolean;
  onPublish: (form: HTMLFormElement) => void;
}) {
  return <form className="update-form" onSubmit={(event) => {
    event.preventDefault();
    if (!busy) onPublish(event.currentTarget);
  }}>
    <p>{children}</p>
    <label>Сертификат шлюза (PEM)<input name="certificate" type="file" accept=".pem,.crt,.cer" required disabled={busy} /></label>
    <label>Промежуточная цепочка (PEM)<input name="chain" type="file" accept=".pem,.crt,.cer" disabled={busy} /></label>
    <button type="submit" disabled={busy}>Опубликовать сертификат</button>
  </form>;
}
