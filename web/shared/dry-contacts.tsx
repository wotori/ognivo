import type { SupportDryContact } from "./management";

export function DryContacts({ inputs }: { inputs?: readonly SupportDryContact[] }) {
  if (!inputs?.length) return null;
  return (
    <ul aria-label="Дискретные входы">
      {inputs.map(({ closed, transitions }, index) => {
        const label = closed === null ? "Состояние неизвестно" : closed ? "Замкнут" : "Разомкнут";
        return <li key={index}>Вход {index + 1} · {label} · Переходов {transitions}</li>;
      })}
    </ul>
  );
}
