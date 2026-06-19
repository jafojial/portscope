interface MetricCardProps {
  label: string;
  value: string | number;
  sub?: string;
  variant?: "default" | "open" | "filtered" | "risk";
}

const variantColor: Record<string, string> = {
  default:  "text-gray-900 dark:text-gray-100",
  open:     "text-cyan-600 dark:text-cyan-400",
  filtered: "text-amber-600 dark:text-amber-400",
  risk:     "text-red-600 dark:text-red-400",
};

export function MetricCard({ label, value, sub, variant = "default" }: MetricCardProps) {
  return (
    <div className="bg-gray-50 dark:bg-gray-800 rounded-lg p-4">
      <p className="text-[11px] uppercase tracking-wider text-gray-400 dark:text-gray-500 mb-1.5 font-sans">
        {label}
      </p>
      <p className={`text-2xl font-medium tracking-tight ${variantColor[variant]}`}>
        {value === null || value === undefined ? "—" : value}
      </p>
      {sub && (
        <p className="text-[11px] text-gray-400 dark:text-gray-500 mt-0.5 font-sans">{sub}</p>
      )}
    </div>
  );
}
