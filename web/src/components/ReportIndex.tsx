import { useEffect, useState } from "react";

export interface IndexItem {
  id: string;
  label: string;
}

/** Follows the reader down a long report. */
export function ReportIndex({ items }: { items: IndexItem[] }) {
  const [current, setCurrent] = useState(items[0]?.id);
  const ids = items.map((item) => item.id).join(" ");

  useEffect(() => {
    if (typeof IntersectionObserver === "undefined") return;
    const visible = new Set<string>();
    const order = ids.split(" ");
    const observer = new IntersectionObserver(
      (entries) => {
        for (const { target, isIntersecting } of entries) {
          if (isIntersecting) visible.add(target.id);
          else visible.delete(target.id);
        }
        const first = order.find((id) => visible.has(id));
        if (first) setCurrent(first);
      },
      { rootMargin: "-12% 0px -55% 0px" },
    );
    for (const id of order) {
      const section = document.getElementById(id);
      if (section) observer.observe(section);
    }
    return () => observer.disconnect();
  }, [ids]);

  return (
    <nav className="report-index" aria-label="Report sections">
      {items.map(({ id, label }) => (
        <a key={id} href={`#${id}`} aria-current={current === id ? "location" : undefined}>
          {label}
        </a>
      ))}
    </nav>
  );
}
