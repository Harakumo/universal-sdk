import { createElement as h } from "react";
import { format } from "date-fns";

// Written without JSX so Node's built-in test runner can import it directly.
export function Stamp({ label, date }) {
  return h("span", { className: "stamp" }, `${label} · ${format(date, "yyyy-MM-dd")}`);
}
