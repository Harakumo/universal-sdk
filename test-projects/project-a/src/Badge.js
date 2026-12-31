import { createElement as h } from "react";

// Written without JSX so Node's built-in test runner can import it directly.
export function Badge({ label, count = 0 }) {
  return h("span", { className: "badge" }, `${label}: ${count}`);
}
