import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToString } from "react-dom/server";
import { Badge } from "../src/Badge.js";

test("Badge renders through react-dom/server", () => {
  const html = renderToString(createElement(Badge, { label: "clicks", count: 3 }));
  assert.match(html, /clicks: 3/);
});
