import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToString } from "react-dom/server";
import { Stamp } from "../src/Stamp.js";

test("Stamp formats dates with date-fns", () => {
  const html = renderToString(createElement(Stamp, { label: "report", date: new Date(2026, 10, 25) }));
  assert.match(html, /report · 2026-11-25/);
});
