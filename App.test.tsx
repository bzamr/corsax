// The Rust root tested from TypeScript: `nsh test` runs this file in a
// headless runner it builds with the crate, and `open(".")` starts the
// root (`nsh.json` "root"). Off a desktop OS the shell runs its
// deterministic mock backend, so no plugin process, socket, or netd is
// touched here.
import { expect, open, test } from "nsh/test";

test("power connects and disconnects", async () => {
  const app = await open(".");
  await app.waitFor("Disconnected");
  await app.press("label:Power");
  await app.waitFor("Connected");
  expect(app.texts().some((text) => text.includes("203.0.113.7"))).toBe(true);
  expect(app.texts().some((text) => text.includes("RX"))).toBe(true);
  await app.waitFor("976.6 KiB/s");
  expect(app.texts().some((text) => text.includes("Proxy 127.0.0.1:1080"))).toBe(true);
  await app.press("label:Power");
  await app.waitFor("Disconnected");
});

test("theme cycle, appearance toggle, and radius", async () => {
  const app = await open(".");
  await app.waitFor("Twilight · Exit —");
  await app.press("label:Cycle theme");
  await app.waitFor("Catppuccin Mocha · Exit —");
  await app.press("label:Toggle appearance");

  await app.press("label:Settings");
  await app.waitFor("Corner radius");
  await app.waitFor("Light");
  await app.press("label:Radius larger");
  await app.waitFor("10 pt");
  await app.press("label:Radius smaller");
  await app.waitFor("8 pt");
  await app.press("label:Theme preset");
  await app.press("Nord");
  await app.waitFor("Nord · Exit —");
});

test("mode switching then connect", async () => {
  const app = await open(".");
  await app.waitFor("Disconnected");
  await app.press("System proxy");
  await app.press("TUN");
  await app.press("label:Power");
  await app.waitFor("Connected");
  await app.press("Logs");
  await app.waitFor("Info mock — connecting 1 hop(s) via Tun");
});

test("plugins verify, add, and remove hops", async () => {
  const app = await open(".");
  await app.press("Plugins");
  await app.waitFor("Bundle (.cxp)");
  await app.press("Verify");
  await app.waitFor("text:geph5: Verified (mock)");
  await app.waitFor("endpoint *");
  await app.press("Add hop");
  expect(app.count("text:Bundle (.cxp)")).toBe(2);
  // The added unnamed hop's sheet Remove, by accessible name, scoped
  // to the Plugins sheet (the strip carries the same name behind it).
  await app.press("label:Plugins >> label:Remove hop (2)");
  expect(app.count("text:Bundle (.cxp)")).toBe(1);
  // Removing the only remaining hop empties the chain.
  await app.press("label:Plugins >> label:Remove hop geph5 (1)");
  await app.waitFor("No hops yet");
  expect(app.count("text:Bundle (.cxp)")).toBe(0);
});

test("hop strip remove button deletes a chip", async () => {
  const app = await open(".");
  expect(app.count("label:Remove hop geph5 (1)")).toBe(1);
  // The strip's add button appends a hop and opens the sheet; close
  // it so the strip buttons are the ones on screen.
  await app.press("label:Add a hop");
  await app.waitFor("Bundle (.cxp)");
  await app.press("label:Close");
  await app.waitFor("label:Remove hop (2)");
  expect(app.count("label:Remove hop (2)")).toBe(1);
  await app.press("label:Remove hop (2)");
  await app.waitUntil(() => app.count("label:Remove hop (2)") === 0);
  expect(app.count("label:Remove hop geph5 (1)")).toBe(1);
});

test("logs filter and clear", async () => {
  const app = await open(".");
  await app.press("Logs");
  await app.waitFor("Info ui — Corsax shell ready (Mock backend)");
  await app.waitFor("text:Filter logs");
  await app.waitUntil(() => app.enabled("text:Filter logs"));
  await app.type("text:Filter logs", "nomatchxyz");
  await app.waitFor("No log lines yet.");
  await app.clear("text:nomatchxyz");
  await app.waitFor("Info ui — Corsax shell ready (Mock backend)");
  await app.press("Clear logs");
  await app.waitFor("No log lines yet.");
});

test("diagnostics run", async () => {
  const app = await open(".");
  await app.press("Diag");
  await app.waitFor("Run diagnostics");
  await app.press("Run diagnostics");
  await app.waitFor("Exit IP: 203.0.113.7 (12 ms, mock)");
});

test("connect without hops shows the error", async () => {
  const app = await open(".");
  await app.press("Plugins");
  await app.waitFor("Bundle (.cxp)");
  await app.press("label:Plugins >> label:Remove hop geph5 (1)");
  await app.waitFor("No hops yet");
  await app.press("label:Close");
  await app.press("label:Power");
  await app.waitFor("Error");
  expect(app.texts().some((text) => text.includes("add at least one hop"))).toBe(true);
});
