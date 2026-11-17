import { expect, test } from "@playwright/test";
import path from "node:path";
import { fileURLToPath } from "node:url";

const webuiDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const nodes = Array.from({ length: 5 }, (_, index) => ({
  node: {
    node_id: `node-${index + 1}-0123456789abcdef`,
    hostname: `example-node-91b35${index + 1}`,
    vpn_ip: `10.250.0.${index + 1}`,
    role: index < 2 ? "edge" : "worker",
    tags: index < 3 ? ["kubernetes-control-plane"] : ["kubernetes-worker"],
    routes: [],
    registered_at: "2026-08-04T06:00:00Z",
  },
  health: {
    state: "healthy",
    last_seen_at: "2026-08-04T07:00:00Z",
  },
  connectivity_state: index < 2 ? "public" : "private",
  public_ips: index < 2 ? [`163.220.236.${51 + index}`] : [],
}));

const paths = nodes.flatMap((local, localIndex) =>
  nodes
    .filter((_, remoteIndex) => remoteIndex !== localIndex)
    .map((remote, remoteIndex) => ({
      local_node_id: local.node.node_id,
      remote_node_id: remote.node.node_id,
      selected_state: remoteIndex % 2 === 0 ? "DirectNatTraversal" : "Relay",
      relay_node_id: remoteIndex % 2 === 0 ? null : nodes[0].node.node_id,
      score: 100 - remoteIndex,
      pinned: false,
      updated_at: "2026-08-04T07:00:00Z",
    })),
);

const policy = {
  allow_relay_fallback: true,
  overlay_block_size: 4,
  overlay_max_degree: 4,
  overlay_direct_shortcut_limit: 0,
  overlay_on_demand_peer_limit: 4,
  acl_rules: [],
};

const topology = {
  node_count: 5,
  group_count: 3,
  level_count: 2,
  edge_count: 5,
  max_observed_degree: 4,
  diameter_lower_bound: 3,
  fanout: 4,
  max_degree: 4,
  direct_shortcut_limit: 0,
  on_demand_peer_limit: 4,
  topology_epoch: 12,
  groups: [
    {
      group_id: "root",
      depth: 0,
      leaf: false,
      node_ids: [],
      child_group_ids: ["leaf-a", "leaf-b"],
      representatives: [{ node_id: nodes[0].node.node_id, role: "primary" }],
    },
    {
      group_id: "leaf-a",
      parent_group_id: "root",
      depth: 1,
      leaf: true,
      node_ids: nodes.slice(0, 3).map((entry) => entry.node.node_id),
      child_group_ids: [],
      representatives: [{ node_id: nodes[0].node.node_id, role: "primary" }],
    },
    {
      group_id: "leaf-b",
      parent_group_id: "root",
      depth: 1,
      leaf: true,
      node_ids: nodes.slice(3).map((entry) => entry.node.node_id),
      child_group_ids: [],
      representatives: [{ node_id: nodes[3].node.node_id, role: "primary" }],
    },
  ],
  nodes: nodes.map((entry, index) => ({
    node_id: entry.node.node_id,
    hostname: entry.node.hostname,
    vpn_ip: entry.node.vpn_ip,
    leaf_group_id: index < 3 ? "leaf-a" : "leaf-b",
  })),
  edges: nodes.map((entry, index) => ({
    source: entry.node.node_id,
    target: nodes[(index + 1) % nodes.length].node.node_id,
    placements: [{ kind: "leaf_cycle" }],
    observed_status: "connected",
    last_observed_at: "2026-08-04T07:00:00Z",
    observed_cost_us: index === 0 ? 26000 : null,
  })),
};

const overview = {
  cluster_id: "cloudscape-e2e",
  nodes,
  paths,
  cluster_policy: policy,
  service_directory: { instances: [] },
  metrics: {
    node_count: 5,
    healthy_node_count: 5,
    path_count: paths.length,
    stale_path_count: 0,
    active_control_plane_count: 3,
    active_signal_count: 3,
    active_stun_count: 3,
    active_relay_count: 3,
    active_web_ui_count: 3,
    ha_ready: true,
  },
};

async function installMockBackend(page, { localities } = {}) {
  const localOverview = JSON.parse(JSON.stringify(overview));
  if (localities) localOverview.cluster_policy.overlay_node_localities = localities;
  const localTopology = JSON.parse(JSON.stringify(topology));
  await page.addInitScript(() => {
    sessionStorage.setItem("heteronetwork_operator_token", "e2e-operator-token");
  });
  await page.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    const assets = {
      "/ui/": ["index.html", "text/html; charset=utf-8"],
      "/ui/auth/wait": ["auth-wait.html", "text/html; charset=utf-8"],
      "/ui/app.js": ["app.js", "text/javascript; charset=utf-8"],
      "/ui/styles.css": ["styles.css", "text/css; charset=utf-8"],
      "/ui/theme.js": ["theme.js", "text/javascript; charset=utf-8"],
      "/ui/vendor/mermaid.min.js": [
        "vendor/mermaid.min.js",
        "text/javascript; charset=utf-8",
      ],
      "/ui/fonts/noto-sans-jp-ui.ttf": ["noto-sans-jp-ui.ttf", "font/ttf"],
    };
    if (assets[url.pathname]) {
      const [asset, contentType] = assets[url.pathname];
      await route.fulfill({ path: path.join(webuiDir, asset), contentType });
      return;
    }
    const displayNameMatch = url.pathname.match(
      /^\/v1\/admin\/nodes\/([^/]+)\/display-name$/,
    );
    if (displayNameMatch && route.request().method() === "PUT") {
      const nodeId = decodeURIComponent(displayNameMatch[1]);
      const request = route.request().postDataJSON();
      const entry = localOverview.nodes.find((candidate) => candidate.node.node_id === nodeId);
      if (!entry) {
        await route.fulfill({ status: 404, json: { error: "node not found" } });
        return;
      }
      entry.node.display_name = request.display_name || null;
      const topologyNode = localTopology.nodes.find((candidate) => candidate.node_id === nodeId);
      if (topologyNode) topologyNode.display_name = request.display_name || null;
      await route.fulfill({ json: entry.node });
      return;
    }
    if (url.pathname === "/v1/admin/policy" && route.request().method() === "PUT") {
      localOverview.cluster_policy = route.request().postDataJSON().cluster_policy;
      await route.fulfill({ json: { cluster_policy: localOverview.cluster_policy } });
      return;
    }
    const responses = {
      "/ui/config": {
        auth_enabled: false,
        operator_token_enabled: true,
        local_agent: false,
        node_enrollment_enabled: true,
        client_enrollment_enabled: true,
      },
      "/v1/admin/overview": localOverview,
      "/v1/admin/keycloak-placement": {
        desired_replicas: 5,
        replicas: nodes.slice(0, 5).map((entry) => ({
          node_id: entry.node.node_id,
          ready: true,
        })),
      },
      "/v1/admin/topology": localTopology,
      "/v1/admin/policy": { cluster_policy: localOverview.cluster_policy },
    };
    if (responses[url.pathname]) {
      await route.fulfill({ json: responses[url.pathname] });
      return;
    }
    await route.fulfill({ status: 404, body: "not found" });
  });
}

function deferred() {
  let resolve;
  const promise = new Promise((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

async function installDelayedLoginBackend(page, options = {}) {
  await page.context().route("**/*", async (route) => {
    const url = new URL(route.request().url());
    const assets = {
      "/ui/": ["index.html", "text/html; charset=utf-8"],
      "/ui/auth/wait": ["auth-wait.html", "text/html; charset=utf-8"],
      "/ui/app.js": ["app.js", "text/javascript; charset=utf-8"],
      "/ui/styles.css": ["styles.css", "text/css; charset=utf-8"],
      "/ui/theme.js": ["theme.js", "text/javascript; charset=utf-8"],
      "/ui/vendor/mermaid.min.js": [
        "vendor/mermaid.min.js",
        "text/javascript; charset=utf-8",
      ],
      "/ui/fonts/noto-sans-jp-ui.ttf": ["noto-sans-jp-ui.ttf", "font/ttf"],
    };
    if (assets[url.pathname]) {
      if (url.pathname === "/ui/app.js" && options.appGate) {
        options.appGate.started.resolve();
        await options.appGate.release.promise;
      }
      const [asset, contentType] = assets[url.pathname];
      await route.fulfill({ path: path.join(webuiDir, asset), contentType });
      return;
    }
    if (url.pathname === "/ui/config") {
      options.configStarted?.resolve();
      if (options.configGate) await options.configGate.promise;
      await route.fulfill({
        json: {
          auth_enabled: true,
          operator_token_enabled: true,
          provider: "keycloak",
          device_login_endpoint: "/v1/web-ui/auth/device",
          device_login_poll_endpoint: "/v1/web-ui/auth/device/poll",
        },
      });
      return;
    }
    if (url.pathname === "/v1/web-ui/auth/device") {
      options.deviceStarted?.resolve();
      await new Promise((resolve) => setTimeout(resolve, options.deviceDelayMs ?? 5_000));
      await route.fulfill({ status: 503, json: { error: "test completed" } });
      return;
    }
    await route.fulfill({ status: 404, body: "not found" });
  });
}

test("node enrollment submits distinct local and public ports", async ({ page }) => {
  await installMockBackend(page);
  const submissions = [];
  await page.route("**/v1/admin/enrollment", async (route) => {
    submissions.push(route.request().postDataJSON());
    await route.fulfill({ json: {
      install_command: "sudo sh install.sh --relay-listen-port 30101 --relay-public-port 40101",
      install_script: "#!/bin/sh\nexit 0\n", max_uses: 1, architecture: "linux-amd64",
      expires_at: "2026-11-01T00:00:00Z", token: {},
    } });
  });
  await page.goto("/ui/#/enrollment");
  const url = page.getByLabel("公開接続先URLを追加", { exact: true });
  await url.fill("https://vpn.example.test");
  await url.press("Enter");
  await url.fill("tcp://vpn.example.test:51820");
  await url.press("Enter");
  await page.getByText("ポート設定", { exact: true }).click();
  await page.getByLabel("WireGuard (UDP) 待ち受けポート", { exact: true }).fill("30100");
  await page.getByLabel("WireGuard (UDP) 公開ポート", { exact: true }).fill("40100");
  await page.getByLabel("Relay (UDP) 待ち受けポート", { exact: true }).fill("30101");
  await page.getByLabel("Relay (UDP) 公開ポート", { exact: true }).fill("40101");
  await page.getByLabel("STUN (UDP) 待ち受けポート", { exact: true }).fill("30102");
  await page.getByLabel("STUN (UDP) 公開ポート", { exact: true }).fill("40102");
  await page.getByLabel("HTTPS (TCP) 待ち受けポート", { exact: true }).fill("8443");
  await page.getByLabel("HTTPS (TCP) 公開ポート", { exact: true }).fill("9443");
  await page.getByRole("button", { name: "インストールコマンドを生成", exact: true }).click();
  await expect(page.getByText("sudo sh install.sh --relay-listen-port 30101 --relay-public-port 40101")).toBeVisible();
  expect(submissions).toHaveLength(1);
  expect(submissions[0].public_transport_urls).toEqual(["https://vpn.example.test", "tcp://vpn.example.test:51820"]);
  expect(submissions[0].ports).toEqual({
    wireguard_listen_port: 30100, wireguard_public_port: 40100,
    relay_listen_port: 30101, relay_public_port: 40101,
    stun_listen_port: 30102, stun_public_port: 40102,
    https_listen_port: 8443, https_public_port: 9443,
  });
  await page.getByLabel("Relay (UDP) 待ち受けポート", { exact: true }).fill("65536");
  await page.getByRole("button", { name: "インストールコマンドを生成", exact: true }).click();
  await expect(page.getByText("ポート番号は1から65535の整数で指定してください。").first()).toBeVisible();
  expect(submissions).toHaveLength(1);
});

test("login action works before the full application bundle is available", async ({ page }) => {
  const appGate = { started: deferred(), release: deferred() };
  const deviceStarted = deferred();
  await installDelayedLoginBackend(page, { appGate, deviceStarted, deviceDelayMs: 0 });

  try {
    const openedAt = Date.now();
    await page.goto("/ui/", { waitUntil: "domcontentloaded", timeout: 3_000 });
    await appGate.started.promise;

    const earlyLogin = page.locator("#hn-login-bootstrap");
    await expect(earlyLogin).toBeVisible({ timeout: Math.max(1, 3_000 - (Date.now() - openedAt)) });
    expect(Date.now() - openedAt).toBeLessThan(3_000);
    const popupPromise = page.waitForEvent("popup");
    await earlyLogin.getByRole("button", { name: "Keycloakでログイン" }).click();
    const popup = await popupPromise;
    await expect(popup).toHaveURL(/\/ui\/auth\/wait$/);

    appGate.release.resolve();
    await deviceStarted.promise;
    await popup.close();
  } finally {
    appGate.release.resolve();
  }
});

test("disabled login shell renders while configuration is still loading", async ({ page }) => {
  const appGate = { started: deferred(), release: deferred() };
  const configStarted = deferred();
  const configGate = deferred();
  await installDelayedLoginBackend(page, { appGate, configStarted, configGate });

  try {
    const openedAt = Date.now();
    await page.goto("/ui/", { waitUntil: "domcontentloaded", timeout: 3_000 });
    await Promise.all([appGate.started.promise, configStarted.promise]);
    const earlyLogin = page.locator("#hn-login-bootstrap");
    await expect(earlyLogin).toBeVisible({ timeout: Math.max(1, 3_000 - (Date.now() - openedAt)) });
    await expect(earlyLogin.getByRole("button", { name: "Keycloakでログイン" })).toBeDisabled();
    expect(Date.now() - openedAt).toBeLessThan(3_000);

    configGate.resolve();
    await expect(earlyLogin.getByRole("button", { name: "Keycloakでログイン" })).toBeEnabled();
  } finally {
    configGate.resolve();
    appGate.release.resolve();
  }
});

test("early login action stays hidden when the tab already has a session", async ({ page }) => {
  const appGate = { started: deferred(), release: deferred() };
  await page.addInitScript(() => {
    sessionStorage.setItem("heteronetwork_operator_token", "existing-session");
  });
  await installDelayedLoginBackend(page, { appGate });

  try {
    const configured = page.waitForResponse((response) => (
      new URL(response.url()).pathname === "/ui/config" && response.status() === 200
    ));
    await page.goto("/ui/", { waitUntil: "domcontentloaded" });
    await configured;
    await expect(page.locator("#hn-login-bootstrap")).toBeHidden();
  } finally {
    appGate.release.resolve();
  }
});

test("device login shows a local waiting page before Keycloak responds", async ({ page }) => {
  await installDelayedLoginBackend(page);
  await page.goto("/ui/");

  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  await expect(page.getByText("オペレータートークン")).toHaveCount(0);
  const popupPromise = page.waitForEvent("popup");
  await page.getByRole("button", { name: "Keycloakでログイン" }).click();
  const popup = await popupPromise;

  await expect(popup).toHaveURL(/\/ui\/auth\/wait$/);
  await expect(popup.getByRole("heading", { name: "Keycloakに接続しています" })).toBeVisible();
  await popup.close();
});

test("HeteroNetwork console renders overview and hierarchical topology", async ({ page }, testInfo) => {
  const pageErrors = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));
  await page.addInitScript(() => localStorage.setItem("heteronetwork_theme", "light"));
  await installMockBackend(page);
  await page.goto("/ui/");

  await expect(page.getByRole("heading", { name: "ネットワーク概要" })).toBeVisible();
  await expect(page.getByText("5台が正常")).toBeVisible();
  await expect(page.getByRole("link", { name: "Argo CD" })).toHaveAttribute(
    "href",
    "http://argocd.heteronetwork.internal:8088",
  );
  await expect(page.getByRole("link", { name: "Grafana" })).toHaveAttribute(
    "href",
    "http://grafana.heteronetwork.internal:13000",
  );
  await expect(page.getByRole("link", { name: "Prometheus" })).toHaveAttribute(
    "href",
    "http://prometheus.heteronetwork.internal:9090",
  );
  await expect(page.getByRole("link", { name: "HeteroCloud 所有者" })).toHaveAttribute(
    "href",
    "http://owner.heteronetwork.internal:21443",
  );
  await expect(page.getByRole("table").last().getByRole("row")).toHaveCount(6);

  await page.getByText("ノード", { exact: true }).first().click();
  await expect(page.getByRole("heading", { name: "ノード", exact: true })).toBeVisible();
  await expect(page.getByText("example-node-b78a3", { exact: true })).toBeVisible();
  await expect(page.getByText("192.0.2.51", { exact: true })).toBeVisible();

  await page.getByText("オーバーレイトポロジー", { exact: true }).first().click();
  await expect(page.getByRole("heading", { name: "オーバーレイトポロジー" })).toBeVisible();
  await expect(page.locator(".topology-diagram svg")).toHaveCount(1);
  await expect(page.locator(".topology-diagram svg")).toContainText("example-node-b78a3");
  await expect(page.locator(".topology-diagram path.flowchart-link").first()).toHaveCSS("stroke", "rgb(82, 82, 82)");
  await page.screenshot({path:testInfo.outputPath("topology-monochrome.png"), fullPage:true});
  await page.getByRole("button", {name:"ダークモードに切り替え"}).click();
  await expect(page.locator(".topology-diagram path.flowchart-link").first()).toHaveCSS("stroke", "rgb(212, 212, 212)");
  await expect(page.locator(".topology-diagram .nodeLabel p").first()).toHaveCSS("color", "rgb(23, 23, 23)");
  await page.screenshot({path:testInfo.outputPath("topology-accent-dark.png"), fullPage:true});
  expect(pageErrors).toEqual([]);
});

test("operators can configure node locality and see measured path cost", async ({ page }) => {
  await installMockBackend(page, { localities: { [nodes[0].node.node_id]: { network: "uplink-a" } } });
  await page.goto("/ui/#/topology");
  await expect(page.getByRole("heading", { name: "オーバーレイトポロジー" })).toBeVisible();
  await expect(page.getByText("uplink-a")).toBeVisible();
  await page.getByRole("tab", { name: "接続" }).click();
  await expect(page.getByRole("cell", { name: "26 ms相当" })).toBeVisible();
  await page.getByLabel("リージョン").first().fill("INVALID!");
  await page.getByRole("button", { name: "設定を保存" }).click();
  await expect(page.getByText("リージョン・ゾーン・回線は英小文字・数字・ハイフンで指定してください。")).toBeVisible();
  await page.getByLabel("リージョン").first().fill("east");
  await page.getByLabel("ゾーン").first().fill("site-a");
  const saved = page.waitForRequest((request) => request.url().includes("/v1/admin/policy") && request.method() === "PUT");
  await page.getByRole("button", { name: "設定を保存" }).click();
  const request = await saved;
  expect(request.postDataJSON().cluster_policy.overlay_node_localities[nodes[0].node.node_id])
    .toEqual({ region: "east", zone: "site-a", network: "uplink-a" });
  await expect(page.getByText("階層設定を保存しました。")).toBeVisible();
});

test("transport panel shows HTTP fallback, failures and stale reports", async ({ page }) => {
  await installMockBackend(page);
  await page.route("**/v1/admin/transports?*", async (route) => {
    await route.fulfill({ json: { items: [{ node_id: nodes[0].node.node_id, observed_at: new Date().toISOString(), snapshot: { connections: [{
      peer: nodes[1].node.node_id, direction: "outgoing", transport: "https", phase: "connected", endpoint: "https://vpn.example.test/v1/tunnels/wireguard/open", resolved_endpoint: "8.8.8.8:443",
      tx_bytes: 1048576, rx_bytes: 2097152, switches: 2, reconnects: 1, fallback_reason: "udp_probe_timeout", failures: { https_unavailable: 1 }, updated_at: new Date().toISOString(),
    }, { peer: nodes[3].node.node_id, direction:"outgoing",transport:"tcp",phase:"connected",endpoint:"tcp://8.8.8.8:51820",tx_bytes:4096,rx_bytes:8192,switches:1,reconnects:0,updated_at:new Date().toISOString() }] } }], unreported: [nodes[2].node.node_id], http_mesh: [{ node_id:nodes[0].node.node_id, sent_bytes:3145728, received_bytes:4194304, pending_bytes:1024, pending_batches:2, last_poll_at:new Date().toISOString() }], next_cursor: null } });
  });
  await page.goto("/ui/#/transports");
  await expect(page.getByRole("heading", { name: "通信方式", exact: true })).toBeVisible();
  await expect(page.getByRole("cell", { name: "HTTPS / TCP", exact: true })).toBeVisible();
  await expect(page.getByRole("cell", { name: "https://vpn.example.test/v1/tunnels/wireguard/open", exact: true })).toBeVisible();
  await expect(page.getByRole("cell", { name: "8.8.8.8:443", exact: true })).toBeVisible();
  await expect(page.getByRole("cell", { name: "TCP", exact:true })).toBeVisible();
  await expect(page.getByRole("cell", { name: "1 MiB / 2 MiB", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: /^HTTPメッシュ/ })).toBeVisible();
  await expect(page.getByRole("cell", { name: "3 MiB / 4 MiB", exact:true })).toBeVisible();
  await expect(page.getByRole("cell", { name: "0 MiB / 2 バッチ", exact:true })).toBeVisible();
  await expect(page.getByText("UDP応答なし", { exact: true })).toBeVisible();
  await expect(page.getByText("HTTPS接続失敗: 1", { exact: true })).toBeVisible();
  await expect(page.getByText("未報告・更新停止", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "次のノード" })).toBeDisabled();
});

test("HeteroNetwork console remains operable on a mobile viewport", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await installMockBackend(page);
  await page.goto("/ui/#/topology");

  await expect(page.getByRole("heading", { name: "オーバーレイトポロジー" })).toBeVisible();
  await expect(page.locator(".topology-diagram svg")).toHaveCount(1);
  const content = page.locator("main").first();
  await expect(content).toBeVisible();
  const bounds = await content.boundingBox();
  expect(bounds?.x ?? -1).toBeGreaterThanOrEqual(0);
  expect((bounds?.x ?? 0) + (bounds?.width ?? 0)).toBeLessThanOrEqual(390);
});

test("node display names can be changed without replacing the OS hostname", async ({ page }) => {
  await installMockBackend(page);
  await page.goto("/ui/#/nodes");

  await page.getByRole("button", { name: "example-node-b78a3" }).click();
  const dialog = page.getByRole("dialog", { name: "ノード詳細" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "ノード名を変更" }).click();
  await dialog.getByRole("textbox", { name: "ノード名" }).fill("example-node-8aaad");
  await dialog.getByRole("button", { name: "保存" }).click();

  await expect(dialog.getByText("example-node-8aaad", { exact: true })).toBeVisible();
  await expect(dialog.getByText("example-node-b78a3", { exact: true })).toBeVisible();
});

test("ACL rules can be edited as individual values and saved", async ({ page }) => {
  await installMockBackend(page);
  let saved;
  await page.route("**/v1/admin/policy", async route => {
    if (route.request().method() === "PUT") {
      saved = route.request().postDataJSON().cluster_policy;
      await route.fulfill({ json: { cluster_policy: saved } });
    } else await route.fulfill({ json: { cluster_policy: policy } });
  });
  await page.goto("/ui/#/acl");
  await page.getByRole("button", { name: "ルールを追加" }).click();
  await expect(page.getByRole("combobox", { name: "アクション" })).toHaveCSS("background-image", /linear-gradient/);
  const roles = page.getByRole("textbox", { name: "送信元ロールを追加" }).last();
  await roles.fill("ui-e2e-unsaved");
  await roles.press("Enter");
  await expect(page.getByText("ui-e2e-unsaved", { exact: true })).toBeVisible();
  await page.getByLabel("送信元タグを追加").fill("trusted");
  await page.getByLabel("送信元タグを追加").press("Enter");
  await page.getByLabel("宛先タグを追加").fill("database");
  await page.getByLabel("宛先タグを追加").press("Enter");
  await page.getByLabel("ルート (CIDR)を追加").fill("10.1.0.0/16");
  await page.getByLabel("ルート (CIDR)を追加").press("Enter");
  await page.getByRole("combobox", { name: "プロトコル" }).selectOption("tcp");
  await page.getByRole("button", { name: "ポリシーを保存" }).click();
  await expect.poll(() => saved?.acl_rules?.length).toBe(1);
  expect(saved.acl_rules[0]).toMatchObject({id:"rule-1",action:"allow",protocol:"tcp",from_roles:["ui-e2e-unsaved"],from_tags:["trusted"],to_tags:["database"],routes:["10.1.0.0/16"]});
  await expect(page.getByText("ポリシーを保存しました。")).toBeVisible();
});

async function expectRestrainedTheme(page) {
  const palette = await page.evaluate(() => {
    const probe = document.createElement("span");
    document.body.append(probe);
    const names = ["primary", "primary-content", "success", "warning", "error", "base-100", "base-200", "base-content"];
    const values = Object.fromEntries(names.map((name) => {
      probe.style.color = `var(--color-${name})`;
      return [name, getComputedStyle(probe).color];
    }));
    probe.remove();
    return values;
  });
  const rgb = (name) => {
    const match = /^rgb\((\d+), (\d+), (\d+)\)$/.exec(palette[name]);
    expect(match, `Expected an RGB theme color for ${name}: ${palette[name]}`).not.toBeNull();
    return match.slice(1).map(Number);
  };
  const contrast = (a, b) => {
    const luminance = (color) => color.map((v) => {
      const c = v / 255;
      return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    }).reduce((sum, c, i) => sum + c * [0.2126, 0.7152, 0.0722][i], 0);
    const [lower, upper] = [luminance(a), luminance(b)].sort((x, y) => x - y);
    return (upper + 0.05) / (lower + 0.05);
  };
  for (const name of ["base-100", "base-200", "base-content"]) {
    const [r, g, b] = rgb(name);
    expect(r).toBe(g);
    expect(g).toBe(b);
  }
  const [r, g, b] = rgb("primary");
  expect(b).toBeGreaterThan(r);
  expect(b).toBeGreaterThan(g);
  expect(contrast(rgb("primary"), rgb("primary-content"))).toBeGreaterThanOrEqual(4.5);
  for (const name of ["success", "warning", "error"]) {
    expect(contrast(rgb(name), rgb("base-100"))).toBeGreaterThanOrEqual(4.5);
  }
  expect(new Set([palette.success, palette.warning, palette.error]).size).toBe(3);
}

test("restrained accent theme changes persist without hiding navigation", async ({ page }, testInfo) => {
  await installMockBackend(page);
  await page.addInitScript(() => { if (!localStorage.getItem("heteronetwork_theme")) localStorage.setItem("heteronetwork_theme", "light"); });
  await page.goto("/ui/#/nodes");
  await expect(page.getByRole("heading", {name:"ノード",exact:true})).toBeVisible();
  await expectRestrainedTheme(page);
  await expect(page.locator(".ui-layout__sidebar")).toHaveCSS("background-color", "rgb(255, 255, 255)");
  await page.screenshot({path:testInfo.outputPath("accent-light.png"), fullPage:true});
  await page.getByRole("button", {name:"ダークモードに切り替え"}).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expectRestrainedTheme(page);
  await expect(page.locator(".ui-layout__sidebar")).toHaveCSS("background-color", "rgb(23, 23, 23)");
  await page.screenshot({path:testInfo.outputPath("accent-dark.png"), fullPage:true});
  await expect(page.getByRole("heading", {name:"ノード",exact:true})).toBeVisible();
  expect(await page.evaluate(() => localStorage.getItem("heteronetwork_theme"))).toBe("dark");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
});
