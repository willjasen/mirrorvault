// Provisioning uses Node's crypto/HTTPS APIs; all workflow assertions run in Rust.
import { spawn } from "node:child_process";
import { createCipheriv, createHmac, pbkdf2Sync, randomBytes } from "node:crypto";
import { writeFileSync, mkdirSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { createInterface } from "node:readline";
import selfsigned from "/usr/local/lib/node_modules/selfsigned/index.js";

const url = "https://localhost:8443";
const testProgress = new Map([
  ["fixtures", "Preparing synthetic KeePass fixtures."],
  ["dry-run", "Checking dry-run history and attachment summaries."],
  ["supported-passkey", "Importing and checking a supported passkey."],
  ["unsupported-passkey", "Checking unsupported passkey rejection and destination preservation."],
  ["import", "Importing KeePass entries into Vaultwarden."],
  ["attachment-refusal", "Checking attachment-upload refusal and destination preservation."],
  ["attachment-recovery", "Uploading and checking a synthetic attachment."],
  ["reverse-empty", "Checking reverse backup with an empty destination."],
  ["reverse-populated", "Checking reverse backup with a populated destination."],
]);
let proxy;
let activeChild;
const proxySockets = new Set();

async function command(program, args, env = process.env, test = false) {
  return await new Promise((resolve, reject) => {
    const child = spawn(program, args, { env, stdio: ["ignore", "pipe", "pipe"] });
    activeChild = child;
    const stdout = [];
    const timeout = setTimeout(() => child.kill("SIGKILL"), test ? 600000 : 120000);
    if (test) {
      createInterface({ input: child.stdout }).on("line", (line) => {
        for (const [phase, message] of testProgress) {
          if (line.endsWith(`ROUNDTRIP_PROGRESS:${phase}`)) {
            console.log(message);
            break;
          }
        }
      });
    } else {
      child.stdout.on("data", (data) => stdout.push(data));
    }
    // Only the test's source location is safe to show from panic diagnostics.
    if (test) {
      createInterface({ input: child.stderr }).on("line", (line) => {
        const location = line.match(/^thread '.*' panicked at tests\/live_round_trip\.rs:(\d+):(\d+):/);
        if (location) console.error(`Rust test failed at tests/live_round_trip.rs:${location[1]}:${location[2]}`);
      });
    } else {
      child.stderr.resume();
    }
    child.on("error", (error) => {
      clearTimeout(timeout);
      reject(error);
    });
    child.on("close", (code) => {
      clearTimeout(timeout);
      activeChild = undefined;
      const output = Buffer.concat(stdout).toString();
      if (code !== 0) {
        reject(new Error(`${program} failed (exit ${code})`));
      } else resolve(output);
    });
  });
}

async function waitForVaultwarden() {
  for (let attempt = 0; attempt < 90; attempt++) {
    try {
      const response = await fetch("http://127.0.0.1:8080/alive", {
        signal: AbortSignal.timeout(1000),
      });
      if (response.ok) return;
    } catch (error) {
      if (!(error instanceof TypeError) && error.name !== "TimeoutError") throw error;
    }
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  throw new Error("Vaultwarden did not become ready within 90 seconds");
}

async function setupTLS() {
  const { private: privateKey, cert: certificate } = await selfsigned.generate([
    { name: "commonName", value: "localhost" },
  ], {
    days: 1, keySize: 2048, algorithm: "sha256",
    extensions: [
      { name: "basicConstraints", cA: false },
      { name: "keyUsage", digitalSignature: true, keyEncipherment: true },
      { name: "extKeyUsage", serverAuth: true },
      { name: "subjectAltName", altNames: [
        { type: 2, value: "localhost" }, { type: 7, ip: "127.0.0.1" },
      ] },
    ],
  });
  // Only the public certificate is written to the trust store.
  writeFileSync("/usr/local/share/ca-certificates/roundtrip.crt", certificate);
  await command("update-ca-certificates", []);
  proxy = https.createServer({ key: privateKey, cert: certificate }, (req, res) => {
    const upstream = http.request({
      hostname: "127.0.0.1", port: 8080, path: req.url,
      method: req.method, headers: req.headers, agent: false,
    }, (response) => {
      res.writeHead(response.statusCode, response.headers);
      response.pipe(res);
    });
    upstream.on("error", () => {
      res.writeHead(502);
      res.end();
    });
    req.on("aborted", () => upstream.destroy());
    req.pipe(upstream);
  });
  proxy.on("connection", (socket) => {
    proxySockets.add(socket);
    socket.once("close", () => proxySockets.delete(socket));
  });
  await new Promise((resolve, reject) => {
    proxy.once("error", reject);
    proxy.listen(8443, "127.0.0.1", resolve);
  });
  return certificate;
}

async function closeProxy() {
  if (!proxy?.listening) return;
  const server = proxy;
  const closed = new Promise((resolve) => server.close(resolve));
  server.closeAllConnections();
  for (const socket of proxySockets) socket.destroy();
  await closed;
  proxy = undefined;
}

async function register(certificate, email, password) {
  const iterations = 600000;
  const masterKey = pbkdf2Sync(password, email, iterations, 32, "sha256");
  const masterPasswordHash = pbkdf2Sync(masterKey, password, 1, 32, "sha256").toString("base64");
  // Bitwarden stretches the master key with HKDF-Expand (not HKDF-Extract).
  const expand = (info) => createHmac("sha256", masterKey)
    .update(Buffer.concat([Buffer.from(info), Buffer.from([1])])).digest();
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-cbc", expand("enc"), iv);
  const encrypted = Buffer.concat([cipher.update(randomBytes(64)), cipher.final()]);
  const mac = createHmac("sha256", expand("mac")).update(iv).update(encrypted).digest();
  const key = `2.${iv.toString("base64")}|${encrypted.toString("base64")}|${mac.toString("base64")}`;
  const payload = JSON.stringify({
    email, name: "Disposable roundtrip account", masterPasswordHash, key,
    kdf: 0, kdfIterations: iterations,
  });
  await new Promise((resolve, reject) => {
    const request = https.request(`${url}/api/accounts/register`, {
      method: "POST", ca: certificate,
      headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) },
    }, (response) => {
      response.resume();
      response.on("end", () => {
        if (response.statusCode === 200) resolve();
        else reject(new Error(`Disposable account registration failed (HTTP ${response.statusCode})`));
      });
    });
    request.on("error", reject);
    request.end(payload);
  });
}

async function main() {
  mkdirSync("/work/bw", { mode: 0o700 });
  console.log("Waiting for disposable Vaultwarden.");
  await waitForVaultwarden();
  console.log("Configuring local TLS.");
  const certificate = await setupTLS();
  const email = `roundtrip-${randomBytes(8).toString("hex")}@example.invalid`;
  const password = randomBytes(32).toString("base64url");
  console.log("Registering disposable account.");
  await register(certificate, email, password);
  const env = {
    ...process.env, BW_PASSWORD: password,
    NODE_EXTRA_CA_CERTS: "/usr/local/share/ca-certificates/roundtrip.crt",
  };
  console.log("Configuring and authenticating Bitwarden CLI.");
  await command("bw", ["config", "server", url], env);
  const session = (await command("bw", [
    "login", email, "--passwordenv", "BW_PASSWORD", "--raw",
  ], env)).trim();
  if (!session) throw new Error("Bitwarden login returned no session");
  console.log("Disposable Vaultwarden ready; running Rust bidirectional test.");
  const testEnv = {
    ...env, BW_SESSION: session, BW_CLI: "bw", VAULTWARDEN_TEST_URL: url,
    MIRRORVAULT_TEST_BINARY: "/usr/local/bin/mirrorvault",
  };
  delete testEnv.BW_PASSWORD;
  await command("live-round-trip", ["--ignored", "--exact", "--nocapture",
    "rust_live_round_trip_maps_folders_and_preserves_destinations_with_fail_closed_attachments"], testEnv, true);
  console.log("PASS: login/folder import, dry-run summaries, fail-closed attachment upload, reverse attachment recovery/backups, destination preservation, and passkey checks.");
}

for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => {
    activeChild?.kill(signal);
    proxy?.closeAllConnections();
    proxy?.close();
    process.exit(128 + (signal === "SIGINT" ? 2 : 15));
  });
}

try {
  await main();
} catch (error) {
  console.error(`Docker roundtrip failed: ${error.message}`);
  process.exitCode = 1;
} finally {
  await closeProxy();
}
