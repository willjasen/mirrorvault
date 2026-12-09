// Provisioning and browser authentication use Node; migration assertions run in Rust.
import { spawn } from "node:child_process";
import { createCipheriv, createHash, createHmac, createPublicKey, pbkdf2Sync, randomBytes, verify } from "node:crypto";
import { writeFileSync, mkdirSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { createInterface } from "node:readline";
import selfsigned from "/usr/local/lib/node_modules/selfsigned/index.js";
import puppeteer from "/usr/local/lib/node_modules/puppeteer-core/lib/esm/puppeteer/puppeteer-core.js";

const url = "https://localhost:8443";
const testProgress = new Map([
  ["fixtures", "Preparing synthetic KeePass fixtures."],
  ["dry-run", "Checking dry-run history and attachment summaries."],
  ["supported-passkey", "Importing and checking a supported passkey."],
  ["unsupported-passkey", "Checking unsupported passkey rejection and destination preservation."],
  ["import", "Importing KeePass entries into Vaultwarden."],
  ["attachment-recovery", "Checking preserved attachment names, contents, and KeePass history."],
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

async function authenticateImportedPasskey(env) {
  const output = await command("bw", ["list", "items", "--raw"], env);
  let items;
  try {
    items = JSON.parse(output);
  } catch {
    throw new Error("Bitwarden returned invalid item JSON");
  }
  const matches = items.filter((item) => item.name === "Synthetic supported passkey");
  if (matches.length !== 1 || matches[0].login.fido2Credentials?.length !== 1) {
    throw new Error("Expected one imported synthetic passkey");
  }
  const credential = matches[0].login.fido2Credentials[0];
  if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(credential.credentialId)
      || credential.rpId !== "localhost" || credential.keyAlgorithm !== "ECDSA"
      || credential.keyCurve !== "P-256") {
    throw new Error("Imported passkey has unexpected authentication metadata");
  }
  const credentialId = Buffer.from(credential.credentialId.replaceAll("-", ""), "hex");
  const userHandle = Buffer.from(credential.userHandle, "base64url");
  const expectedUserHandle = Buffer.from(
    "aTFtdmFnOHYtS2dxVEJ0by1rSFpLWGg0enlTVC1iUVJReDZ5czJXa3c2aw", "base64url");
  if (!userHandle.equals(expectedUserHandle)) throw new Error("Imported user handle changed");

  // This public key belongs to the synthetic KeePass fixture, not the imported key.
  const publicKey = createPublicKey({
    key: Buffer.from("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE9Fkec1UqeonrrL45C5M2hnO34xgZsKYriz8Uf3fmY6jCPS9gyofrWpKesBrdsdJ+I869SgN+djWYNL42V/Qh4Q==", "base64"),
    format: "der", type: "spki",
  });
  const rp = http.createServer((request, response) => {
    response.writeHead(200, { "Content-Type": "text/html" });
    response.end("<!doctype html><title>Disposable WebAuthn relying party</title>");
  });
  let browser;
  try {
    await new Promise((resolve, reject) => {
      rp.once("error", reject);
      rp.listen(0, "localhost", resolve);
    });
    const origin = `http://localhost:${rp.address().port}`;
    browser = await puppeteer.launch({
      executablePath: "/usr/bin/chromium",
      headless: false,
      args: ["--no-sandbox", "--disable-dev-shm-usage", "--ignore-certificate-errors"],
    });
    const page = await browser.newPage();
    const cdp = await page.createCDPSession();
    await cdp.send("WebAuthn.enable");
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2", transport: "internal", hasResidentKey: true,
        hasUserVerification: true, isUserVerified: true,
      },
    });
    await cdp.send("WebAuthn.addCredential", {
      authenticatorId,
      credential: {
        credentialId: credentialId.toString("base64"),
        isResidentCredential: true,
        rpId: credential.rpId,
        privateKey: Buffer.from(credential.keyValue, "base64url").toString("base64"),
        userHandle: userHandle.toString("base64"),
        signCount: 0,
      },
    });
    await page.goto(origin);
    const challenge = randomBytes(32);
    const assertion = await page.evaluate(async ({ challenge, credentialId }) => {
      const decode = (value) => Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
      const encode = (value) => btoa(String.fromCharCode(...new Uint8Array(value)));
      const result = await navigator.credentials.get({ publicKey: {
        challenge: decode(challenge),
        rpId: "localhost",
        allowCredentials: [{ type: "public-key", id: decode(credentialId) }],
        userVerification: "required",
        timeout: 10000,
      } });
      return {
        id: encode(result.rawId),
        clientData: encode(result.response.clientDataJSON),
        authenticatorData: encode(result.response.authenticatorData),
        signature: encode(result.response.signature),
        userHandle: result.response.userHandle && encode(result.response.userHandle),
      };
    }, { challenge: challenge.toString("base64"), credentialId: credentialId.toString("base64") });
    const clientDataBytes = Buffer.from(assertion.clientData, "base64");
    const clientData = JSON.parse(clientDataBytes);
    const authenticatorData = Buffer.from(assertion.authenticatorData, "base64");
    if (!Buffer.from(assertion.id, "base64").equals(credentialId)
        || !assertion.userHandle || !Buffer.from(assertion.userHandle, "base64").equals(expectedUserHandle)
        || clientData.type !== "webauthn.get" || clientData.origin !== origin
        || clientData.challenge !== challenge.toString("base64url")
        || authenticatorData.length < 37
        || !authenticatorData.subarray(0, 32).equals(createHash("sha256").update("localhost").digest())
        || (authenticatorData[32] & 0x05) !== 0x05) {
      throw new Error("WebAuthn assertion did not match the relying-party request");
    }
    const signed = Buffer.concat([authenticatorData, createHash("sha256").update(clientDataBytes).digest()]);
    if (!verify("sha256", signed, publicKey, Buffer.from(assertion.signature, "base64"))) {
      throw new Error("Imported passkey produced an invalid WebAuthn signature");
    }
  } finally {
    await browser?.close();
    if (rp.listening) await new Promise((resolve) => rp.close(resolve));
  }
}

async function inspectExtension(email, password) {
  const browser = await puppeteer.launch({
    executablePath: "/usr/bin/chromium",
    headless: false,
    args: [
      "--no-sandbox",
      "--disable-dev-shm-usage",
      "--ignore-certificate-errors",
      "--disable-extensions-except=/opt/bitwarden-extension",
      "--load-extension=/opt/bitwarden-extension",
    ],
  });
  try {
    await new Promise((resolve) => setTimeout(resolve, 4000));
    const targets = browser.targets();
    const extensionTarget = targets.find((target) => target.url().startsWith("chrome-extension://"));
    if (!extensionTarget) throw new Error("Pinned Bitwarden extension did not load");
    const extensionOrigin = extensionTarget.url().match(/^chrome-extension:\/\/[^/]+/)?.[0];
    if (!extensionOrigin) throw new Error("Could not determine the extension origin");
    const page = await browser.newPage();
    await page.goto(`${extensionOrigin}/popup/index.html`);
    await new Promise((resolve) => setTimeout(resolve, 10000));
    const loginButton = await page.evaluate(() => {
      const button = [...document.querySelectorAll("button")]
        .find((candidate) => candidate.innerText.trim() === "Log in");
      if (!button) return false;
      button.click();
      return true;
    });
    if (!loginButton) throw new Error("Pinned Bitwarden extension did not show its login action");
    await new Promise((resolve) => setTimeout(resolve, 3000));
    const serverButtonClicked = await page.evaluate(() => {
      const button = [...document.querySelectorAll("button")]
        .find((candidate) => candidate.innerText.trim() === "bitwarden.com");
      if (!button) return false;
      button.click();
      return true;
    });
    if (serverButtonClicked) await new Promise((resolve) => setTimeout(resolve, 3000));
    const selfHostedClicked = await page.evaluate(() => {
      const button = [...document.querySelectorAll("button")]
        .find((candidate) => candidate.innerText.trim() === "self-hosted");
      if (!button) return false;
      button.click();
      return true;
    });
    if (selfHostedClicked) await new Promise((resolve) => setTimeout(resolve, 3000));
    const serverUrlField = await page.$("#self_hosted_env_settings_form_input_base_url");
    if (!serverUrlField) throw new Error("Pinned Bitwarden extension did not show the self-hosted URL field");
    await serverUrlField.type("https://localhost:8443");
    const savedServer = await page.evaluate(() => {
      const button = [...document.querySelectorAll("button")]
        .find((candidate) => candidate.innerText.trim() === "Save");
      if (!button) return false;
      button.click();
      return true;
    });
    if (!savedServer) throw new Error("Pinned Bitwarden extension did not show the Save action");
    await new Promise((resolve) => setTimeout(resolve, 5000));

    await page.waitForSelector("#bit-input-0", { timeout: 10000 });
    await page.type("#bit-input-0", email);
    const continued = await page.evaluate(() => {
      const button = [...document.querySelectorAll("button")]
        .find((candidate) => candidate.innerText.trim() === "Continue");
      if (!button) return false;
      button.click();
      return true;
    });
    if (!continued) throw new Error("Pinned Bitwarden extension did not show Continue");
    await new Promise((resolve) => setTimeout(resolve, 5000));

    await page.waitForSelector("#bit-input-1", { timeout: 10000 });
    await page.type("#bit-input-1", password);
    const submitted = await page.evaluate(() => {
      const button = [...document.querySelectorAll("button")]
        .find((candidate) => candidate.innerText.includes("Log in with master password"));
      if (!button) return false;
      button.click();
      return true;
    });
    if (!submitted) throw new Error("Pinned Bitwarden extension did not show the master-password login action");
    await new Promise((resolve) => setTimeout(resolve, 15000));
    const snapshot = await page.evaluate(() => ({
      title: document.title,
      url: location.href,
      bodyText: document.body?.innerText?.slice(0, 4000),
    }));
    console.log(`EXTENSION_SNAPSHOT:${JSON.stringify(snapshot)}`);
    if (!snapshot.bodyText.includes("Synthetic supported passkey")) {
      throw new Error("Pinned Bitwarden extension did not synchronize the imported synthetic passkey");
    }
    console.log("PASS: pinned Bitwarden extension synchronized and displayed the imported synthetic passkey.");
  } finally {
    await browser.close();
  }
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
    "rust_live_round_trip_preserves_attachments_history_and_destinations"], testEnv, true);
  await inspectExtension(email, password);
  console.log("Authenticating the imported synthetic passkey against a local relying party.");
  await authenticateImportedPasskey(testEnv);
  console.log("PASS: browser WebAuthn assertion verified against the original synthetic public key.");
  console.log("PASS: login/folder import, attachment and history preservation, reverse attachment recovery/backups, destination preservation, and passkey checks.");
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
