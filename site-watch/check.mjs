import { readFile, writeFile } from "node:fs/promises";
import tls from "node:tls";

const MIN_CERTIFICATE_DAYS = 14;
const TIMEOUT_MS = 20_000;
const BOT_BLOCKED_STATUSES = new Set([401, 403, 405, 429, 999]);

const certificateMessages = {
  ERR_TLS_CERT_ALTNAME_INVALID: "el certificado HTTPS es de otro dominio, el navegador muestra «sitio no seguro»",
  CERT_HAS_EXPIRED: "el certificado HTTPS está vencido",
  DEPTH_ZERO_SELF_SIGNED_CERT: "el certificado HTTPS no es de confianza",
};

const describeFailure = (error) => {
  const code = error.cause?.code ?? error.code ?? error.name;
  return certificateMessages[code] ?? `no responde (${code})`;
};

const request = (url) =>
  fetch(url, {
    signal: AbortSignal.timeout(TIMEOUT_MS),
    headers: { "user-agent": "Mozilla/5.0 (compatible; site-watch)" },
  });

const withRetry = async (action) => {
  try {
    return await action();
  } catch {
    await new Promise((resolve) => setTimeout(resolve, 3_000));
    return action();
  }
};

const certificateDaysLeft = (hostname) =>
  new Promise((resolve, reject) => {
    const socket = tls.connect({ host: hostname, port: 443, servername: hostname, timeout: TIMEOUT_MS }, () => {
      const expiresAt = new Date(socket.getPeerCertificate().valid_to);
      socket.end();
      resolve(Math.floor((expiresAt - Date.now()) / 86_400_000));
    });
    socket.on("error", reject);
    socket.on("timeout", () => socket.destroy(new Error("ETIMEDOUT")));
  });

const linksIn = (html, baseUrl) => {
  const links = new Set();
  for (const [, href] of html.matchAll(/<a\b[^>]*?\bhref=["']([^"'#][^"']*)["']/gi)) {
    if (!URL.canParse(href, baseUrl)) continue;
    const url = new URL(href, baseUrl);
    url.hash = "";
    if (url.protocol.startsWith("http")) links.add(url.href);
  }
  return [...links];
};

const checkLink = async (link) => {
  try {
    const response = await withRetry(() => request(link));
    await response.body?.cancel();
    if (response.ok || BOT_BLOCKED_STATUSES.has(response.status)) return [];
    return [`enlace roto: ${link} (${response.status})`];
  } catch (error) {
    return [`enlace roto: ${link}, ${describeFailure(error)}`];
  }
};

const checkSite = async (site) => {
  try {
    const response = await withRetry(() => request(site));
    if (!response.ok) return [`responde con error ${response.status}`];
    const daysLeft = await certificateDaysLeft(new URL(response.url).hostname);
    const certificateProblems =
      daysLeft < MIN_CERTIFICATE_DAYS ? [`el certificado HTTPS vence en ${daysLeft} días`] : [];
    const isGitHubPage = new URL(site).hostname === "github.com";
    const links = isGitHubPage ? [] : linksIn(await response.text(), response.url);
    const linkProblems = await Promise.all(links.map(checkLink));
    return [...certificateProblems, ...linkProblems.flat()];
  } catch (error) {
    return [describeFailure(error)];
  }
};

const [sitesPath, reportPath] = process.argv.slice(2);
const sites = (await readFile(sitesPath, "utf8")).split("\n").map((line) => line.trim()).filter(Boolean);
const results = await Promise.all(sites.map(async (site) => ({ site, problems: await checkSite(site) })));

for (const { site, problems } of results) {
  console.log(`${problems.length ? "FALLA" : "OK   "} ${site}`);
  for (const problem of problems) console.log(`      - ${problem}`);
}

const report = results
  .filter(({ problems }) => problems.length)
  .map(({ site, problems }) => `### ${site}\n${problems.map((problem) => `- ${problem}`).join("\n")}`)
  .join("\n\n");
await writeFile(reportPath, report);
