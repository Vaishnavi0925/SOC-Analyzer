// nginxParser.js
// Parses Nginx and Apache Combined Log Format web server logs

/**
 * Nginx/Apache Combined Log Format:
 * 192.168.1.5 - frank [12/Mar/2026:09:11:33 +0000] "GET /admin HTTP/1.1" 404 532 "http://referrer.com" "Mozilla/5.0..."
 *
 * Common Log Format (shorter):
 * 192.168.1.5 - frank [12/Mar/2026:09:11:33 +0000] "GET /admin HTTP/1.1" 404 532
 */

const COMBINED_LOG_PATTERN =
  /^([\d.]+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^\s"]+)\s+([^"]+)"\s+(\d+)\s+(\d+)(?:\s+"([^"]*)")?\s*(?:"([^"]*)")?/;

export function parseNginxLogLine(line) {
  if (!line || line.trim() === "") return null;

  const match = line.match(COMBINED_LOG_PATTERN);
  if (!match) return null;

  const [, ip, user, rawTimestamp, method, path, protocol, status, bytes, referrer, userAgent] = match;

  const parsed = {
    raw: line,
    sourceIp: ip,
    user: user === "-" ? null : user,
    timestamp: parseNginxTimestamp(rawTimestamp),
    method: method.toUpperCase(),
    path,
    protocol,
    statusCode: parseInt(status),
    bytes: parseInt(bytes) || 0,
    referrer: referrer && referrer !== "-" ? referrer : null,
    userAgent: userAgent || null,
    eventType: "web_request",
    severity: "info",
    // Derived fields
    isError: false,
    isSuspicious: false,
    attackCategory: null,
  };

  // Classify status codes
  classifyStatus(parsed);

  // Detect suspicious patterns
  detectWebAttacks(parsed);

  return parsed;
}

function classifyStatus(parsed) {
  const code = parsed.statusCode;

  if (code >= 200 && code < 300) {
    parsed.severity = "info";
  } else if (code >= 300 && code < 400) {
    parsed.severity = "info";
    parsed.eventType = "web_redirect";
  } else if (code >= 400 && code < 500) {
    parsed.isError = true;
    parsed.severity = code === 404 ? "warning" : "warning";
    parsed.eventType = code === 401 ? "web_auth_failure" : "web_client_error";
  } else if (code >= 500) {
    parsed.isError = true;
    parsed.severity = "error";
    parsed.eventType = "web_server_error";
  }
}

function detectWebAttacks(parsed) {
  const path = parsed.path.toLowerCase();
  const ua = (parsed.userAgent || "").toLowerCase();

  // Directory traversal
  if (path.includes("../") || path.includes("..%2f") || path.includes("%2e%2e")) {
    parsed.isSuspicious = true;
    parsed.attackCategory = "directory_traversal";
    parsed.severity = "critical";
    return;
  }

  // SQL injection indicators
  if (
    path.includes("union+select") ||
    path.includes("1=1") ||
    path.includes("or+1") ||
    path.includes("drop+table") ||
    path.includes("'--") ||
    path.includes("%27")
  ) {
    parsed.isSuspicious = true;
    parsed.attackCategory = "sql_injection";
    parsed.severity = "critical";
    return;
  }

  // XSS indicators
  if (
    path.includes("<script") ||
    path.includes("javascript:") ||
    path.includes("%3cscript") ||
    path.includes("onerror=") ||
    path.includes("onload=")
  ) {
    parsed.isSuspicious = true;
    parsed.attackCategory = "xss";
    parsed.severity = "critical";
    return;
  }

  // Common sensitive paths
  const sensitivePaths = [
    "/admin", "/wp-admin", "/phpmyadmin", "/.env",
    "/config", "/backup", "/.git", "/etc/passwd",
    "/shell", "/cmd", "/exec", "/wp-login",
    "/.htaccess", "/server-status",
  ];

  for (const sp of sensitivePaths) {
    if (path.startsWith(sp) || path.includes(sp)) {
      parsed.isSuspicious = true;
      parsed.attackCategory = "path_enumeration";
      parsed.severity = "warning";
      break;
    }
  }

  // Scanner user agents
  const scannerAgents = [
    "nikto", "sqlmap", "nmap", "masscan", "zgrab",
    "dirbuster", "gobuster", "wfuzz", "burpsuite",
    "metasploit", "python-requests", "curl/",
  ];

  for (const agent of scannerAgents) {
    if (ua.includes(agent)) {
      parsed.isSuspicious = true;
      parsed.attackCategory = "scanner";
      parsed.severity = "warning";
      break;
    }
  }
}

function parseNginxTimestamp(raw) {
  // Format: 12/Mar/2026:09:11:33 +0000
  const monthMap = {
    Jan: "01", Feb: "02", Mar: "03", Apr: "04",
    May: "05", Jun: "06", Jul: "07", Aug: "08",
    Sep: "09", Oct: "10", Nov: "11", Dec: "12",
  };

  const pattern = /(\d{2})\/(\w{3})\/(\d{4}):(\d{2}:\d{2}:\d{2})\s+([+-]\d{4})/;
  const m = raw.match(pattern);
  if (!m) return new Date().toISOString();

  const [, day, month, year, time, tz] = m;
  const monthNum = monthMap[month] || "01";
  const isoStr = `${year}-${monthNum}-${day}T${time}${tz.slice(0, 3)}:${tz.slice(3)}`;

  const d = new Date(isoStr);
  return isNaN(d.getTime()) ? new Date().toISOString() : d.toISOString();
}

/**
 * Parse entire Nginx log file content
 */
export function parseNginxLog(content) {
  const lines = content.split("\n");
  const events = [];

  for (const line of lines) {
    const parsed = parseNginxLogLine(line.trim());
    if (parsed) events.push(parsed);
  }

  return events;
}

/**
 * Generate realistic Nginx access logs for demo
 */
export function generateSampleNginxLogs(count = 80) {
  const ips = [
    "185.22.44.11", "92.44.33.11", "34.122.11.8",
    "10.0.0.5", "172.16.0.3", "203.0.113.42",
    "198.51.100.7", "192.0.2.55",
  ];

  const paths = [
    "/", "/index.html", "/about", "/contact",
    "/api/users", "/api/data", "/login", "/logout",
    "/admin", "/wp-admin", "/phpmyadmin",
    "/.env", "/config.php", "/.git/HEAD",
    "/search?q=1+union+select+*+from+users",
    "/../../../etc/passwd",
    "/api?id=1' OR '1'='1",
    "/page?src=<script>alert(1)</script>",
    "/wp-login.php", "/backup.sql",
  ];

  const methods = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"];
  const statuses = [200, 200, 200, 200, 301, 302, 401, 403, 404, 404, 500];
  const agents = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    "Nikto/2.1.6",
    "sqlmap/1.7",
    "python-requests/2.28.0",
    "curl/7.81.0",
    "Go-http-client/1.1",
    "DirBuster-1.0-RC1",
  ];

  const monthNames = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

  const logs = [];
  const now = new Date();

  for (let i = 0; i < count; i++) {
    const d = new Date(now.getTime() - i * 2000);
    const day = String(d.getDate()).padStart(2, "0");
    const month = monthNames[d.getMonth()];
    const year = d.getFullYear();
    const time = d.toTimeString().slice(0, 8);
    const ts = `${day}/${month}/${year}:${time} +0000`;

    const ip = ips[Math.floor(Math.random() * ips.length)];
    const path = paths[Math.floor(Math.random() * paths.length)];
    const method = methods[Math.floor(Math.random() * Math.min(3, methods.length))];
    const status = statuses[Math.floor(Math.random() * statuses.length)];
    const bytes = Math.floor(Math.random() * 5000 + 200);
    const agent = agents[Math.floor(Math.random() * agents.length)];

    logs.push(`${ip} - - [${ts}] "${method} ${path} HTTP/1.1" ${status} ${bytes} "-" "${agent}"`);
  }

  return logs.join("\n");
}
