// systemParser.js
// Parses Linux/Unix system logs (syslog format)

/**
 * Parses a single syslog line.
 * Example: Mar 12 09:11:33 server sshd[1223]: Failed password for root from 185.22.44.11 port 53211 ssh2
 */
export function parseSystemLogLine(line) {
  if (!line || line.trim() === "") return null;

  // Standard syslog pattern
  const syslogPattern =
    /^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)$/;
  const match = line.match(syslogPattern);

  if (!match) return null;

  const [, timestamp, host, service, pid, message] = match;

  const parsed = {
    raw: line,
    timestamp: parseTimestamp(timestamp),
    host,
    service: service.toLowerCase(),
    pid: pid ? parseInt(pid) : null,
    message,
    eventType: "system",
    severity: "info",
    sourceIp: null,
    username: null,
    port: null,
  };

  // Enrich with SSH-specific parsing
  enrichSSHEvent(parsed, message);

  // Enrich with sudo events
  enrichSudoEvent(parsed, message);

  // Enrich with kernel events
  enrichKernelEvent(parsed, message);

  return parsed;
}

function enrichSSHEvent(parsed, message) {
  // Failed login attempt
  const failedLogin =
    /Failed password for (?:invalid user )?(\S+) from ([\d.]+) port (\d+)/;
  const failedMatch = message.match(failedLogin);
  if (failedMatch) {
    parsed.eventType = "ssh_failed_login";
    parsed.username = failedMatch[1];
    parsed.sourceIp = failedMatch[2];
    parsed.port = parseInt(failedMatch[3]);
    parsed.severity = "warning";
    return;
  }

  // Successful login
  const successLogin =
    /Accepted (?:password|publickey) for (\S+) from ([\d.]+) port (\d+)/;
  const successMatch = message.match(successLogin);
  if (successMatch) {
    parsed.eventType = "ssh_success_login";
    parsed.username = successMatch[1];
    parsed.sourceIp = successMatch[2];
    parsed.port = parseInt(successMatch[3]);
    parsed.severity = "info";
    return;
  }

  // Invalid user
  const invalidUser = /Invalid user (\S+) from ([\d.]+)/;
  const invalidMatch = message.match(invalidUser);
  if (invalidMatch) {
    parsed.eventType = "ssh_invalid_user";
    parsed.username = invalidMatch[1];
    parsed.sourceIp = invalidMatch[2];
    parsed.severity = "warning";
    return;
  }

  // Connection closed
  const connClosed = /Disconnected from ([\d.]+) port (\d+)/;
  const closedMatch = message.match(connClosed);
  if (closedMatch) {
    parsed.eventType = "ssh_disconnect";
    parsed.sourceIp = closedMatch[1];
    parsed.port = parseInt(closedMatch[2]);
    parsed.severity = "info";
  }
}

function enrichSudoEvent(parsed, message) {
  const sudoPattern = /(\S+)\s+:\s+.*COMMAND=(.*)/;
  const sudoMatch = message.match(sudoPattern);
  if (sudoMatch && parsed.service.includes("sudo")) {
    parsed.eventType = "sudo_command";
    parsed.username = sudoMatch[1];
    parsed.command = sudoMatch[2];
    parsed.severity = "warning";
  }
}

function enrichKernelEvent(parsed, message) {
  if (parsed.service === "kernel" || parsed.service === "kern") {
    parsed.eventType = "kernel";
    if (
      message.includes("iptables") ||
      message.includes("firewall") ||
      message.includes("DROP")
    ) {
      parsed.eventType = "firewall";
      parsed.severity = "warning";

      const ipMatch = message.match(/SRC=([\d.]+)/);
      const dstMatch = message.match(/DST=([\d.]+)/);
      if (ipMatch) parsed.sourceIp = ipMatch[1];
      if (dstMatch) parsed.destIp = dstMatch[1];
    }
  }
}

function parseTimestamp(tsStr) {
  // Add current year since syslog doesn't include it
  const currentYear = new Date().getFullYear();
  const fullTs = `${tsStr} ${currentYear}`;
  const d = new Date(fullTs);
  return isNaN(d.getTime()) ? new Date().toISOString() : d.toISOString();
}

/**
 * Parse entire system log file content
 */
export function parseSystemLog(content) {
  const lines = content.split("\n");
  const events = [];

  for (const line of lines) {
    const parsed = parseSystemLogLine(line.trim());
    if (parsed) events.push(parsed);
  }

  return events;
}

/**
 * Generate sample system log lines for demo/testing
 */
export function generateSampleSystemLogs(count = 50) {
  const ips = [
    "185.22.44.11",
    "92.44.33.11",
    "34.122.11.8",
    "10.0.0.5",
    "172.16.0.3",
  ];
  const users = ["root", "admin", "ubuntu", "deploy", "postgres"];
  const services = ["sshd", "sudo", "kernel", "cron", "nginx"];
  const months = [
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
  ];

  const templates = [
    (ip, user, port) =>
      `Failed password for ${user} from ${ip} port ${port} ssh2`,
    (ip, user, port) =>
      `Accepted password for ${user} from ${ip} port ${port} ssh2`,
    (ip, user) => `Invalid user ${user} from ${ip}`,
    (ip, user) => `${user} : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/bash`,
    () => `Started Session 42 of user root.`,
    (ip) =>
      `kernel: [UFW BLOCK] IN=eth0 SRC=${ip} DST=192.168.1.1 PROTO=TCP DPT=22`,
  ];

  const logs = [];
  const now = new Date();

  for (let i = 0; i < count; i++) {
    const d = new Date(now.getTime() - i * 3000);
    const month = months[d.getMonth()];
    const day = String(d.getDate()).padStart(2, " ");
    const time = d.toTimeString().slice(0, 8);
    const ip = ips[Math.floor(Math.random() * ips.length)];
    const user = users[Math.floor(Math.random() * users.length)];
    const port = Math.floor(Math.random() * 60000 + 1024);
    const service = services[Math.floor(Math.random() * services.length)];
    const template = templates[Math.floor(Math.random() * templates.length)];
    const msg = template(ip, user, port);

    logs.push(
      `${month} ${day} ${time} server ${service}[${Math.floor(Math.random() * 9000 + 1000)}]: ${msg}`
    );
  }

  return logs.join("\n");
}
