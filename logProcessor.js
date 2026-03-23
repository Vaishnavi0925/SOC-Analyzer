// logProcessor.js
// Central orchestrator that routes files to the right parser
// and runs analysis + threat detection on results

import { parseSystemLog, generateSampleSystemLogs } from "./systemParser.js";
import { parseNginxLog, generateSampleNginxLogs } from "./nginxParser.js";
import { parsePCAP, generateSamplePackets, getPcapStats } from "./pcapParser.js";
import { RuleEngine } from "./ruleEngine.js";
import {
  analyzeEventBatch,
  buildTimeSeries,
  buildConnectionGraph,
} from "./anomalyDetector.js";

/**
 * Detect the log type from file name and content
 */
export function detectLogType(filename, content) {
  const lower = filename.toLowerCase();

  // PCAP detection by file extension or magic bytes
  if (lower.endsWith(".pcap") || lower.endsWith(".pcapng") || lower.endsWith(".cap")) {
    return "pcap";
  }

  // Content-based detection for text logs
  if (typeof content === "string") {
    const firstLines = content.split("\n").slice(0, 5).join("\n");

    // Nginx/Apache combined log format
    if (/^\d+\.\d+\.\d+\.\d+\s+-\s+/.test(firstLines)) {
      return "nginx";
    }

    // Syslog format
    if (/^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d/.test(firstLines)) {
      return "syslog";
    }
  }

  // Fallback by filename
  if (lower.includes("access") || lower.includes("nginx") || lower.includes("apache")) {
    return "nginx";
  }
  if (lower.includes("auth") || lower.includes("syslog") || lower.includes("messages") || lower.includes("secure")) {
    return "syslog";
  }

  return "unknown";
}

/**
 * Parse a file into structured events
 * Returns: { events, logType, error }
 */
export async function parseFile(file) {
  const filename = file.name || "unknown";

  try {
    // PCAP files need binary reading
    if (filename.toLowerCase().endsWith(".pcap") ||
        filename.toLowerCase().endsWith(".cap") ||
        filename.toLowerCase().endsWith(".pcapng")) {
      const buffer = await file.arrayBuffer();
      const packets = parsePCAP(buffer);
      return {
        events: packets,
        logType: "pcap",
        pcapStats: getPcapStats(packets),
        error: null,
      };
    }

    // Text-based logs
    const content = await readFileAsText(file);
    const logType = detectLogType(filename, content);

    let events = [];
    if (logType === "nginx") {
      events = parseNginxLog(content);
    } else if (logType === "syslog") {
      events = parseSystemLog(content);
    } else {
      // Try both parsers, use whichever yields more results
      const nginxEvents = parseNginxLog(content);
      const sysEvents = parseSystemLog(content);
      events = nginxEvents.length > sysEvents.length ? nginxEvents : sysEvents;
    }

    return { events, logType, error: null };
  } catch (err) {
    return { events: [], logType: "unknown", error: err.message };
  }
}

function readFileAsText(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = (e) => resolve(e.target.result);
    reader.onerror = () => reject(new Error("Failed to read file"));
    reader.readAsText(file);
  });
}

/**
 * Full analysis pipeline:
 * 1. Parse events
 * 2. Run rule engine
 * 3. Statistical analysis
 * 4. Build visualization data
 */
export function analyzeEvents(events, ruleEngine) {
  // Run threat detection
  const newAlerts = [];
  for (const event of events) {
    const alerts = ruleEngine.processEvent(event);
    newAlerts.push(...alerts);
  }

  // Statistical analysis
  const stats = analyzeEventBatch(events);

  // Time series for charts
  const timeSeries = buildTimeSeries(events, 30000); // 30s buckets

  // Network graph data
  const graph = buildConnectionGraph(events);

  return {
    alerts: newAlerts,
    stats,
    timeSeries,
    graph,
  };
}

/**
 * Generate demo data for all three log types
 */
export function generateDemoData() {
  const systemLogContent = generateSampleSystemLogs(100);
  const nginxLogContent = generateSampleNginxLogs(150);
  const networkPackets = generateSamplePackets(200);

  const sysEvents = parseSystemLog(systemLogContent);
  const webEvents = parseNginxLog(nginxLogContent);

  return {
    sysEvents,
    webEvents,
    networkPackets,
    allEvents: [...sysEvents, ...webEvents, ...networkPackets],
  };
}

/**
 * Chunk-process large log files to avoid blocking the UI thread
 * Processes in chunks and calls onProgress callback
 */
export async function processLargeLogContent(content, logType, onProgress) {
  const lines = content.split("\n");
  const chunkSize = 500;
  const allEvents = [];

  for (let i = 0; i < lines.length; i += chunkSize) {
    const chunk = lines.slice(i, i + chunkSize).join("\n");
    let events = [];

    if (logType === "nginx") {
      events = parseNginxLog(chunk);
    } else {
      events = parseSystemLog(chunk);
    }

    allEvents.push(...events);

    const progress = Math.min(100, Math.round((i / lines.length) * 100));
    if (onProgress) onProgress(progress, allEvents.length);

    // Yield to browser between chunks
    await new Promise((r) => setTimeout(r, 0));
  }

  return allEvents;
}

/**
 * Format a parsed event into a human-readable log line
 */
export function formatEventAsLogLine(event) {
  const ts = event.timestamp
    ? new Date(event.timestamp).toLocaleTimeString()
    : "??:??:??";

  const severityBadge = {
    info: "[INFO]",
    warning: "[WARN]",
    error: "[ERROR]",
    critical: "[CRIT]",
  }[event.severity] || "[INFO]";

  switch (event.eventType) {
    case "ssh_failed_login":
      return `${severityBadge} ${ts} SSH failed login for '${event.username}' from ${event.sourceIp}:${event.port}`;
    case "ssh_success_login":
      return `${severityBadge} ${ts} SSH login accepted for '${event.username}' from ${event.sourceIp}`;
    case "ssh_invalid_user":
      return `${severityBadge} ${ts} SSH invalid user '${event.username}' from ${event.sourceIp}`;
    case "web_request":
      return `${severityBadge} ${ts} ${event.method} ${event.path} → ${event.statusCode} (${event.sourceIp})`;
    case "web_client_error":
      return `${severityBadge} ${ts} ${event.method} ${event.path} → ${event.statusCode} (${event.sourceIp})`;
    case "network_packet":
      return `${severityBadge} ${ts} ${event.protocol} ${event.sourceIp}:${event.sourcePort} → ${event.destIp}:${event.destPort} [${event.size}B]`;
    case "firewall":
      return `${severityBadge} ${ts} FIREWALL BLOCK: ${event.sourceIp} → ${event.destIp}`;
    default:
      return `${severityBadge} ${ts} ${event.message || event.info || JSON.stringify(event).slice(0, 80)}`;
  }
}
