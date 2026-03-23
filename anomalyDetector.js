// anomalyDetector.js
// Statistical anomaly detection for network and log data
// Uses Z-score, moving average, and baseline comparison techniques

/**
 * Time-series anomaly detector using Z-score
 * Detects when a metric deviates significantly from historical mean
 */
export class ZScoreDetector {
  constructor(windowSize = 60, threshold = 3.0) {
    this.windowSize = windowSize; // number of samples to keep
    this.threshold = threshold;   // standard deviations to flag
    this.samples = [];
  }

  addSample(value) {
    this.samples.push(value);
    if (this.samples.length > this.windowSize) {
      this.samples.shift();
    }
  }

  isAnomaly(value) {
    if (this.samples.length < 10) return false;

    const mean = this._mean();
    const std = this._stddev();

    if (std === 0) return false;

    const zScore = Math.abs((value - mean) / std);
    return zScore > this.threshold;
  }

  getZScore(value) {
    if (this.samples.length < 2) return 0;
    const mean = this._mean();
    const std = this._stddev();
    if (std === 0) return 0;
    return (value - mean) / std;
  }

  _mean() {
    return this.samples.reduce((a, b) => a + b, 0) / this.samples.length;
  }

  _stddev() {
    const mean = this._mean();
    const variance =
      this.samples.reduce((sum, v) => sum + Math.pow(v - mean, 2), 0) /
      this.samples.length;
    return Math.sqrt(variance);
  }

  getStats() {
    return {
      mean: this._mean(),
      stddev: this._stddev(),
      sampleCount: this.samples.length,
      threshold: this.threshold,
    };
  }
}

/**
 * Sliding window rate counter
 * Counts events per IP per time window
 */
export class RateCounter {
  constructor(windowMs = 60000) {
    this.windowMs = windowMs;
    this.counters = {}; // key -> [{ts, value}]
  }

  increment(key, value = 1) {
    const now = Date.now();
    if (!this.counters[key]) this.counters[key] = [];

    this.counters[key].push({ ts: now, value });
    this._prune(key, now);

    return this.getCount(key);
  }

  getCount(key) {
    const now = Date.now();
    this._prune(key, now);
    if (!this.counters[key]) return 0;
    return this.counters[key].reduce((sum, e) => sum + e.value, 0);
  }

  getRate(key) {
    return this.getCount(key) / (this.windowMs / 1000); // per second
  }

  _prune(key, now) {
    if (!this.counters[key]) return;
    this.counters[key] = this.counters[key].filter(
      (e) => now - e.ts <= this.windowMs
    );
  }

  getTopKeys(n = 10) {
    const result = [];
    for (const key of Object.keys(this.counters)) {
      result.push({ key, count: this.getCount(key) });
    }
    return result.sort((a, b) => b.count - a.count).slice(0, n);
  }
}

/**
 * Analyzes a batch of events and returns statistical summaries
 */
export function analyzeEventBatch(events) {
  const stats = {
    totalEvents: events.length,
    timeRange: { start: null, end: null },
    ipStats: {},
    portStats: {},
    protocolStats: {},
    statusCodeStats: {},
    eventTypeStats: {},
    severityCounts: { info: 0, warning: 0, error: 0, critical: 0 },
    suspiciousIps: [],
    topEndpoints: {},
    errorRate: 0,
  };

  let errorCount = 0;

  for (const event of events) {
    // Time range
    if (event.timestamp) {
      const ts = event.timestamp;
      if (!stats.timeRange.start || ts < stats.timeRange.start) stats.timeRange.start = ts;
      if (!stats.timeRange.end || ts > stats.timeRange.end) stats.timeRange.end = ts;
    }

    // Severity
    const sev = event.severity || "info";
    if (stats.severityCounts[sev] !== undefined) {
      stats.severityCounts[sev]++;
    }

    // Event type
    const et = event.eventType || "unknown";
    stats.eventTypeStats[et] = (stats.eventTypeStats[et] || 0) + 1;

    // IP stats
    if (event.sourceIp) {
      const ip = event.sourceIp;
      if (!stats.ipStats[ip]) {
        stats.ipStats[ip] = {
          ip,
          totalRequests: 0,
          failures: 0,
          protocols: new Set(),
          ports: new Set(),
          isSuspicious: false,
        };
      }
      stats.ipStats[ip].totalRequests++;
      if (sev === "warning" || sev === "error" || sev === "critical") {
        stats.ipStats[ip].failures++;
      }
      if (event.protocol) stats.ipStats[ip].protocols.add(event.protocol);
      if (event.destPort) stats.ipStats[ip].ports.add(event.destPort);
      if (event.isSuspicious) stats.ipStats[ip].isSuspicious = true;
    }

    // Protocol stats
    if (event.protocol) {
      stats.protocolStats[event.protocol] = (stats.protocolStats[event.protocol] || 0) + 1;
    }

    // Status code stats (web logs)
    if (event.statusCode) {
      stats.statusCodeStats[event.statusCode] = (stats.statusCodeStats[event.statusCode] || 0) + 1;
      if (event.statusCode >= 400) errorCount++;
    }

    // Port stats
    if (event.destPort) {
      stats.portStats[event.destPort] = (stats.portStats[event.destPort] || 0) + 1;
    }

    // Endpoint stats
    if (event.path) {
      stats.topEndpoints[event.path] = (stats.topEndpoints[event.path] || 0) + 1;
    }
  }

  // Error rate
  const webEvents = stats.eventTypeStats["web_request"] || 0;
  stats.errorRate = webEvents > 0 ? (errorCount / webEvents) * 100 : 0;

  // Find suspicious IPs
  stats.suspiciousIps = Object.values(stats.ipStats)
    .filter((ip) => ip.isSuspicious || ip.failures > 5)
    .map((ip) => ({
      ...ip,
      protocols: [...ip.protocols],
      ports: [...ip.ports],
    }))
    .sort((a, b) => b.failures - a.failures)
    .slice(0, 10);

  // Convert ipStats for serialization
  stats.topIps = Object.values(stats.ipStats)
    .map((ip) => ({
      ip: ip.ip,
      totalRequests: ip.totalRequests,
      failures: ip.failures,
      isSuspicious: ip.isSuspicious,
      uniquePorts: ip.ports.size,
      protocols: [...ip.protocols],
    }))
    .sort((a, b) => b.totalRequests - a.totalRequests)
    .slice(0, 20);

  return stats;
}

/**
 * Build time-series data from events for charting
 * Buckets events into time intervals
 */
export function buildTimeSeries(events, bucketSizeMs = 10000) {
  if (!events.length) return [];

  const buckets = {};

  for (const event of events) {
    if (!event.timestamp) continue;
    const ts = new Date(event.timestamp).getTime();
    const bucket = Math.floor(ts / bucketSizeMs) * bucketSizeMs;

    if (!buckets[bucket]) {
      buckets[bucket] = {
        time: new Date(bucket).toISOString(),
        total: 0,
        errors: 0,
        warnings: 0,
        critical: 0,
        packets: 0,
      };
    }

    buckets[bucket].total++;
    if (event.severity === "warning") buckets[bucket].warnings++;
    if (event.severity === "error") buckets[bucket].errors++;
    if (event.severity === "critical") buckets[bucket].critical++;
    if (event.eventType === "network_packet") buckets[bucket].packets++;
  }

  return Object.values(buckets).sort((a, b) =>
    new Date(a.time) - new Date(b.time)
  );
}

/**
 * Detect connections between IPs for network graph
 */
export function buildConnectionGraph(events) {
  const nodes = new Map();
  const edges = new Map();

  for (const event of events) {
    const src = event.sourceIp;
    const dst = event.destIp || (event.eventType === "web_request" ? "server" : null);

    if (!src) continue;

    // Add nodes
    if (!nodes.has(src)) {
      nodes.set(src, {
        id: src,
        type: isPrivateIP(src) ? "internal" : "external",
        requestCount: 0,
        isSuspicious: false,
      });
    }
    nodes.get(src).requestCount++;
    if (event.isSuspicious || event.severity === "critical") {
      nodes.get(src).isSuspicious = true;
    }

    if (dst && !nodes.has(dst)) {
      nodes.set(dst, {
        id: dst,
        type: dst === "server" ? "server" : (isPrivateIP(dst) ? "internal" : "external"),
        requestCount: 0,
        isSuspicious: false,
      });
    }

    // Add edges
    if (dst) {
      const edgeKey = `${src}->${dst}`;
      if (!edges.has(edgeKey)) {
        edges.set(edgeKey, {
          source: src,
          target: dst,
          count: 0,
          protocols: new Set(),
          suspicious: false,
        });
      }
      const edge = edges.get(edgeKey);
      edge.count++;
      if (event.protocol) edge.protocols.add(event.protocol);
      if (event.isSuspicious) edge.suspicious = true;
    }
  }

  return {
    nodes: [...nodes.values()],
    edges: [...edges.values()].map((e) => ({
      ...e,
      protocols: [...e.protocols],
    })),
  };
}

function isPrivateIP(ip) {
  if (!ip) return false;
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4) return false;
  return (
    parts[0] === 10 ||
    (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
    (parts[0] === 192 && parts[1] === 168) ||
    parts[0] === 127
  );
}
