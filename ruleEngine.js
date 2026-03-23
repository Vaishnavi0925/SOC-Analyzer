// ruleEngine.js
// Stateful rule-based threat detection engine
// Detects: brute force, port scans, directory enumeration, traffic spikes, web attacks

const RULES = {
  SSH_BRUTE_FORCE: {
    id: "SSH_BRUTE_FORCE",
    name: "SSH Brute Force",
    severity: "high",
    threshold: 5,
    windowMs: 60 * 1000, // 60 seconds
    description: "Multiple failed SSH login attempts from same IP",
  },
  PORT_SCAN: {
    id: "PORT_SCAN",
    name: "Port Scan",
    severity: "high",
    threshold: 5,
    windowMs: 30 * 1000,
    description: "Single IP connecting to many ports in short time",
  },
  WEB_DIR_SCAN: {
    id: "WEB_DIR_SCAN",
    name: "Web Directory Scan",
    severity: "medium",
    threshold: 10,
    windowMs: 60 * 1000,
    description: "Multiple 404 errors from same IP — possible directory enumeration",
  },
  TRAFFIC_SPIKE: {
    id: "TRAFFIC_SPIKE",
    name: "Traffic Spike",
    severity: "medium",
    threshold: 100,
    windowMs: 10 * 1000,
    description: "Sudden increase in packets from single IP",
  },
  AUTH_SPRAY: {
    id: "AUTH_SPRAY",
    name: "Credential Stuffing",
    severity: "high",
    threshold: 10,
    windowMs: 120 * 1000,
    description: "Multiple login failures for different usernames from same IP",
  },
  WEB_ATTACK: {
    id: "WEB_ATTACK",
    name: "Web Application Attack",
    severity: "critical",
    threshold: 1,
    windowMs: 0,
    description: "SQL injection, XSS, or path traversal detected in request",
  },
  REPEATED_FIREWALL_BLOCK: {
    id: "REPEATED_FIREWALL_BLOCK",
    name: "Repeated Firewall Blocks",
    severity: "medium",
    threshold: 5,
    windowMs: 60 * 1000,
    description: "IP repeatedly blocked by firewall",
  },
  INVALID_USER_SCAN: {
    id: "INVALID_USER_SCAN",
    name: "Username Enumeration",
    severity: "medium",
    threshold: 5,
    windowMs: 60 * 1000,
    description: "Multiple invalid SSH usernames from same IP",
  },
};

/**
 * RuleEngine class — maintains state across events
 * for sliding-window detection
 */
export class RuleEngine {
  constructor() {
    // State maps: ruleId -> ip -> list of timestamps / ports / etc.
    this.state = {
      sshFailures: {},      // ip -> [{ts, username}]
      portScanActivity: {}, // ip -> Set of ports + timestamps
      web404s: {},          // ip -> [timestamps]
      packetActivity: {},   // ip -> [timestamps]
      authUsers: {},        // ip -> Set of failed usernames
      firewallBlocks: {},   // ip -> [timestamps]
      invalidUsers: {},     // ip -> [timestamps]
    };

    this.alerts = [];
    this.alertIdCounter = 1;
  }

  /**
   * Process a parsed log event and return any new alerts
   */
  processEvent(event) {
    const newAlerts = [];
    const now = Date.now();

    // Normalize timestamp
    const eventTs = event.timestamp ? new Date(event.timestamp).getTime() : now;

    switch (event.eventType) {
      case "ssh_failed_login":
        this._checkSSHBruteForce(event, eventTs, newAlerts);
        this._checkAuthSpray(event, eventTs, newAlerts);
        break;

      case "ssh_invalid_user":
        this._checkInvalidUserScan(event, eventTs, newAlerts);
        break;

      case "web_request":
      case "web_client_error":
        if (event.statusCode === 404) {
          this._checkWebDirScan(event, eventTs, newAlerts);
        }
        if (event.isSuspicious && event.attackCategory) {
          this._flagWebAttack(event, newAlerts);
        }
        break;

      case "network_packet":
        this._checkTrafficSpike(event, eventTs, newAlerts);
        if (event.destPort !== undefined) {
          this._checkPortScan(event, eventTs, newAlerts);
        }
        break;

      case "firewall":
        this._checkFirewallBlocks(event, eventTs, newAlerts);
        break;
    }

    // Add new alerts to list
    this.alerts.push(...newAlerts);
    return newAlerts;
  }

  _checkSSHBruteForce(event, ts, newAlerts) {
    const ip = event.sourceIp;
    if (!ip) return;

    if (!this.state.sshFailures[ip]) this.state.sshFailures[ip] = [];
    this.state.sshFailures[ip].push({ ts, username: event.username });

    // Prune old events outside window
    const window = RULES.SSH_BRUTE_FORCE.windowMs;
    this.state.sshFailures[ip] = this.state.sshFailures[ip].filter(
      (e) => ts - e.ts <= window
    );

    const count = this.state.sshFailures[ip].length;
    if (count >= RULES.SSH_BRUTE_FORCE.threshold) {
      // Only alert if not recently alerted
      if (!this._recentlyAlerted("SSH_BRUTE_FORCE", ip, 30000)) {
        newAlerts.push(
          this._createAlert("SSH_BRUTE_FORCE", ip, {
            attempts: count,
            lastUsername: event.username,
            port: event.port,
          })
        );
      }
    }
  }

  _checkAuthSpray(event, ts, newAlerts) {
    const ip = event.sourceIp;
    if (!ip) return;

    if (!this.state.authUsers[ip]) this.state.authUsers[ip] = { events: [], users: new Set() };

    this.state.authUsers[ip].events.push(ts);
    if (event.username) this.state.authUsers[ip].users.add(event.username);

    const window = RULES.AUTH_SPRAY.windowMs;
    this.state.authUsers[ip].events = this.state.authUsers[ip].events.filter(
      (t) => ts - t <= window
    );

    if (
      this.state.authUsers[ip].users.size >= 5 &&
      !this._recentlyAlerted("AUTH_SPRAY", ip, 60000)
    ) {
      newAlerts.push(
        this._createAlert("AUTH_SPRAY", ip, {
          uniqueUsers: this.state.authUsers[ip].users.size,
          attempts: this.state.authUsers[ip].events.length,
        })
      );
    }
  }

  _checkInvalidUserScan(event, ts, newAlerts) {
    const ip = event.sourceIp;
    if (!ip) return;

    if (!this.state.invalidUsers[ip]) this.state.invalidUsers[ip] = [];
    this.state.invalidUsers[ip].push(ts);

    const window = RULES.INVALID_USER_SCAN.windowMs;
    this.state.invalidUsers[ip] = this.state.invalidUsers[ip].filter(
      (t) => ts - t <= window
    );

    const count = this.state.invalidUsers[ip].length;
    if (count >= RULES.INVALID_USER_SCAN.threshold && !this._recentlyAlerted("INVALID_USER_SCAN", ip, 30000)) {
      newAlerts.push(
        this._createAlert("INVALID_USER_SCAN", ip, { count })
      );
    }
  }

  _checkWebDirScan(event, ts, newAlerts) {
    const ip = event.sourceIp;
    if (!ip) return;

    if (!this.state.web404s[ip]) this.state.web404s[ip] = [];
    this.state.web404s[ip].push({ ts, path: event.path });

    const window = RULES.WEB_DIR_SCAN.windowMs;
    this.state.web404s[ip] = this.state.web404s[ip].filter(
      (e) => ts - e.ts <= window
    );

    const count = this.state.web404s[ip].length;
    if (count >= RULES.WEB_DIR_SCAN.threshold && !this._recentlyAlerted("WEB_DIR_SCAN", ip, 30000)) {
      const paths = this.state.web404s[ip].slice(-5).map((e) => e.path);
      newAlerts.push(
        this._createAlert("WEB_DIR_SCAN", ip, { count, recentPaths: paths })
      );
    }
  }

  _flagWebAttack(event, newAlerts) {
    const ip = event.sourceIp;
    newAlerts.push(
      this._createAlert("WEB_ATTACK", ip, {
        attackType: event.attackCategory,
        path: event.path,
        method: event.method,
        statusCode: event.statusCode,
      })
    );
  }

  _checkTrafficSpike(event, ts, newAlerts) {
    const ip = event.sourceIp;
    if (!ip) return;

    if (!this.state.packetActivity[ip]) this.state.packetActivity[ip] = [];
    this.state.packetActivity[ip].push(ts);

    const window = RULES.TRAFFIC_SPIKE.windowMs;
    this.state.packetActivity[ip] = this.state.packetActivity[ip].filter(
      (t) => ts - t <= window
    );

    const count = this.state.packetActivity[ip].length;
    if (count >= RULES.TRAFFIC_SPIKE.threshold && !this._recentlyAlerted("TRAFFIC_SPIKE", ip, 15000)) {
      newAlerts.push(
        this._createAlert("TRAFFIC_SPIKE", ip, {
          packetsIn10s: count,
          windowSeconds: window / 1000,
        })
      );
    }
  }

  _checkPortScan(event, ts, newAlerts) {
    const ip = event.sourceIp;
    if (!ip) return;

    if (!this.state.portScanActivity[ip]) {
      this.state.portScanActivity[ip] = { ports: new Map(), events: [] };
    }

    this.state.portScanActivity[ip].events.push(ts);
    this.state.portScanActivity[ip].ports.set(event.destPort, ts);

    const window = RULES.PORT_SCAN.windowMs;
    // Prune old ports
    for (const [port, portTs] of this.state.portScanActivity[ip].ports) {
      if (ts - portTs > window) {
        this.state.portScanActivity[ip].ports.delete(port);
      }
    }

    const uniquePorts = this.state.portScanActivity[ip].ports.size;
    if (uniquePorts >= RULES.PORT_SCAN.threshold && !this._recentlyAlerted("PORT_SCAN", ip, 30000)) {
      newAlerts.push(
        this._createAlert("PORT_SCAN", ip, {
          uniquePorts,
          ports: [...this.state.portScanActivity[ip].ports.keys()].slice(0, 10),
        })
      );
    }
  }

  _checkFirewallBlocks(event, ts, newAlerts) {
    const ip = event.sourceIp;
    if (!ip) return;

    if (!this.state.firewallBlocks[ip]) this.state.firewallBlocks[ip] = [];
    this.state.firewallBlocks[ip].push(ts);

    const window = RULES.REPEATED_FIREWALL_BLOCK.windowMs;
    this.state.firewallBlocks[ip] = this.state.firewallBlocks[ip].filter(
      (t) => ts - t <= window
    );

    const count = this.state.firewallBlocks[ip].length;
    if (count >= RULES.REPEATED_FIREWALL_BLOCK.threshold && !this._recentlyAlerted("REPEATED_FIREWALL_BLOCK", ip, 30000)) {
      newAlerts.push(
        this._createAlert("REPEATED_FIREWALL_BLOCK", ip, { count })
      );
    }
  }

  _recentlyAlerted(ruleId, ip, cooldownMs) {
    const key = `${ruleId}:${ip}`;
    const recent = this.alerts.filter(
      (a) =>
        a.ruleId === ruleId &&
        a.sourceIp === ip &&
        Date.now() - new Date(a.timestamp).getTime() < cooldownMs
    );
    return recent.length > 0;
  }

  _createAlert(ruleId, sourceIp, details = {}) {
    const rule = RULES[ruleId];
    return {
      id: `ALERT-${String(this.alertIdCounter++).padStart(4, "0")}`,
      ruleId,
      name: rule.name,
      severity: rule.severity,
      description: rule.description,
      sourceIp: sourceIp || "unknown",
      timestamp: new Date().toISOString(),
      details,
      acknowledged: false,
    };
  }

  getAlerts() {
    return [...this.alerts].reverse();
  }

  getAlertsBySeverity(severity) {
    return this.alerts.filter((a) => a.severity === severity);
  }

  clearAlerts() {
    this.alerts = [];
  }

  resetState() {
    for (const key of Object.keys(this.state)) {
      if (typeof this.state[key] === "object") {
        this.state[key] = {};
      }
    }
    this.alerts = [];
  }
}

export { RULES };
