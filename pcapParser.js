// pcapParser.js
// Pure JavaScript PCAP file parser — no backend, runs in browser
// Supports PCAP (little-endian and big-endian) global header format

/**
 * PCAP File Format:
 *
 * Global Header (24 bytes):
 *   magic_number   (4 bytes)  - 0xd4c3b2a1 (little-endian) or 0xa1b2c3d4 (big-endian)
 *   version_major  (2 bytes)
 *   version_minor  (2 bytes)
 *   thiszone       (4 bytes)  - GMT offset
 *   sigfigs        (4 bytes)  - accuracy of timestamps
 *   snaplen        (4 bytes)  - max length of captured packets
 *   network        (4 bytes)  - data link type (1 = Ethernet)
 *
 * Packet Record:
 *   ts_sec         (4 bytes)  - timestamp seconds
 *   ts_usec        (4 bytes)  - timestamp microseconds
 *   incl_len       (4 bytes)  - number of bytes in captured data
 *   orig_len       (4 bytes)  - actual length of packet
 *   data           (incl_len bytes)
 */

export function parsePCAP(arrayBuffer) {
  const view = new DataView(arrayBuffer);
  const packets = [];

  if (arrayBuffer.byteLength < 24) {
    throw new Error("File too small to be a valid PCAP");
  }

  // Check magic number
  const magic = view.getUint32(0, false); // big-endian first
  let littleEndian = false;

  if (magic === 0xd4c3b2a1) {
    littleEndian = true;
  } else if (magic === 0xa1b2c3d4) {
    littleEndian = false;
  } else {
    throw new Error(`Invalid PCAP magic number: 0x${magic.toString(16)}`);
  }

  // Parse global header
  const linkType = view.getUint32(20, littleEndian);
  let offset = 24;

  // Parse packet records
  while (offset + 16 <= arrayBuffer.byteLength) {
    const tsSec = view.getUint32(offset, littleEndian);
    const tsUsec = view.getUint32(offset + 4, littleEndian);
    const inclLen = view.getUint32(offset + 8, littleEndian);
    const origLen = view.getUint32(offset + 12, littleEndian);
    offset += 16;

    if (offset + inclLen > arrayBuffer.byteLength) break;

    const packetData = new Uint8Array(arrayBuffer, offset, inclLen);
    offset += inclLen;

    const timestamp = new Date(tsSec * 1000 + Math.floor(tsUsec / 1000)).toISOString();

    const parsedPacket = parsePacket(packetData, linkType, timestamp, origLen);
    if (parsedPacket) {
      packets.push(parsedPacket);
    }
  }

  return packets;
}

function parsePacket(data, linkType, timestamp, origLen) {
  const packet = {
    timestamp,
    size: origLen,
    protocol: "UNKNOWN",
    sourceIp: null,
    destIp: null,
    sourcePort: null,
    destPort: null,
    flags: [],
    info: "",
    eventType: "network_packet",
    severity: "info",
  };

  let ethOffset = 0;

  // Ethernet (linkType 1) - skip 14-byte ethernet header
  if (linkType === 1) {
    if (data.length < 14) return packet;
    const etherType = (data[12] << 8) | data[13];
    ethOffset = 14;

    if (etherType === 0x8100) {
      // VLAN tagged - skip 4 more bytes
      ethOffset += 4;
    }

    if (etherType === 0x0800 || (etherType === 0x8100 && data.length > 16 && ((data[14] << 8) | data[15]) === 0x0800)) {
      parseIPv4(data, ethOffset, packet);
    } else if (etherType === 0x0806) {
      packet.protocol = "ARP";
      packet.info = "ARP packet";
    } else if (etherType === 0x86DD) {
      packet.protocol = "IPv6";
      packet.info = "IPv6 packet";
    }
  } else if (linkType === 101) {
    // Raw IPv4
    parseIPv4(data, 0, packet);
  } else if (linkType === 228) {
    // Raw IPv4 (no link layer)
    parseIPv4(data, 0, packet);
  }

  return packet;
}

function parseIPv4(data, offset, packet) {
  if (data.length < offset + 20) return;

  const ihl = (data[offset] & 0x0f) * 4; // IP Header Length
  const protocol = data[offset + 9];

  packet.sourceIp = `${data[offset + 12]}.${data[offset + 13]}.${data[offset + 14]}.${data[offset + 15]}`;
  packet.destIp = `${data[offset + 16]}.${data[offset + 17]}.${data[offset + 18]}.${data[offset + 19]}`;

  const ipPayloadOffset = offset + ihl;

  switch (protocol) {
    case 6: // TCP
      parseTCP(data, ipPayloadOffset, packet);
      break;
    case 17: // UDP
      parseUDP(data, ipPayloadOffset, packet);
      break;
    case 1: // ICMP
      parseICMP(data, ipPayloadOffset, packet);
      break;
    default:
      packet.protocol = `IP(${protocol})`;
  }
}

function parseTCP(data, offset, packet) {
  if (data.length < offset + 20) return;

  packet.protocol = "TCP";
  packet.sourcePort = (data[offset] << 8) | data[offset + 1];
  packet.destPort = (data[offset + 2] << 8) | data[offset + 3];

  const flagsByte = data[offset + 13];
  const flags = [];
  if (flagsByte & 0x01) flags.push("FIN");
  if (flagsByte & 0x02) flags.push("SYN");
  if (flagsByte & 0x04) flags.push("RST");
  if (flagsByte & 0x08) flags.push("PSH");
  if (flagsByte & 0x10) flags.push("ACK");
  if (flagsByte & 0x20) flags.push("URG");
  packet.flags = flags;

  // Detect well-known protocols
  const port = Math.min(packet.sourcePort, packet.destPort);
  packet.protocol = detectServiceByPort(port, "TCP");

  packet.info = `${packet.sourceIp}:${packet.sourcePort} → ${packet.destIp}:${packet.destPort} [${flags.join(",")}]`;

  // Flag suspicious activity
  if (flags.includes("SYN") && !flags.includes("ACK")) {
    packet.eventType = "tcp_syn";
  }
  if (flags.includes("RST")) {
    packet.eventType = "tcp_rst";
  }
}

function parseUDP(data, offset, packet) {
  if (data.length < offset + 8) return;

  packet.protocol = "UDP";
  packet.sourcePort = (data[offset] << 8) | data[offset + 1];
  packet.destPort = (data[offset + 2] << 8) | data[offset + 3];

  const port = Math.min(packet.sourcePort, packet.destPort);
  packet.protocol = detectServiceByPort(port, "UDP");

  packet.info = `${packet.sourceIp}:${packet.sourcePort} → ${packet.destIp}:${packet.destPort}`;
}

function parseICMP(data, offset, packet) {
  packet.protocol = "ICMP";
  if (data.length < offset + 4) return;

  const type = data[offset];
  const code = data[offset + 1];

  const icmpTypes = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    5: "Redirect",
    8: "Echo Request",
    11: "Time Exceeded",
  };

  packet.info = `ICMP ${icmpTypes[type] || `Type ${type}`} Code ${code}`;

  if (type === 8) {
    packet.eventType = "icmp_ping";
  }
}

function detectServiceByPort(port, baseProtocol) {
  const portMap = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 143: "IMAP", 161: "SNMP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-ALT",
    8443: "HTTPS-ALT", 27017: "MongoDB",
  };

  return portMap[port] || baseProtocol;
}

/**
 * Generate synthetic packet data for demo purposes
 * (when no real PCAP is uploaded)
 */
export function generateSamplePackets(count = 200) {
  const ips = [
    "192.168.1.10", "192.168.1.20", "192.168.1.30",
    "185.22.44.11", "92.44.33.11", "34.120.11.3",
    "8.8.8.8", "1.1.1.1", "203.0.113.50",
  ];

  const protocols = ["TCP", "UDP", "ICMP", "HTTP", "HTTPS", "DNS", "SSH", "FTP"];
  const portPairs = [
    [80, 45321], [443, 53211], [22, 51234], [53, 40000],
    [3306, 55555], [3389, 60000], [21, 47890], [8080, 49900],
  ];

  const packets = [];
  const now = new Date();

  for (let i = 0; i < count; i++) {
    const d = new Date(now.getTime() - i * 500);
    const srcIp = ips[Math.floor(Math.random() * ips.length)];
    let dstIp = ips[Math.floor(Math.random() * ips.length)];
    while (dstIp === srcIp) dstIp = ips[Math.floor(Math.random() * ips.length)];

    const [dstPort, srcPort] = portPairs[Math.floor(Math.random() * portPairs.length)];
    const protocol = protocols[Math.floor(Math.random() * protocols.length)];
    const size = Math.floor(Math.random() * 1400 + 60);

    packets.push({
      timestamp: d.toISOString(),
      size,
      protocol,
      sourceIp: srcIp,
      destIp: dstIp,
      sourcePort: srcPort,
      destPort: dstPort,
      flags: protocol === "TCP" ? ["SYN", "ACK"] : [],
      info: `${srcIp}:${srcPort} → ${dstIp}:${dstPort}`,
      eventType: "network_packet",
      severity: "info",
    });
  }

  return packets;
}

/**
 * Get PCAP file statistics summary
 */
export function getPcapStats(packets) {
  const stats = {
    totalPackets: packets.length,
    totalBytes: 0,
    protocols: {},
    topSourceIps: {},
    topDestIps: {},
    portActivity: {},
    timeRange: { start: null, end: null },
  };

  for (const pkt of packets) {
    stats.totalBytes += pkt.size || 0;

    // Protocol count
    const proto = pkt.protocol || "UNKNOWN";
    stats.protocols[proto] = (stats.protocols[proto] || 0) + 1;

    // IP counts
    if (pkt.sourceIp) {
      stats.topSourceIps[pkt.sourceIp] = (stats.topSourceIps[pkt.sourceIp] || 0) + 1;
    }
    if (pkt.destIp) {
      stats.topDestIps[pkt.destIp] = (stats.topDestIps[pkt.destIp] || 0) + 1;
    }

    // Port activity
    if (pkt.destPort) {
      stats.portActivity[pkt.destPort] = (stats.portActivity[pkt.destPort] || 0) + 1;
    }

    // Time range
    if (pkt.timestamp) {
      if (!stats.timeRange.start || pkt.timestamp < stats.timeRange.start) {
        stats.timeRange.start = pkt.timestamp;
      }
      if (!stats.timeRange.end || pkt.timestamp > stats.timeRange.end) {
        stats.timeRange.end = pkt.timestamp;
      }
    }
  }

  return stats;
}
